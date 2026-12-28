"""Tests for self-security controls: redaction, XXE, path traversal, vault, audit, DB backup."""

from __future__ import annotations

from pathlib import Path

import pytest

from tirinfra.core.audit import AuditLogger
from tirinfra.core.db import Database
from tirinfra.core.redaction import redact_object, redact_text, sanitize_spreadsheet_cell
from tirinfra.core.security import parse_xml_safely, safe_resolve_child, validate_identifier
from tirinfra.core.vault import ApprovedCredential, CredentialVault


def test_secret_redaction_text_and_object() -> None:
    sample = (
        "snmp-server community SECRET_COMM RW\n"
        "Authorization: Bearer super_secret_token_123\n"
        "password=MySuperPassword99\n"
        "Cookie: SESSIONID=abcdef123456\n"
    )
    cleaned = redact_text(sample)
    assert "SECRET_COMM" not in cleaned
    assert "super_secret_token_123" not in cleaned
    assert "MySuperPassword99" not in cleaned
    assert "abcdef123456" not in cleaned

    nested = redact_object({"user": "admin", "snmp_community": "private123", "ok": "hello"})
    assert nested["snmp_community"] == "[REDACTED]"
    assert nested["ok"] == "hello"


def test_spreadsheet_formula_injection_guard() -> None:
    assert sanitize_spreadsheet_cell("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_spreadsheet_cell("+1+2").startswith("'")
    assert sanitize_spreadsheet_cell("@SUM(A1)").startswith("'")
    assert sanitize_spreadsheet_cell("normal text") == "normal text"


def test_path_traversal_and_identifier_validation(tmp_path: Path) -> None:
    base = tmp_path / "eng"
    base.mkdir()
    assert safe_resolve_child(base, "reports/out.pdf").parent == base / "reports"
    with pytest.raises(ValueError):
        safe_resolve_child(base, "../../etc/passwd")
    with pytest.raises(ValueError):
        validate_identifier("../bad")
    assert validate_identifier("ENG-2026_01.a") == "ENG-2026_01.a"


def test_xxe_blocked_by_safe_xml_parser() -> None:
    from defusedxml.common import DefusedXmlException

    malicious_xml = b"""<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <nmaprun><host>&xxe;</host></nmaprun>"""
    with pytest.raises(DefusedXmlException):
        parse_xml_safely(malicious_xml)


def test_vault_encryption_and_single_attempt_lockout_guard(tmp_path: Path) -> None:
    vault = CredentialVault()
    with pytest.raises(ValueError):
        ApprovedCredential(ref_id="bad", scheme="ssh", max_attempts=5)

    vault.register(ApprovedCredential(ref_id="snmp_ro", scheme="snmpv3", username="audit", secret="test_only_val"))
    assert vault.reserve_single_attempt("snmp_ro", "10.20.1.1") is True
    assert vault.reserve_single_attempt("snmp_ro", "10.20.1.1") is False  # lockout guard!
    assert vault.list_refs()[0]["secret"] == "[REDACTED]"

    enc_path = tmp_path / "vault.enc"
    vault.save_encrypted(enc_path, "StrongPassphrase!123")
    assert "test_only_val" not in enc_path.read_text(encoding="utf-8")

    restored = CredentialVault()
    with pytest.raises(ValueError):
        restored.load_encrypted(enc_path, "WrongPassphrase!123")
    assert restored.load_encrypted(enc_path, "StrongPassphrase!123") == 1
    assert restored.get("snmp_ro").username == "audit"


def test_audit_hash_chain_detects_tampering(tmp_path: Path) -> None:
    db = Database(tmp_path / "tir.db")
    audit = AuditLogger(db)
    audit.record("test.one", engagement_id="ENG-1", details={"k": "v"})
    audit.record("test.two", engagement_id="ENG-1", details={"secret": "should_redact"})
    ok, count, _ = audit.verify_chain()
    assert ok is True
    assert count == 2
    assert db.list_audit_events(limit=1)[0].details["secret"] == "[REDACTED]"

    with db.connect() as conn:
        conn.execute("UPDATE audit_log SET action='tampered' WHERE seq=1")
    ok_after, _, msg = audit.verify_chain()
    assert ok_after is False
    assert "tampering" in msg.lower()


def test_database_backup_and_sha256_verified_restore(tmp_path: Path) -> None:
    db = Database(tmp_path / "live.db")
    from tirinfra.core.models import EngagementRecord

    db.upsert_engagement(EngagementRecord(engagement_id="ENG-BKP", client_name="Test", assessment_name="Backup"))
    bkp = tmp_path / "backups" / "snap.db"
    info = db.backup(bkp)
    assert Path(info["backup_path"]).exists()

    # Corrupt sidecar should refuse restore
    sha_file = bkp.with_suffix(".db.sha256")
    sha_file.write_text("0" * 64 + "  snap.db\n", encoding="utf-8")
    with pytest.raises(ValueError):
        db.restore(bkp)

    # Restore with real digest succeeds
    db2 = Database(tmp_path / "restored.db")
    db2.restore(bkp, expected_sha256=info["sha256"])
    assert db2.get_engagement("ENG-BKP") is not None
