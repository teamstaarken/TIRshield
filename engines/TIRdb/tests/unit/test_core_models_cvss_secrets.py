"""Unit tests for canonical Finding model, CVSS v3.1 calculator, EncryptedSecretVault, and SecretRedactor."""

from __future__ import annotations

import pytest

from tirdb.core.cvss import calculate_cvss31_score, calculate_cvss40_score, calculate_cvss_score, score_to_severity
from tirdb.core.models import Finding, RetestStatus, Severity, ValidationStatus
from tirdb.core.secrets import (
    CredentialLease,
    EncryptedSecretVault,
    OSSecretStoreAdapter,
    SecretRedactor,
    wipe_byte_buffer,
)


def test_cvss31_and_cvss40_calculations() -> None:
    score, sev = calculate_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8
    assert sev == Severity.CRITICAL

    s4, sev4 = calculate_cvss40_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert s4 == 9.0
    assert sev4 == Severity.CRITICAL
    assert calculate_cvss_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N") == (8.1, Severity.HIGH)

    score_med, sev_med = calculate_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N")
    assert score_med == 5.4
    assert sev_med == Severity.MEDIUM

    assert score_to_severity(0.0) == Severity.INFORMATIONAL


def test_finding_20_required_fields_and_normalization() -> None:
    f = Finding(
        finding_id="TIRDB-001",
        title="SQL Injection",
        severity="info",
        cvss_score=0.0,
        cwe="CWE-89",
        database_type="mysql",
        database_version="8.0.35",
        host="192.168.1.10",
        port=3306,
        database_name="appdb",
        affected_component="/search?id=",
        description="Unsafe SQL query concatenation",
        impact="Data extraction",
        evidence="HTTP 500 syntax error",
        reproduction_steps=["Send GET /search?id='"],
        poc="GET /search?id='",
        root_cause="Missing prepared statement",
        remediation="Use bound parameters",
        references=["CWE-89"],
    )
    assert f.severity == Severity.INFORMATIONAL
    assert f.retest_status == RetestStatus.OPEN
    assert f.validation_status == ValidationStatus.CONFIRMED
    assert len(f.fingerprint) == 16


def test_encrypted_vault_and_wrong_passphrase(tmp_path) -> None:
    vault = EncryptedSecretVault(vault_dir=tmp_path / "v", passphrase="correct-horse-battery", kdf_iterations=120_000)
    ref = vault.store_credential("ENG-1", "pg-ro", "audit_user", "UltraSecret!99")
    raw_enc = (tmp_path / "v" / "ENG-1.vault.enc").read_bytes()
    assert b"UltraSecret!99" not in raw_enc
    assert (tmp_path / "v" / "ENG-1.salt").exists()

    got = vault.get_credential("ENG-1", ref)
    assert got is not None
    assert got["username"] == "audit_user"
    assert got["password"] == "UltraSecret!99"

    # Key rotation + recovery key verification
    recovery_key, recovery_path = vault.export_recovery_key("ENG-1")
    assert recovery_path.exists()
    vault.rotate_key("ENG-1", "rotated-passphrase-2026")
    assert vault.get_credential("ENG-1", ref)["password"] == "UltraSecret!99"

    assert vault.recover_vault("ENG-1", recovery_key, "recovered-passphrase-2027") >= 1
    assert vault.get_credential("ENG-1", ref)["password"] == "UltraSecret!99"

    # Brute-force wrong passphrase triggers rejection & cooldown guard
    bad_vault = EncryptedSecretVault(vault_dir=tmp_path / "v", passphrase="wrong-password")
    with pytest.raises(ValueError, match="Failed to decrypt"):
        bad_vault.get_credential("ENG-1", ref)

    # CredentialLease TTL expiry + wipe_byte_buffer check
    import time
    lease = CredentialLease(
        secret_ref=ref,
        username="audit_user",
        _secret_buf=bytearray(b"UltraSecret!99"),
        expires_at=time.monotonic() + 0.05,
    )
    assert lease.get_password() == "UltraSecret!99"
    time.sleep(0.08)
    with pytest.raises(TimeoutError, match="Credential lease expired"):
        lease.get_password()
    buf = bytearray(b"SensitiveSecretBytes")
    wipe_byte_buffer(buf)
    assert all(b == 0 for b in buf)
    assert OSSecretStoreAdapter is not None


def test_secret_redactor_masks_dsns_and_passwords() -> None:
    raw = "Connecting mysql://admin:TopSecret123@10.0.0.5:3306/prod with password=AnotherPass!"
    clean = SecretRedactor.redact_text(raw, known_secrets=["TopSecret123", "AnotherPass!"])
    assert "TopSecret123" not in clean
    assert "AnotherPass!" not in clean
    assert "[REDACTED]" in clean
