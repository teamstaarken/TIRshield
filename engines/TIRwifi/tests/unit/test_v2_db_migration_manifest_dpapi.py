"""Database v1->v2 migration, integrity check, tamper-evident audit chain, signed manifests & signed intel."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from tirwifi.core.evidence import EvidenceManifestSigner
from tirwifi.core.models import AuditLogEntry, EngagementRecord, EvidenceItem, Finding, Severity
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.intel.cve_manager import CVEIntelManager


def test_v1_database_migrates_cleanly_to_v2_preserving_data(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_v1.db"
    # Build minimal v1 database layout
    with sqlite3.connect(str(db_file)) as conn:
        conn.executescript(
            """
            CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
            INSERT INTO schema_migrations (version, applied_at) VALUES (1, '2026-01-01T00:00:00+00:00');
            CREATE TABLE engagements (
                engagement_id TEXT PRIMARY KEY, client_name TEXT NOT NULL, project_name TEXT NOT NULL,
                assessor_name TEXT NOT NULL, location TEXT NOT NULL, status TEXT NOT NULL,
                authorization_confirmed INTEGER NOT NULL DEFAULT 0, stop_requested INTEGER NOT NULL DEFAULT 0,
                payload_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT, engagement_id TEXT NOT NULL, actor TEXT NOT NULL,
                action TEXT NOT NULL, module_id TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL,
                details TEXT NOT NULL, evidence_refs_json TEXT NOT NULL, timestamp TEXT NOT NULL
            );
            """
        )
        eng = EngagementRecord(engagement_id="ENG-LEGACY-01", client_name="Legacy Corp")
        conn.execute(
            "INSERT INTO engagements VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?)",
            (eng.engagement_id, eng.client_name, eng.project_name, eng.assessor_name, eng.location, eng.status, eng.model_dump_json(), eng.created_at, eng.updated_at),
        )

    migrated = TIRwifiStorage(db_path=db_file)
    assert migrated.get_schema_version() == 2
    assert migrated.get_engagement("ENG-LEGACY-01") is not None
    assert {"sensors", "signed_manifests", "rf_telemetry", "network_services", "reviewer_decisions", "rbac_operators"} <= set(migrated.list_tables())


def test_signed_manifest_and_audit_hash_chain_detect_tampering(tmp_path: Path) -> None:
    db = TIRwifiStorage(db_path=tmp_path / "integrity.db")
    eng = EngagementRecord(engagement_id="ENG-INT-01", client_name="Bank Corp", authorization_confirmed=True)
    db.save_engagement(eng)
    db.append_audit_log(AuditLogEntry(engagement_id="ENG-INT-01", action="step1", details="started"))
    db.append_audit_log(AuditLogEntry(engagement_id="ENG-INT-01", action="step2", details="finished"))

    assert db.verify_integrity()["audit_chain_ok"] is True

    # Signed evidence manifest verification + tampering check
    ev = EvidenceItem(evidence_id="EV-1", engagement_id="ENG-INT-01", module_id="M01", evidence_type="scan", title="Scan", sha256_hash="a" * 64)
    f = Finding(finding_id="TIRWIFI-001", title="Test", severity=Severity.HIGH, affected_asset="Corp", evidence="ev1", description="d", impact="i", poc="p", remediation="r")
    signer = EvidenceManifestSigner(key_dir=tmp_path / "keys")
    manifest = signer.create_signed_manifest(engagement_id="ENG-INT-01", signer="Lead", evidence_items=[ev], findings=[f])
    db.save_signed_manifest(manifest)

    ok, _ = EvidenceManifestSigner.verify_manifest(manifest, evidence_items=[ev], findings=[f])
    assert ok is True

    # Tamper finding evidence -> manifest verification MUST fail!
    f.evidence = "tampered"
    ok_tamper, _ = EvidenceManifestSigner.verify_manifest(manifest, evidence_items=[ev], findings=[f])
    assert ok_tamper is False

    # Backup & Restore + Sanitization
    bak_path, digest = db.backup_database(tmp_path / "bak" / "backup.db")
    assert bak_path.exists() and len(digest) == 64
    db.save_evidence("ENG-INT-01", [ev])
    purged = db.sanitize_engagement_data("ENG-INT-01")
    assert purged["evidence"] == 1
    db.restore_database(bak_path)

    # Tamper SQLite audit_logs directly -> verify_audit_chain MUST catch tampering!
    with sqlite3.connect(str(db.db_path)) as conn:
        conn.execute("UPDATE audit_logs SET details = 'TAMPERED_RECORD' WHERE action = 'step1'")
    assert db.verify_integrity()["audit_chain_ok"] is False


def test_signed_cve_bundle_verification_rejects_tampering(tmp_path: Path) -> None:
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption()
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    b_path = tmp_path / "signed_cves.json"
    b_path.write_text(json.dumps({"cves": [{"cve_id": "CVE-2026-88888", "category": "firmware", "vendor": "Aruba", "product": "ArubaOS", "min_version": "8.0.0", "max_version": "8.11.0", "cvss_score": 8.0, "title": "Signed CVE", "description": "d", "remediation": "r"}]}), encoding="utf-8")
    CVEIntelManager.sign_bundle_file(b_path, priv_pem)

    mgr = CVEIntelManager()
    assert mgr.import_bundle_file(b_path, require_signature=True, trusted_public_key_pem=pub_pem) == 1

    # Tamper bundle JSON -> rejected!
    raw = json.loads(b_path.read_text(encoding="utf-8"))
    raw["cves"][0]["cvss_score"] = 10.0
    b_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="Rejected intelligence bundle"):
        mgr.import_bundle_file(b_path, require_signature=True, trusted_public_key_pem=pub_pem)
