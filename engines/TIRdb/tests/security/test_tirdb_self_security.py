"""Self-security verification tests for TIRdb itself (SOW Section 11.5)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from tirdb.core.models import AssessmentType, EngagementRecord, TargetAsset
from tirdb.core.safety import PayloadSafetyValidator
from tirdb.core.secrets import EncryptedSecretVault
from tirdb.core.storage import TIRdbStorage
from tirdb.engine.orchestrator import AssessmentOrchestrator
from tirdb.intel.cve_manager import CVEIntelManager
from tirdb.reporting import ReportGenerator


def test_no_plaintext_passwords_in_sqlite_logs_evidence_or_reports(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    secret_pw = "SuperSensitiveVaultPassword!2026"
    db_file = tmp_path / "app.sqlite"
    with sqlite3.connect(db_file) as c:
        c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT)")
        c.commit()

    eng = EngagementRecord(
        engagement_id="ENG-SEC-SELF",
        authorized_targets=["localhost", str(tmp_path)],
        assessment_type=AssessmentType.WHITE_BOX,
        evidence_directory=str(tmp_path / "ev"),
    )
    sref = vault.store_credential("ENG-SEC-SELF", "app-secret", "db_admin", secret_pw)
    cfg = tmp_path / "leaked.conf"
    cfg.write_text(f"dsn=postgresql://db_admin:{secret_pw}@localhost:5432/prod\n", encoding="utf-8")

    tgt = TargetAsset(
        engagement_id="ENG-SEC-SELF",
        host="localhost",
        database_type="sqlite",
        sqlite_path=str(db_file),
        secret_ref=sref,
        username="db_admin",
        config_files=[str(cfg)],
    )
    orch = AssessmentOrchestrator(storage=storage, vault=vault)
    orch.run_assessment(engagement=eng, targets=[tgt], module_names=["authentication", "encryption"])

    gen = ReportGenerator(storage=storage)
    gen.generate(engagement_id="ENG-SEC-SELF", output_dir=tmp_path / "reports", formats=["html", "json", "md", "csv"])

    # Scan SQLite binary, all evidence files, audit logs, and all reports for raw secret string!
    assert secret_pw.encode("utf-8") not in storage.db_path.read_bytes()
    for artifact in list((tmp_path / "ev").rglob("*")) + list((tmp_path / "reports").rglob("*")):
        if artifact.is_file():
            assert secret_pw not in artifact.read_text(encoding="utf-8", errors="replace"), f"Leak in {artifact}"


def test_internal_sqli_parameterization_and_tampered_intel_rejection(
    tmp_path: Path, storage: TIRdbStorage
) -> None:
    # SQLi attempt inside engagement_id must NOT corrupt or execute raw SQL in SQLite storage
    malicious_id = "ENG-1'; DROP TABLE engagements;--"
    storage.save_engagement(EngagementRecord(engagement_id=malicious_id))
    assert storage.get_engagement(malicious_id) is not None
    # Verify engagements table still exists and works
    assert len(storage.list_engagements()) >= 1

    # Tampered offline CVE bundle must fail SHA-256 verification
    intel = CVEIntelManager(storage)
    bundle = tmp_path / "cve_bundle.json"
    intel.export_offline_bundle(bundle)
    data = json.loads(bundle.read_text(encoding="utf-8"))
    data["payload"]["cves"].append({"cve_id": "CVE-9999-FAKE", "engine": "mysql"})
    bundle.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 integrity check failed"):
        intel.import_offline_bundle(bundle)

    # Destructive custom payload blocked under read-only default
    ok, _ = PayloadSafetyValidator.validate_payload("'; SHUTDOWN WITH NOWAIT;--", read_only=True)
    assert not ok
