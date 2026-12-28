"""Unit tests for M01-M13 edge/skip behaviors, CVE applicability, Compliance Mapping, and Reporting formats."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from tirdb.core.compliance import ComplianceMapper
from tirdb.core.models import (
    AssessmentType,
    EngagementRecord,
    SafetyOptions,
    TargetAsset,
    ValidationStatus,
)
from tirdb.core.secrets import EncryptedSecretVault
from tirdb.core.storage import TIRdbStorage
from tirdb.engine.orchestrator import AssessmentOrchestrator
from tirdb.intel.cve_manager import CVEIntelManager
from tirdb.reporting import REPORT_TYPES, ReportGenerator


def test_cve_confirmed_vs_potentially_affected(storage: TIRdbStorage) -> None:
    intel = CVEIntelManager(storage)
    # 1) Version-only match on Ubuntu banner -> Potentially Affected!
    res_ver_only = intel.evaluate_version("mysql", "8.0.35", banner="8.0.35-0ubuntu0.22.04.1", network_exposed=False)
    assert any(c["cve_id"] == "CVE-2024-20960" for c in res_ver_only["cves"])
    c960 = next(c for c in res_ver_only["cves"] if c["cve_id"] == "CVE-2024-20960")
    assert c960["validation_status"] == ValidationStatus.POTENTIALLY_AFFECTED
    assert c960["cvss4_score"] == 8.1

    # 2) Prerequisite confirmed (extension plperl enabled on PG 16.4, no distro suffix) -> Confirmed Affected!
    res_confirmed = intel.evaluate_version(
        "postgresql",
        "16.4",
        banner="PostgreSQL 16.4",
        extensions=[{"name": "plperl"}],
    )
    c10979 = next(c for c in res_confirmed["cves"] if c["cve_id"] == "CVE-2024-10979")
    assert c10979["validation_status"] == ValidationStatus.CONFIRMED_AFFECTED
    assert c10979["cvss4_score"] == 8.4

    # 3) Enumerated extensions WITHOUT plperl -> Not Affected!
    res_absent_ext = intel.evaluate_version(
        "postgresql",
        "16.4",
        banner="PostgreSQL 16.4",
        extensions=[{"name": "plpgsql"}],
    )
    assert any(c["cve_id"] == "CVE-2024-10979" for c in res_absent_ext["not_affected"])

    # 4) Mitigating control configured (Oracle VNCR ON) -> Mitigated!
    res_mit = intel.evaluate_version(
        "oracle",
        "11.2.0.3",
        banner="Oracle 11g Enterprise",
        edition="Enterprise",
        config={"VALID_NODE_CHECKING_REGISTRATION": "ON"},
    )
    assert any(c["cve_id"] == "CVE-2012-1675" and c["validation_status"] == ValidationStatus.MITIGATED for c in res_mit["mitigated"])

    # 5) Unknown version -> Unable to Determine!
    res_utd = intel.evaluate_version("mysql", "Unknown")
    assert res_utd["unable_to_determine"][0]["validation_status"] == ValidationStatus.UNABLE_TO_DETERMINE

    # 6) CISA KEV + Ed25519 signature verification + update history
    res_ms = intel.evaluate_version("mssql", "15.0.2000", banner="Microsoft SQL Server 2019 Enterprise", edition="Enterprise")
    assert any(c["cve_id"] == "CVE-2020-0618" and c["kev_listed"] is True for c in res_ms["cves"])

    # Export Ed25519 signed bundle, verify import history, and reject forged SHA-256 without valid Ed25519 sig
    import hashlib
    bundle_p = storage.db_path.parent / "signed_test_bundle.json"
    intel.export_offline_bundle(bundle_p)
    imp_res = intel.import_offline_bundle(bundle_p, require_signature=True)
    assert imp_res["signature_verified"] is True
    assert len(storage.list_intel_updates()) >= 1

    tampered = json.loads(bundle_p.read_text(encoding="utf-8"))
    tampered["payload"]["cves"].append({"cve_id": "CVE-9999-FORGED", "engine": "mysql"})
    tampered["sha256"] = hashlib.sha256(json.dumps(tampered["payload"], indent=2).encode("utf-8")).hexdigest()
    bundle_p.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    import pytest
    with pytest.raises(ValueError, match="Ed25519 cryptographic signature check failed"):
        intel.import_offline_bundle(bundle_p, require_signature=True)

    # EOL check
    assert res_ver_only["eol"] is not None and res_ver_only["eol"]["status"] == "EOL"


def test_compliance_mapper_all_8_frameworks() -> None:
    mapper = ComplianceMapper()
    assert len(mapper.frameworks) == 8
    refs = mapper.refs_for_module("encryption")
    fws = {r.framework for r in refs}
    assert "ISO/IEC 27001:2022" in fws
    assert "PCI DSS 4.0.1" in fws
    assert "DPDP Act, 2023 (India)" in fws
    assert "GDPR" in fws
    assert all(r.relation == "supporting_evidence" for r in refs)


def test_backup_audit_app_integration_and_all_report_formats(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    # Create vulnerable artifacts: SQLite DB, plaintext SQL backup, world-readable log with secret, vulnerable python source
    db_file = tmp_path / "prod.sqlite"
    with sqlite3.connect(db_file) as c:
        c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT)")
        c.commit()

    backup_sql = tmp_path / "prod_dump.sql"
    backup_sql.write_text("-- MySQL dump\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n", encoding="utf-8")

    log_file = tmp_path / "db_query.log"
    log_file.write_text("2026-12-23 INFO query password=LeakedLogSecret99!\n", encoding="utf-8")

    app_py = tmp_path / "app_repo.py"
    app_py.write_text(
        'DSN = "postgresql://svc:HardcodedAppSecret@10.0.0.9:5432/prod"\n'
        'cur.execute(f"SELECT * FROM users WHERE name = {user_in}")\n',
        encoding="utf-8",
    )

    eng = EngagementRecord(
        engagement_id="ENG-UNIT-RPT",
        client_name="FinSecure Ltd",
        project_name="Database VAPT",
        tester_name="QA Assessor",
        authorized_targets=["localhost", str(tmp_path)],
        assessment_type=AssessmentType.WHITE_BOX,
        evidence_directory=str(tmp_path / "evidence"),
    )
    tgt = TargetAsset(
        engagement_id="ENG-UNIT-RPT",
        host="localhost",
        database_type="sqlite",
        sqlite_path=str(db_file),
        backup_paths=[str(backup_sql)],
        log_paths=[str(log_file)],
        source_code_paths=[str(app_py)],
    )

    orch = AssessmentOrchestrator(storage=storage, vault=vault)
    summary = orch.run_assessment(
        engagement=eng,
        targets=[tgt],
        safety_options=SafetyOptions(read_only=True),
    )
    assert len(summary.findings) >= 5
    check_ids = {f.check_id for f in summary.findings}
    assert "BKP-PLAINTEXT-DUMP" in check_ids
    assert "AUD-LOG-SENSITIVE-EXPOSURE" in check_ids
    assert "APP-HARDCODED-DSN" in check_ids
    assert "APP-UNSAFE-ORM-SQL" in check_ids

    # Generate all 5 mandatory formats + verify specialized report types
    gen = ReportGenerator(storage=storage)
    out_paths = gen.generate(
        engagement_id="ENG-UNIT-RPT",
        output_dir=tmp_path / "reports",
        formats=["pdf", "html", "json", "csv", "md"],
        report_type="complete",
    )
    assert len(out_paths) == 5
    for p in out_paths:
        assert p.exists() and p.stat().st_size > 200
    assert (tmp_path / "reports" / "tirdb_ENG-UNIT-RPT_complete.pdf").read_bytes().startswith(b"%PDF")

    json_data = json.loads((tmp_path / "reports" / "tirdb_ENG-UNIT-RPT_complete.json").read_text(encoding="utf-8"))
    assert "LeakedLogSecret99" not in json.dumps(json_data)
    assert "HardcodedAppSecret" not in json.dumps(json_data)
    assert len(json_data["findings"]) == len(summary.findings)

    # Verify all 10 specialized report types render cleanly
    for rtype in REPORT_TYPES:
        r_out = gen.generate(
            engagement_id="ENG-UNIT-RPT",
            output_dir=tmp_path / "spec_reports",
            formats=["html"],
            report_type=rtype,
        )
        assert r_out[0].exists()
