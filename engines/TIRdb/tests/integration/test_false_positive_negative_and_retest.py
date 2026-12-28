"""False-positive/false-negative validation, remediation retesting, and TIR ecosystem correlation tests."""

from __future__ import annotations

import json
from pathlib import Path

from tests.fixtures.fake_db_servers import FakeMongoServer, FakePostgresServer, generate_self_signed_cert
from tests.fixtures.vuln_web_app import VulnTestWebApp
from tirdb.core.correlation import TIREcosystemIntegrator
from tirdb.core.models import AssessmentType, EngagementRecord, RetestStatus, SafetyOptions, TargetAsset
from tirdb.core.secrets import EncryptedSecretVault
from tirdb.core.storage import TIRdbStorage
from tirdb.engine.orchestrator import AssessmentOrchestrator
from tirdb.engine.retest import RetestEngine


def test_zero_false_positives_on_hardened_endpoints_and_servers(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    cert_files = generate_self_signed_cert(tmp_path / "certs")
    pg_hardened = FakePostgresServer(vulnerable=False, cert_files=cert_files)
    mongo_hardened = FakeMongoServer(vulnerable=False)
    webapp = VulnTestWebApp()

    p_pg = pg_hardened.start()
    p_mongo = mongo_hardened.start()
    base_url = webapp.start()
    try:
        eng = EngagementRecord(
            engagement_id="ENG-HARDENED",
            client_name="Hardened Lab",
            authorized_targets=["127.0.0.1", base_url],
            assessment_type=AssessmentType.BLACK_BOX,
            evidence_directory=str(tmp_path / "ev"),
        )
        targets = [
            TargetAsset(
                engagement_id="ENG-HARDENED",
                host="127.0.0.1",
                port=p_pg,
                database_type="postgresql",
                application_endpoints=[
                    f"{base_url}/safe/item?id=1",
                    f"{base_url}/safe/tenants/records",
                ],
            ),
            TargetAsset(
                engagement_id="ENG-HARDENED",
                host="127.0.0.1",
                port=p_mongo,
                database_type="mongodb",
                application_endpoints=[
                    f"{base_url}/safe/nosql/login",
                    f"{base_url}/safe/nosql/search",
                ],
            ),
        ]
        orch = AssessmentOrchestrator(storage=storage, vault=vault)
        summary = orch.run_assessment(
            engagement=eng,
            targets=targets,
            module_names=["authentication", "sqli", "nosqli", "cve", "app_integration"],
            safety_options=SafetyOptions(read_only=True, max_requests=200, rate_limit_rps=100),
        )
        # Hardened SCRAM PG, auth-required Mongo, parameterized SQL, strict JSON typing -> ZERO injection/auth findings!
        cids = {f.check_id for f in summary.findings}
        assert not any(c.startswith(("SQLI-", "NOSQL-", "AUTH-UNAUTH", "AUTH-WEAK", "APP-TENANT")) for c in cids)
    finally:
        webapp.stop()
        pg_hardened.stop()
        mongo_hardened.stop()


def test_retest_transitions_fixed_after_remediation(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    webapp = VulnTestWebApp()
    base_url = webapp.start()
    try:
        eng = EngagementRecord(
            engagement_id="ENG-RETEST",
            authorized_targets=["127.0.0.1", base_url],
            assessment_type=AssessmentType.BLACK_BOX,
            evidence_directory=str(tmp_path / "ev"),
        )
        tgt = TargetAsset(
            engagement_id="ENG-RETEST",
            host="127.0.0.1",
            port=webapp.port,
            database_type="sqlite",
            application_endpoints=[f"{base_url}/vuln/error?id=1"],
        )
        orch = AssessmentOrchestrator(storage=storage, vault=vault)
        summary = orch.run_assessment(engagement=eng, targets=[tgt], module_names=["sqli"])
        assert len(summary.findings) >= 1
        fid = summary.findings[0].finding_id

        # Simulate developer fixing SQL injection in app
        webapp.remediated_sqli = True
        retester = RetestEngine(storage=storage, vault=vault)
        retest_results = retester.retest(engagement_id="ENG-RETEST", finding_id=fid)
        assert retest_results[0]["new_status"] == RetestStatus.FIXED.value
        updated = storage.get_finding("ENG-RETEST", fid)
        assert updated is not None and updated.retest_status == RetestStatus.FIXED
    finally:
        webapp.stop()


def test_tir_ecosystem_import_and_correlation(tmp_path: Path) -> None:
    tirweb_sample = tmp_path / "tirweb_out.json"
    tirweb_sample.write_text(
        json.dumps(
            {
                "target": "https://app.company.local",
                "results": [
                    {
                        "check_id": "WEB-INJ-001",
                        "findings": [
                            {
                                "rule_id": "SQLI-WEB",
                                "title": "SQL Injection on Customer Search API",
                                "severity": "High",
                                "cwe": "CWE-89",
                                "host": "10.0.0.50",
                                "endpoint": "/api/customers",
                                "evidence": "SQL syntax error near '",
                                "confidence": "CONFIRMED",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    tirtcp_sample = tmp_path / "tirtcp_out.json"
    tirtcp_sample.write_text(
        json.dumps(
            {
                "discovered_services": [
                    {"host": "10.0.0.50", "port": 5432, "database_type": "postgresql", "version": "15.2"}
                ],
                "findings": [
                    {
                        "check_id": "TCP-DB-01",
                        "title": "PostgreSQL Service Exposed on Unsegmented VLAN",
                        "severity": "Medium",
                        "host": "10.0.0.50",
                        "port": 5432,
                        "database_type": "postgresql",
                        "evidence": "Port 5432 open to corporate subnet",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    _, web_findings = TIREcosystemIntegrator.import_external_report(
        source_tool="tirweb", file_path=tirweb_sample, engagement_id="ENG-CORR", starting_finding_number=1
    )
    disc, tcp_findings = TIREcosystemIntegrator.import_external_report(
        source_tool="tirtcp", file_path=tirtcp_sample, engagement_id="ENG-CORR", starting_finding_number=2
    )
    assert len(disc) == 1 and disc[0].database_type == "postgresql"
    corrs = TIREcosystemIntegrator.correlate_findings(web_findings + tcp_findings)
    assert len(corrs) == 1
    assert set(corrs[0]["sources"]) == {"TIRTCP", "TIRWEB"}

    # Verify SARIF v2.1.0 ingestion for database findings
    sarif_sample = tmp_path / "tirweb.sarif"
    sarif_sample.write_text(
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "TIRweb", "rules": [{"id": "SQL-01", "shortDescription": {"text": "SQL Error Leak"}}]}},
                        "results": [{"ruleId": "SQL-01", "level": "error", "message": {"text": "PostgreSQL SQL syntax exposed"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "10.0.0.50"}}}]}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    _, sarif_findings = TIREcosystemIntegrator.import_external_report(
        source_tool="tirweb", file_path=sarif_sample, engagement_id="ENG-CORR", starting_finding_number=5
    )
    assert len(sarif_findings) == 1 and sarif_findings[0].check_id == "SQL-01"
