"""End-to-end integration tests against real localhost TCP/TLS DB servers and live SQL/NoSQL HTTP apps."""

from __future__ import annotations

from pathlib import Path

from tests.fixtures.fake_db_servers import (
    FakeElasticsearchServer,
    FakeMongoServer,
    FakeMSSQLServer,
    FakeMySQLServer,
    FakeOracleTNSServer,
    FakePostgresServer,
    FakeRedisServer,
    generate_self_signed_cert,
)
from tests.fixtures.vuln_web_app import VulnTestWebApp
from tirdb.core.models import AssessmentType, EngagementRecord, SafetyOptions, TargetAsset
from tirdb.core.secrets import EncryptedSecretVault
from tirdb.core.storage import TIRdbStorage
from tirdb.discovery.scanner import DatabaseDiscoveryScanner
from tirdb.engine.orchestrator import AssessmentOrchestrator


def test_discovery_identifies_engines_on_unexpected_ports(tmp_path: Path) -> None:
    cert_files = generate_self_signed_cert(tmp_path / "certs")
    mysql_srv = FakeMySQLServer(vulnerable=True, cert_files=cert_files)
    pg_srv = FakePostgresServer(vulnerable=True)
    mssql_srv = FakeMSSQLServer(vulnerable=True)
    ora_srv = FakeOracleTNSServer(vulnerable=True)
    mongo_srv = FakeMongoServer(vulnerable=True)

    p_mysql = mysql_srv.start()
    p_pg = pg_srv.start()
    p_mssql = mssql_srv.start()
    p_ora = ora_srv.start()
    p_mongo = mongo_srv.start()
    try:
        scanner = DatabaseDiscoveryScanner(timeout=2.0)
        assets = scanner.discover(
            ["127.0.0.1"],
            port_spec=f"{p_mysql},{p_pg},{p_mssql},{p_ora},{p_mongo}",
        )
        by_port = {a.port: a for a in assets}
        assert by_port[p_mysql].database_type == "mysql"
        assert by_port[p_mysql].version == "8.0.35"
        assert by_port[p_pg].database_type == "postgresql"
        assert by_port[p_pg].version == "14.10"
        assert by_port[p_mssql].database_type == "mssql"
        assert by_port[p_ora].database_type == "oracle"
        assert by_port[p_mongo].database_type == "mongodb"
        assert by_port[p_mongo].version == "6.0.8"
    finally:
        for srv in (mysql_srv, pg_srv, mssql_srv, ora_srv, mongo_srv):
            srv.stop()


def test_full_e2e_mysql_postgres_mongo_and_web_sqli_nosqli(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    cert_files = generate_self_signed_cert(tmp_path / "certs")
    mysql_srv = FakeMySQLServer(vulnerable=True, cert_files=cert_files)
    pg_srv = FakePostgresServer(vulnerable=True)
    mongo_srv = FakeMongoServer(vulnerable=True)
    webapp = VulnTestWebApp()

    p_mysql = mysql_srv.start()
    p_pg = pg_srv.start()
    p_mongo = mongo_srv.start()
    base_url = webapp.start()

    try:
        eng = EngagementRecord(
            engagement_id="ENG-E2E-001",
            client_name="Staarken Lab",
            authorized_targets=["127.0.0.1", "localhost", base_url],
            assessment_type=AssessmentType.GREY_BOX,
            authorization_confirmed=True,
            evidence_directory=str(tmp_path / "evidence"),
        )
        sref = vault.store_credential("ENG-E2E-001", "mysql-admin", "admin", "lab_pw")
        targets = [
            TargetAsset(
                engagement_id="ENG-E2E-001",
                host="127.0.0.1",
                port=p_mysql,
                database_type="mysql",
                secret_ref=sref,
                username="admin",
                application_endpoints=[
                    f"{base_url}/vuln/error?id=1",
                    f"{base_url}/vuln/union?id=1",
                    f"{base_url}/vuln/boolean?id=1",
                    f"{base_url}/vuln/time?id=1",
                    f"{base_url}/vuln/login",
                    f"{base_url}/vuln/profile",
                    f"{base_url}/api/tenants/records",
                ],
            ),
            TargetAsset(
                engagement_id="ENG-E2E-001",
                host="127.0.0.1",
                port=p_pg,
                database_type="postgresql",
                username="postgres",
            ),
            TargetAsset(
                engagement_id="ENG-E2E-001",
                host="127.0.0.1",
                port=p_mongo,
                database_type="mongodb",
                application_endpoints=[
                    f"{base_url}/nosql/login",
                    f"{base_url}/nosql/search",
                ],
            ),
        ]

        orch = AssessmentOrchestrator(storage=storage, vault=vault)
        summary = orch.run_assessment(
            engagement=eng,
            targets=targets,
            safety_options=SafetyOptions(
                read_only=True,
                authorization_confirmed=True,
                allow_intrusive=True,
                max_requests=500,
                rate_limit_rps=100,
            ),
        )
        # Assert zero silent module execution errors across the entire run
        assert all(mr.errors_count == 0 for mr in summary.module_results), [
            (mr.module_id, mr.error_messages) for mr in summary.module_results if mr.errors_count
        ]

        cids = {f.check_id for f in summary.findings}
        # Auth, Auth Downgrade, Protocol-Native Engine, TLS, SQLi layers, Attack-Path cuts, DB-to-OS, CVE, Lateral Movement!
        assert "PROTO-INSECURE-CONFIG" in cids
        assert "AUTH-UNAUTH-ACCESS" in cids
        assert "AUTH-MECH-DOWNGRADE" in cids or "AUTH-WEAK-MECHANISM" in cids
        assert "ENC-TLS-MISCONFIGURED" in cids
        assert "SQLI-ERROR_BASED" in cids
        assert "SQLI-UNION" in cids
        assert "SQLI-BOOLEAN-BLIND" in cids
        assert "SQLI-TIME-BLIND" in cids
        assert "SQLI-AUTH-BYPASS" in cids
        assert "SQLI-SECOND-ORDER" in cids
        assert "SQLI-DB-STORED-DYNAMIC" in cids
        assert "NOSQL-AUTH-BYPASS" in cids
        assert "NOSQL-JS-WHERE" in cids
        assert "PRIV-ESCALATION-PATH" in cids
        assert "PROC-MYSQL-UDFS" in cids
        assert "PROC-PG-UNTRUSTED-EXT" in cids
        assert "PROC-UNSAFE-DYNAMIC-SQL" in cids
        assert "PRIV-PUBLIC-ROLE-GRANTS" in cids
        assert "PRIV-CROSS-DB-ACCESS" in cids
        assert "LAT-LINKED-SYSTEM" in cids
        assert "APP-TENANT-ISOLATION" in cids

        # Verify SQLi Application-level vs Database-level separation + confidence scores + Priv minimum permission cuts
        sqli_err = next(f for f in summary.findings if f.check_id == "SQLI-ERROR_BASED")
        assert sqli_err.injection_layer == "Application-level"
        assert sqli_err.confidence_score is not None and sqli_err.confidence_score >= 0.75

        sqli_db = next(f for f in summary.findings if f.check_id == "SQLI-DB-STORED-DYNAMIC")
        assert sqli_db.injection_layer == "Database-level"

        priv_finding = next(f for f in summary.findings if f.check_id == "PRIV-ESCALATION-PATH")
        assert len(priv_finding.minimum_permission_changes) >= 1
    finally:
        webapp.stop()
        mysql_srv.stop()
        pg_srv.stop()
        mongo_srv.stop()


def test_oob_sqli_header_sqli_redis_elasticsearch_and_sg_firewall(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    redis_srv = FakeRedisServer()
    es_srv = FakeElasticsearchServer()
    webapp = VulnTestWebApp()
    p_redis = redis_srv.start()
    p_es = es_srv.start()
    base_url = webapp.start()

    sg_file = tmp_path / "aws_sg_rules.json"
    sg_file.write_text('{"IpPermissions": [{"FromPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}', encoding="utf-8")

    try:
        eng = EngagementRecord(
            engagement_id="ENG-EXT-GAPS",
            authorized_targets=["127.0.0.1", base_url, str(tmp_path)],
            assessment_type=AssessmentType.GREY_BOX,
            authorization_confirmed=True,
            evidence_directory=str(tmp_path / "ev"),
        )
        targets = [
            TargetAsset(
                engagement_id="ENG-EXT-GAPS",
                host="127.0.0.1",
                port=p_redis,
                database_type="redis",
                config_files=[str(sg_file)],
            ),
            TargetAsset(
                engagement_id="ENG-EXT-GAPS",
                host="127.0.0.1",
                port=p_es,
                database_type="elasticsearch",
                application_endpoints=[f"{base_url}/nosql/search"],
            ),
            TargetAsset(
                engagement_id="ENG-EXT-GAPS",
                host="127.0.0.1",
                port=webapp.port,
                database_type="mysql",
                application_endpoints=[
                    f"{base_url}/oob-trigger?id=1",
                    f"{base_url}/vuln/header",
                    f"{base_url}/api/tenants/records",
                ],
                auth_contexts={
                    "role_a": {"Authorization": "Bearer token_a"},
                    "role_b": {"Authorization": "Bearer token_b"},
                },
            ),
        ]
        orch = AssessmentOrchestrator(storage=storage, vault=vault)
        summary = orch.run_assessment(
            engagement=eng,
            targets=targets,
            module_names=["sqli", "nosqli", "network", "app_integration"],
            safety_options=SafetyOptions(
                read_only=True,
                authorization_confirmed=True,
                allow_intrusive=True,
                oob_callback_host=base_url,
                custom_payloads=["' OR 'custom'='custom"],
                max_requests=300,
                rate_limit_rps=100,
            ),
        )
        # Assert zero silent module execution errors across the entire run
        assert all(mr.errors_count == 0 for mr in summary.module_results), [
            (mr.module_id, mr.error_messages) for mr in summary.module_results if mr.errors_count
        ]

        cids = {f.check_id for f in summary.findings}
        assert "SQLI-OUT-OF-BAND" in cids
        assert "SQLI-HEADER-ERROR" in cids
        assert "NOSQL-REDIS-CONFIG-EXPOSED" in cids
        assert "NOSQL-ES-INDICES-EXPOSED" in cids
        assert "NOSQL-QS-OPERATOR" in cids
        assert "NET-FIREWALL-ANY-INGRESS" in cids
        assert "APP-TENANT-ISOLATION" in cids
    finally:
        webapp.stop()
        redis_srv.stop()
        es_srv.stop()


def test_advanced_ah_controls_waf_theoretical_priv_coverage_backup_audit(
    tmp_path: Path, storage: TIRdbStorage, vault: EncryptedSecretVault
) -> None:
    import gzip
    import hashlib
    import http.server
    import sqlite3
    import threading
    from tirdb.connectors.base import AuthProbeResult, DatabaseSnapshot, TLSInspectionResult
    from tirdb.core.compliance import ComplianceMapper
    from tirdb.core.models import ValidationStatus
    from tirdb.core.safety import SafetyGuard
    from tirdb.intel.cve_manager import CVEIntelManager
    from tirdb.modules.base import AssessmentContext
    from tirdb.modules.m03_sqli import SQLInjectionModule
    from tirdb.modules.m05_privileges import PrivilegeEscalationModule
    from tirdb.modules.m07_encryption import EncryptionDataProtectionModule
    from tirdb.modules.m08_backup import BackupSecurityModule
    from tirdb.modules.m09_audit import AuditLoggingModule

    # 1. Local HTTP server simulating WAF blocking SQLi payloads (403 Cloudflare) while benign passes (200)
    class _WAFHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            q = self.path.lower()
            if any(tok in q for tok in ("'", "%27", "union", "sleep", "or", "%20")):
                body = b"<html>Cloudflare WAF: Request blocked</html>"
                self.send_response(403)
                self.send_header("CF-Ray", "12345")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b'{"item": 1}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, format, *args) -> None:
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WAFHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    waf_url = f"http://127.0.0.1:{httpd.server_address[1]}/search?id=1"

    try:
        # Prepare compressed unencrypted backup, tampered sha256 sidecar, and SQLite backup for isolated restore
        gz_bkp = tmp_path / "dump_backup.sql.gz"
        gz_payload = b"-- mysqldump\nCREATE TABLE cards (id INT, credit_card_pan TEXT, secret_token TEXT);\nINSERT INTO cards VALUES (1, 'sensitive', 'tok');\n"
        with gzip.open(gz_bkp, "wb") as gz:
            gz.write(gz_payload)
        Path(f"{gz_bkp}.sha256").write_text("0" * 64 + "  dump_backup.sql.gz\n", encoding="utf-8")

        sqlite_bkp = tmp_path / "prod_copy.sqlite"
        with sqlite3.connect(sqlite_bkp) as c:
            c.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, password_hash TEXT)")
            c.commit()

        eng = EngagementRecord(
            engagement_id="ENG-AH-CTRLS",
            authorized_targets=["127.0.0.1", waf_url, str(tmp_path)],
            assessment_type=AssessmentType.WHITE_BOX,
            authorization_confirmed=True,
            evidence_directory=str(tmp_path / "ev"),
        )
        tgt = TargetAsset(
            engagement_id="ENG-AH-CTRLS",
            host="127.0.0.1",
            port=5432,
            database_type="postgresql",
            application_endpoints=[waf_url],
            backup_paths=[str(gz_bkp), str(sqlite_bkp)],
            cloud_metadata={"backup_encrypted": False, "backup_retention_days": 3, "kms_key_id": ""},
        )
        # Snapshot with TDE=True (testing ENC-COVERAGE-GAP), Theoretical DEFINER routine without dynamic SQL, and NTP drift
        snap = DatabaseSnapshot(
            engine="postgresql",
            host="127.0.0.1",
            port=5432,
            version="16.4",
            build_edition="PostgreSQL 16.4 Community",
            tls_info=TLSInspectionResult(supported=True, cert_self_signed=True, hostname_matches=True, protocol_version="TLSv1.3", cipher_name="TLS_AES_256_GCM_SHA384", cipher_bits=256),
            auth_info=AuthProbeResult(mechanisms=["scram-sha-256"], authenticated_user="ro_user"),
            users=[
                {"username": "postgres", "is_superuser": True},
                {"username": "ro_user", "is_superuser": False},
            ],
            procedures_and_extensions=[
                {"kind": "routine", "name": "safe_looking_definer", "security_type": "DEFINER", "sql": ""},
            ],
            encryption_settings={"tde_enabled": True, "at_rest_encrypted": True},
            sensitive_columns=[{"schema": "public", "table": "users", "column": "ssn"}],
            audit_settings={"log_connections": "on", "log_disconnections": "on", "log_statement": "ddl", "ntp_synced": False, "retention_days": 30},
        )
        guard = SafetyGuard(
            eng,
            SafetyOptions(
                read_only=True,
                authorization_confirmed=True,
                allow_isolated_restore_test=True,
                max_requests=200,
                rate_limit_rps=100,
            ),
        )
        ctx = AssessmentContext(
            engagement=eng,
            target=tgt,
            connector=None,  # type: ignore[arg-type]
            snapshot=snap,
            safety_guard=guard,
            evidence_dir=tmp_path / "ev",
            intel_manager=CVEIntelManager(storage),
            compliance_mapper=ComplianceMapper(),
            credentials={"username": "ro_user"},
        )

        # Verify SQLi WAF detection without false SQLi confirmed alerts
        sqli_res = SQLInjectionModule().execute(ctx)
        sqli_cids = {f.check_id for f in sqli_res.findings}
        assert "SQLI-WAF-DETECTED" in sqli_cids
        assert "SQLI-ERROR_BASED" not in sqli_cids

        # Verify Theoretical attack path is strictly SUSPECTED (never CONFIRMED)
        priv_res = PrivilegeEscalationModule().execute(ctx)
        priv_by_id = {f.check_id: f for f in priv_res.findings}
        assert "PRIV-THEORETICAL-ATTACK-PATH" in priv_by_id
        assert "PRIV-ESCALATION-PATH" not in priv_by_id
        assert priv_by_id["PRIV-THEORETICAL-ATTACK-PATH"].validation_status == ValidationStatus.SUSPECTED

        # Verify Encryption Coverage Gap even though TDE is enabled
        enc_res = EncryptionDataProtectionModule().execute(ctx)
        assert any(f.check_id == "ENC-COVERAGE-GAP" for f in enc_res.findings)

        # Verify Deep Backup compressed dump + tampered SHA-256 + posture mismatch + isolated in-memory restore
        bkp_res = BackupSecurityModule().execute(ctx)
        bkp_cids = {f.check_id for f in bkp_res.findings}
        assert "BKP-PLAINTEXT-DUMP" in bkp_cids
        assert "BKP-INTEGRITY-MISMATCH" in bkp_cids
        assert "BKP-POSTURE-MISMATCH" in bkp_cids
        assert any(ev.evidence_type == "isolated_backup_restore" for ev in bkp_res.evidence_items)

        # Verify Audit 10-control scorecard + NTP drift finding
        aud_res = AuditLoggingModule().execute(ctx)
        aud_cids = {f.check_id for f in aud_res.findings}
        assert "AUD-TIME-SYNC-DRIFT" in aud_cids
        assert "AUD-MONITORING-GAPS" in aud_cids
    finally:
        httpd.shutdown()
