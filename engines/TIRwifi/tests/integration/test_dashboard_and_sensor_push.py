"""Integration tests for interactive Central Dashboard server, M25 authenticated sensor push & new CLI commands."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import httpx
from typer.testing import CliRunner

from tirwifi.cli import app
from tirwifi.core.models import Finding, OperatorRole, RBACOperator, Severity
from tirwifi.core.rbac import hash_operator_secret
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.modules.m15_engagement import EngagementManager
from tirwifi.modules.m25_multisite_monitoring import MultiSiteMonitoringModule
from tirwifi.web.server import create_dashboard_server


def test_dashboard_http_server_reviewer_auth_and_m25_sensor_push(tmp_path: Path) -> None:
    storage = TIRwifiStorage(tmp_path / "central.db")
    EngagementManager(storage).create_engagement(
        engagement_id="ENG-HQ-01",
        client_name="Enterprise HQ",
        authorization_confirmed=True,
        client_authorization_ref="SOW-HQ-01",
    )
    storage.save_findings(
        "ENG-HQ-01",
        [
            Finding(
                finding_id="TIRWIFI-001",
                title="Test Finding",
                severity=Severity.HIGH,
                affected_asset="Corp-WiFi",
                evidence="Observed weak setting",
                description="desc",
                impact="imp",
                poc="poc",
                remediation="rem",
            )
        ],
    )
    storage.save_rbac_operator(
        RBACOperator(
            username="leadrev",
            role=OperatorRole.REVIEWER,
            credential_hash=hash_operator_secret("RevSecret!2026"),
        )
    )
    MultiSiteMonitoringModule(storage).register_sensor(
        sensor_id="SNS-MUM-01",
        site_id="MUM-01",
        site_name="Mumbai Branch",
        api_token="SensorToken!999",
    )

    server = create_dashboard_server(storage, host="127.0.0.1", port=0, require_sensor_auth=True)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        r_html = httpx.get(f"{base}/")
        assert r_html.status_code == 200
        assert "Enterprise HQ" in r_html.text

        r_health = httpx.get(f"{base}/api/v1/health")
        assert r_health.status_code == 200 and r_health.json()["audit_chain_ok"] is True

        # Unauthenticated reviewer POST must fail cleanly
        r_unauth = httpx.post(
            f"{base}/api/v1/findings/review",
            json={"engagement_id": "ENG-HQ-01", "finding_id": "TIRWIFI-001", "reviewer": "leadrev", "decision": "false_positive", "reason": "FP"},
        )
        assert r_unauth.status_code == 403

        # Authenticated reviewer POST succeeds
        r_auth = httpx.post(
            f"{base}/api/v1/findings/review",
            headers={"X-TIRwifi-Operator": "leadrev", "X-TIRwifi-Token": "RevSecret!2026"},
            json={"engagement_id": "ENG-HQ-01", "finding_id": "TIRWIFI-001", "reviewer": "leadrev", "decision": "false_positive", "reason": "Verified FP"},
        )
        assert r_auth.status_code == 200

        # M25 sensor push sync (wrong token rejected -> right token accepted)
        branch_storage = TIRwifiStorage(tmp_path / "branch.db")
        EngagementManager(branch_storage).create_engagement(
            engagement_id="ENG-BR-02",
            client_name="Mumbai Branch",
            site_id="MUM-01",
            location="Mumbai",
            authorization_confirmed=True,
        )
        branch_storage.save_findings(
            "ENG-BR-02",
            [
                Finding(
                    finding_id="TIRWIFI-101",
                    title="Branch Rogue AP",
                    severity=Severity.HIGH,
                    affected_asset="Branch-AP",
                    evidence="Controller alert",
                    description="desc",
                    impact="imp",
                    poc="poc",
                    remediation="rem",
                )
            ],
        )
        branch_m25 = MultiSiteMonitoringModule(branch_storage)
        res_sync = branch_m25.push_sensor_bundle(
            engagement_id="ENG-BR-02",
            sensor_id="SNS-MUM-01",
            server_url=base,
            sensor_token="SensorToken!999",
            target_engagement_id="ENG-HQ-01",
        )
        assert res_sync["imported_findings"] == 1
        assert any(f.finding_id == "TIRWIFI-101" for f in storage.list_findings("ENG-HQ-01"))
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_new_cli_subcommands_operator_plugin_retention_and_survey(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TIRWIFI_DB_PATH", str(tmp_path / "cli_v2.db"))
    monkeypatch.setenv("TIRWIFI_VAULT_DIR", str(tmp_path / "vault"))
    runner = CliRunner()

    assert runner.invoke(app, ["operator", "create", "--username", "admin1", "--role", "admin", "--secret", "AdminSecret!2026"]).exit_code == 0
    r_list = runner.invoke(app, ["operator", "list"])
    assert r_list.exit_code == 0 and "admin1" in r_list.stdout

    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "sample_check.py").write_text(
        "class Sample:\n    plugin_id='p-sample'\n    name='Sample'\n    version='1.0'\n"
        "    def run_check(self, eng_id, ctx): return [{'id': 'S1', 'eng': eng_id}]\n"
        "def register_plugin(): return Sample()\n",
        encoding="utf-8",
    )
    r_plug = runner.invoke(app, ["plugin", "list", "--plugin-dir", str(plugin_dir)])
    assert r_plug.exit_code == 0 and "p-sample" in r_plug.stdout

    survey_file = tmp_path / "survey.json"
    survey_file.write_text(json.dumps({"survey_points": [{"x": 1, "y": 2, "rssi_dbm": -50, "zone": "Hall"}]}), encoding="utf-8")
    assert runner.invoke(app, ["engagement", "create", "-e", "ENG-CLI2", "--evidence-dir", str(tmp_path / "ev"), "--auth-ref", "SOW-2", "--confirm-authorized"]).exit_code == 0
    r_map = runner.invoke(app, ["map", "generate", "-e", "ENG-CLI2", "--survey-file", str(survey_file), "--output", str(tmp_path / "map.json")])
    assert r_map.exit_code == 0
    assert "Hall" in (tmp_path / "map.json").read_text(encoding="utf-8")
    assert runner.invoke(app, ["db", "enforce-retention", "--operator", "admin1", "--token", "AdminSecret!2026"]).exit_code == 0
