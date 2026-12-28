import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tirweb.cli import app
from tirweb.models import ApiEndpoint, ApiInventory, ApiParameter, TIRWebChecklist
from tirweb.platform import (
    TIRwebDatabase,
    TirwebPlatformServer,
    analyze_attack_surface,
    compare_environments,
    compute_posture_summary,
    compute_posture_trends,
    diff_inventories,
    render_dashboard_html,
    run_due_schedules,
    run_regression_retest,
)

runner = CliRunner()


def _sample_payload(target: str = "https://api.example.in", *, include_pan: bool = True, include_cors: bool = True) -> dict:
    results = []
    if include_pan:
        results.append(
            {
                "check_id": "API-CRY-001",
                "module_id": "TIR-API",
                "status": "FAIL",
                "conclusive": True,
                "severity": "High",
                "findings": [
                    {
                        "rule_id": "API-CRY-001:api_sensitive_data:indian_pan:/api/orders",
                        "title": "PAN Exposed on /api/orders",
                        "severity": "High",
                        "confidence": "CONFIRMED",
                        "endpoint": "/api/orders",
                        "method": "GET",
                        "cwe": "CWE-359",
                        "evidence": "Exposed PAN pattern",
                        "remediation": "Mask PAN",
                    }
                ],
            }
        )
    if include_cors:
        results.append(
            {
                "check_id": "API-INF-004",
                "module_id": "TIR-API",
                "status": "FAIL",
                "conclusive": True,
                "severity": "Medium",
                "findings": [
                    {
                        "rule_id": "API-INF-004:httpx_cors:origin_reflection",
                        "title": "Arbitrary CORS Origin Reflection",
                        "severity": "Medium",
                        "confidence": "SIGNAL",
                        "endpoint": "/",
                        "method": "OPTIONS",
                        "cwe": "CWE-942",
                        "evidence": "ACAO reflected",
                        "remediation": "Allowlist origins",
                    }
                ],
            }
        )
    return {
        "tool": "TIRweb",
        "schema_version": "1.0.0",
        "target": target,
        "profile": "bfsi_fintech",
        "assessment_mode": "safe_active",
        "summary": {
            "total": 2,
            "conclusively_assessed": 2,
            "atomic_findings_total": sum(len(r["findings"]) for r in results),
            "fail": len(results),
        },
        "results": results,
    }


class TestPersistenceDeduplicationAndTriage:
    def test_save_dedup_triage_fixed_reopened_and_trends(self, tmp_path: Path) -> None:
        db = TIRwebDatabase(tmp_path / "tirweb.db")
        try:
            p1 = _sample_payload(include_pan=True, include_cors=True)
            # Duplicate same root finding under second check ID to test deduplication
            p1["results"].append(
                {
                    "check_id": "WEB-CRY-003",
                    "module_id": "TIR-CRYPTO",
                    "status": "FAIL",
                    "conclusive": True,
                    "severity": "High",
                    "findings": [
                        {
                            "rule_id": "WEB-CRY-003:api_sensitive_data:indian_pan:/api/orders",
                            "title": "PAN Exposed on /api/orders",
                            "severity": "High",
                            "confidence": "SIGNAL",
                            "endpoint": "/api/orders",
                            "method": "GET",
                            "cwe": "CWE-359",
                            "evidence": "Duplicate signal",
                            "remediation": "Mask PAN",
                        }
                    ],
                }
            )
            res1 = db.save_assessment(p1, client_name="Acme", environment="staging")
            assert res1["deduplicated_findings"] == 2
            assert res1["new_findings"] == 2

            findings = db.list_findings()
            cors_f = next(f for f in findings if "cors" in f["rule_id"])
            pan_f = next(f for f in findings if "indian_pan" in f["rule_id"])

            with pytest.raises(ValueError, match="Justification is required"):
                db.update_finding_triage(cors_f["finding_uid"], status="FALSE_POSITIVE", analyst="Alice", justification="")

            db.update_finding_triage(
                cors_f["finding_uid"],
                status="FALSE_POSITIVE",
                analyst="Alice",
                justification="Intentional public CDN asset",
            )

            # Second scan: PAN fixed, CORS still returned -> CORS stays FALSE_POSITIVE, PAN becomes FIXED
            res2 = db.save_assessment(_sample_payload(include_pan=False, include_cors=True), client_name="Acme", environment="staging")
            assert res2["fixed_findings"] == 1

            updated = {f["finding_uid"]: f for f in db.list_findings()}
            assert updated[cors_f["finding_uid"]]["triage_status"] == "FALSE_POSITIVE"
            assert updated[pan_f["finding_uid"]]["triage_status"] == "FIXED"

            # Third scan: PAN regresses -> transitions to REOPENED
            res3 = db.save_assessment(_sample_payload(include_pan=True, include_cors=True), client_name="Acme", environment="staging")
            assert res3["reopened_findings"] == 1

            trends = compute_posture_trends(db, environment="staging")
            assert trends["assessments_analyzed"] == 3
            assert trends["reopened"] == 1
        finally:
            db.close()


class TestAsmDiffRegressionAndScheduler:
    def test_asm_and_inventory_diff_and_multi_env_comparison(self, tmp_path: Path) -> None:
        db = TIRwebDatabase(tmp_path / "asm.db")
        try:
            v1_inv = ApiInventory(
                target="https://api.example.in",
                api_versions=["v1"],
                endpoints=[
                    ApiEndpoint(
                        path="/api/v1/orders",
                        method="GET",
                        auth_required=True,
                        parameters=[ApiParameter(name="limit", location="query", schema_type="integer")],
                        response_fields=["id", "total"],
                        sources=["openapi:v1.yaml"],
                    ),
                    ApiEndpoint(
                        path="/api/v1/unused",
                        method="GET",
                        auth_required=True,
                        sources=["openapi:v1.yaml"],
                    ),
                ],
            )
            db.upsert_api_asset(
                application="Payments",
                api_name="OrdersAPI",
                environment="staging",
                dev_team="Core",
                api_owner="lead@example.in",
                exposure_level="public",
                criticality="Critical",
                versions=["v1"],
                inventory=v1_inv.model_dump(),
            )

            observed = ApiInventory(
                target="https://api.example.in",
                endpoints=[
                    ApiEndpoint(path="/api/v1/orders", method="GET", sources=["har:traffic.har"]),
                    ApiEndpoint(path="/api/v1/shadow-debug", method="GET", auth_required=False, deprecated=True, sources=["js:app.js"]),
                ],
            )
            asm_report = analyze_attack_surface(db, observed_inventory=observed, environment="staging")
            assert len(asm_report["shadow_apis"]) == 1
            assert asm_report["shadow_apis"][0]["path"] == "/api/v1/shadow-debug"
            assert len(asm_report["deprecated_endpoints"]) == 1
            assert len(asm_report["unused_documented_endpoints"]) == 1

            posture = compute_posture_summary(db, environment="staging")
            assert posture["total_apis"] == 1
            assert posture["authenticated_endpoints"] == 2

            v2_inv = ApiInventory(
                target="https://api.example.in",
                endpoints=[
                    ApiEndpoint(
                        path="/api/v1/orders",
                        method="GET",
                        auth_required=False,
                        parameters=[
                            ApiParameter(name="limit", location="query", schema_type="integer"),
                            ApiParameter(name="includePii", location="query", schema_type="boolean"),
                        ],
                        response_fields=["id", "total", "aadhaar"],
                    ),
                    ApiEndpoint(path="/api/v2/refunds", method="POST", auth_required=True),
                ],
            )
            inv_diff = diff_inventories(v1_inv, v2_inv)
            assert len(inv_diff["new_endpoints"]) == 1
            assert len(inv_diff["removed_endpoints"]) == 1
            assert inv_diff["auth_changes"][0]["risk"] == "REGRESSION"
            assert inv_diff["new_sensitive_fields"][0]["fields"] == ["aadhaar"]

            env_diff = compare_environments(
                _sample_payload(include_pan=False, include_cors=True),
                _sample_payload(include_pan=True, include_cors=True),
                baseline_env="staging",
                comparison_env="production",
            )
            assert len(env_diff["only_in_comparison_env"]) == 1
            assert env_diff["comparison_drift_categories"]["data_exposure"] == 1
        finally:
            db.close()

    async def test_regression_retest_verifies_fixed_vs_vulnerable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/orders":
                return httpx.Response(200, json={"order": "ok"})  # PAN removed -> FIXED!
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)
        checklist = TIRWebChecklist.from_yaml(Path("rules/tirweb_api_v1.yaml"))
        prior = [
            {
                "finding_uid": "uid1",
                "check_id": "API-CRY-001",
                "rule_id": "API-CRY-001:api_sensitive_data:indian_pan_identifier:/api/orders",
                "title": "PAN Exposed",
                "endpoint": "/api/orders",
                "triage_status": "OPEN",
            }
        ]
        retests = await run_regression_retest("https://api.example.in", checklist, prior)
        assert len(retests) == 1
        assert retests[0].retest_status == "FIXED"

    async def test_scheduler_blocks_unconfirmed_prod_and_runs_staging(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orig_client = httpx.AsyncClient

        class MockProbeClient(orig_client):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = httpx.MockTransport(lambda req: httpx.Response(200, json={"ok": True}))
                super().__init__(*args, **kwargs)

        class MockOrchClient(orig_client):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = httpx.MockTransport(lambda req: httpx.Response(404))
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockProbeClient)
        monkeypatch.setattr("tirweb.orchestrator.httpx.AsyncClient", MockOrchClient)
        db = TIRwebDatabase(tmp_path / "sched.db")
        try:
            db.upsert_schedule(
                name="prod_unconfirmed",
                target="https://prod.example.in",
                checklist="rules/tirweb_api_v1.yaml",
                environment="production",
                confirm_authorized=False,
            )
            db.upsert_schedule(
                name="staging_daily",
                target="https://staging.example.in",
                checklist="rules/tirweb_api_v1.yaml",
                environment="staging",
                assessment_mode="passive",
            )
            outcomes = await run_due_schedules(db)
            by_name = {o["schedule"]: o for o in outcomes}
            assert by_name["prod_unconfirmed"]["status"] == "BLOCKED_PROD_GUARD"
            assert by_name["staging_daily"]["status"] == "COMPLETED"
            assert len(db.list_schedule_runs()) == 2
        finally:
            db.close()


class TestDashboardWebServerRbacAndCli:
    async def test_web_server_rbac_and_dashboard_rendering(self, tmp_path: Path) -> None:
        db = TIRwebDatabase(tmp_path / "web.db")
        try:
            db.upsert_user(username="view_u", role="viewer", raw_token="tok_viewer")
            db.upsert_user(username="anal_u", role="analyst", raw_token="tok_analyst")
            db.upsert_user(username="adm_u", role="admin", raw_token="tok_admin")
            db.save_assessment(_sample_payload(), client_name="Demo", environment="staging")
            uid = db.list_findings()[0]["finding_uid"]

            srv = TirwebPlatformServer(db, host="127.0.0.1", port=0)
            port = await srv.start()
            base = f"http://127.0.0.1:{port}"
            try:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    # 1. Dashboard UI HTML loads cleanly
                    ui_resp = await client.get(f"{base}/")
                    assert ui_resp.status_code == 200
                    assert "TIRweb" in ui_resp.text

                    # 2. Unauthenticated API rejected with 401
                    unauth = await client.get(f"{base}/api/posture")
                    assert unauth.status_code == 401

                    # 3. Viewer can read posture, cannot triage (403)
                    v_posture = await client.get(f"{base}/api/posture", headers={"Authorization": "Bearer tok_viewer"})
                    assert v_posture.status_code == 200
                    v_triage = await client.post(
                        f"{base}/api/findings/triage",
                        headers={"Authorization": "Bearer tok_viewer"},
                        json={"finding_uid": uid, "status": "CONFIRMED"},
                    )
                    assert v_triage.status_code == 403

                    # 4. Analyst can triage, cannot create assets (403)
                    a_triage = await client.post(
                        f"{base}/api/findings/triage",
                        headers={"Authorization": "Bearer tok_analyst"},
                        json={"finding_uid": uid, "status": "CONFIRMED", "justification": "Verified"},
                    )
                    assert a_triage.status_code == 200
                    a_asset = await client.post(
                        f"{base}/api/assets",
                        headers={"Authorization": "Bearer tok_analyst"},
                        json={"application": "App", "api_name": "API"},
                    )
                    assert a_asset.status_code == 403

                    # 5. Admin can register assets and schedules
                    adm_asset = await client.post(
                        f"{base}/api/assets",
                        headers={"Authorization": "Bearer tok_admin"},
                        json={"application": "App", "api_name": "API", "api_owner": "sec@example.in"},
                    )
                    assert adm_asset.status_code == 200
            finally:
                await srv.close()

            html_export = render_dashboard_html(db, live_mode=False)
            assert "PAN Exposed on /api/orders" in html_export
        finally:
            db.close()

    def test_phase3_cli_commands(self, tmp_path: Path) -> None:
        db_path = tmp_path / "cli.db"
        dash_html = tmp_path / "dash.html"
        base_json = tmp_path / "base.json"
        curr_json = tmp_path / "curr.json"
        base_json.write_text(json.dumps(_sample_payload(include_pan=False)), encoding="utf-8")
        curr_json.write_text(json.dumps(_sample_payload(include_pan=True)), encoding="utf-8")

        res_scan = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "https://staging.example.in",
                "--checklist",
                "rules/tirweb_api_v1.yaml",
                "--client",
                "CLI DB Test",
                "--dry-run",
                "--db",
                str(db_path),
            ],
        )
        assert res_scan.exit_code == 0
        assert db_path.exists()

        res_dash = runner.invoke(app, ["dashboard", "--db", str(db_path), "--out", str(dash_html)])
        assert res_dash.exit_code == 0
        assert dash_html.exists()

        res_diff = runner.invoke(app, ["diff", "--baseline", str(base_json), "--current", str(curr_json)])
        assert res_diff.exit_code == 0
        assert "Multi-Env Comparison" in res_diff.stdout
