"""End-to-end tests for storage, orchestrator, FastAPI REST API, and unified reporting."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from tirshield.app import create_app
from tirshield.config import Settings
from tirshield.models import FindingStatus, Severity, UnifiedFinding
from tirshield.reporting import (
    build_report_bundle,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    render_sarif_report,
)


def test_api_lifecycle_upload_route_triage_and_exports(tmp_path: Path) -> None:
    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        # Security headers & offline UI served
        home = client.get("/")
        assert home.status_code == 200
        assert "TIRshield" in home.text
        assert "Content-Security-Policy" in home.headers
        assert "cdn." not in home.text.lower()

        health = client.get("/api/health").json()
        assert health["engine_count"] == 15
        assert health["audit_chain_valid"] is True

        engines = client.get("/api/engines").json()
        assert engines["total_count"] == 15

        # Create engagement
        eng = client.post(
            "/api/engagements",
            json={"name": "Q4 Mobile & API", "client": "Acme Corp", "offline_mode": True},
        ).json()
        eng_id = eng["id"]

        # Upload APK artifact
        up = client.post(
            f"/api/engagements/{eng_id}/artifacts",
            files={"file": ("sample.apk", b"PK\x03\x04fakeapk", "application/octet-stream")},
        )
        assert up.status_code == 201
        art = up.json()
        assert art["detected_kind"] == "android_package"

        # Smart routing preview
        route = client.post(
            f"/api/engagements/{eng_id}/route",
            json={"prompt": "Audit this APK and https://api.acme.in", "artifact_ids": [art["id"]]},
        ).json()
        routed_ids = {d["engine_id"] for d in route["decisions"]}
        assert {"tir", "tirweb", "staarken_ai"}.issubset(routed_ids)

        # Trigger offline staarken-ai run (completes cleanly with deterministic fallback)
        run_resp = client.post(
            f"/api/engagements/{eng_id}/runs",
            json={"prompt": "Summarize current engagement", "engine_ids": ["staarken_ai"], "offline_mode": True},
        )
        assert run_resp.status_code == 202
        run_id = run_resp.json()["id"]

        # Seed a unified finding and verify triage + exports
        storage = app.state.storage
        storage.upsert_findings([
            UnifiedFinding(
                uid="FND-TEST-1",
                engagement_id=eng_id,
                run_id=run_id,
                job_id="JOB-X",
                engine_id="tirweb",
                engine_finding_id="API-IAM-001",
                title="Broken Object Level Authorization",
                severity=Severity.CRITICAL,
                status=FindingStatus.OPEN,
                asset="https://api.acme.in",
                location="/api/v1/orders/{id}",
                cwe_ids=["CWE-639"],
                compliance_refs=["OWASP API1:2023"],
                evidence="User B accessed User A order",
                remediation="Enforce server-side object ownership checks.",
            )
        ])

        triaged = client.patch(
            f"/api/engagements/{eng_id}/findings/FND-TEST-1",
            json={"status": "Confirmed", "analyst_note": "Verified in staging"},
        )
        assert triaged.status_code == 200
        assert triaged.json()["status"] == "Confirmed"

        # Exports: html, json, sarif, csv, md
        html_doc = client.get(f"/api/engagements/{eng_id}/report?format=html")
        assert html_doc.status_code == 200
        assert "Broken Object Level Authorization" in html_doc.text
        assert "SHA-256 Provenance Seal" in html_doc.text
        assert "https://cdn" not in html_doc.text.lower()

        bundle = client.get(f"/api/engagements/{eng_id}/report?format=json").json()
        assert len(bundle["provenance_sha256"]) == 64
        assert bundle["summary"]["severity_counts"]["Critical"] == 1

        sarif = client.get(f"/api/engagements/{eng_id}/report?format=sarif").json()
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1

        csv_out = client.get(f"/api/engagements/{eng_id}/report?format=csv").text
        assert "API-IAM-001" in csv_out

        md_out = client.get(f"/api/engagements/{eng_id}/report?format=md").text
        assert "# TIRshield Unified Security Assessment Report" in md_out

        # Hash chain integrity remains valid after all mutations
        ok, count = storage.verify_audit_chain()
        assert ok is True
        assert count >= 4


def test_report_renderers_escape_html_and_seal_provenance(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path, data_dir=tmp_path / "data")
    app = create_app(cfg)
    storage = app.state.storage
    eng = storage.create_engagement(name="XSS <script> Test", client="Client & Co")
    f = UnifiedFinding(
        uid="U1",
        engagement_id=eng.id,
        run_id="R1",
        job_id="J1",
        engine_id="tirscr",
        title="Reflected <img src=x onerror=alert(1)>",
        severity=Severity.HIGH,
        evidence="<script>alert(1)</script>",
    )
    bundle = build_report_bundle(eng, [], [], [f])
    rendered = render_html_report(bundle)
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered
    assert len(render_sarif_report(bundle)["runs"][0]["results"]) == 1
    assert "U1" in render_csv_report(bundle)
    assert "Reflected" in render_markdown_report(bundle)
    assert "IST" in rendered


def test_format_ist_converts_utc_properly() -> None:
    from tirshield.models import format_ist

    assert format_ist("2026-12-26T09:47:12+00:00") == "26 Dec 2026, 15:17:12 IST"
    assert format_ist("2026-12-26T09:47:12Z") == "26 Dec 2026, 15:17:12 IST"


async def test_orchestrator_runs_scanners_then_staarken_ai_synthesis(tmp_path: Path) -> None:
    from unittest.mock import AsyncMock

    from tirshield.adapters.registry import create_default_registry
    from tirshield.models import AdapterExecutionResult, JobStatus, RunStatus
    from tirshield.orchestrator import OrchestrationEngine
    from tirshield.storage import TIRshieldStorage

    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    storage = TIRshieldStorage(cfg.db_path, cfg.audit_log_path)
    reg = create_default_registry(cfg)
    eng = storage.create_engagement(name="Multi-Engine Run", client="Demo Bank")

    # Mock tirweb returning one real finding while staarken_ai synthesizes offline
    tirweb_adapter = reg.get("tirweb")
    fake_finding = UnifiedFinding(
        uid="FND-ORCH-1",
        engagement_id=eng.id,
        run_id="PENDING",
        job_id="PENDING",
        engine_id="tirweb",
        engine_finding_id="WEB-001",
        title="Missing Strict-Transport-Security",
        severity=Severity.HIGH,
        asset="https://demo.bank",
        location="https://demo.bank",
        cwe_ids=["CWE-319"],
    )
    tirweb_adapter.execute = AsyncMock(  # type: ignore[method-assign]
        return_value=AdapterExecutionResult(
            status=JobStatus.COMPLETED,
            worker_node="local",
            command_preview="tirweb scan --target https://demo.bank",
            exit_code=0,
            duration_ms=42,
            findings=[fake_finding],
        )
    )

    orch = OrchestrationEngine(cfg, storage, reg)
    run, jobs, plan = orch.prepare_run(
        engagement_id=eng.id,
        prompt="Assess https://demo.bank and summarize",
        artifacts=[],
        engine_ids=["tirweb", "staarken_ai"],
        offline_mode=True,
        authorized=False,
    )
    final_run = await orch.execute_run(run, jobs, plan, [])
    assert final_run.status == RunStatus.COMPLETED
    assert final_run.total_findings == 1
    assert final_run.severity_counts["High"] == 1
    assert "Missing Strict-Transport-Security" in final_run.ai_summary
    assert "Severity.HIGH" not in final_run.ai_summary
    assert "High: 1" in final_run.ai_summary
    assert final_run.ai_provider == "offline-deterministic-fallback"


def test_macos_worker_auth_and_health(monkeypatch) -> None:
    from tirshield.worker_macos import app as worker_app

    monkeypatch.setenv("TIRSHIELD_WORKER_TOKEN", "strong-worker-token")
    with TestClient(worker_app) as client:
        assert client.get("/health").status_code == 200
        # Missing bearer token -> 401
        r_missing = client.post(
            "/api/v1/tir-ios/scan",
            files={"artifact": ("app.ipa", b"ipa", "application/octet-stream")},
        )
        assert r_missing.status_code == 401
        # Wrong bearer token -> 403
        r_bad = client.post(
            "/api/v1/tir-ios/scan",
            headers={"Authorization": "Bearer wrong"},
            files={"artifact": ("app.ipa", b"ipa", "application/octet-stream")},
        )
        assert r_bad.status_code == 403


def test_catalog_validate_path_workflow_plan_and_pdf_export(tmp_path: Path) -> None:
    sample_dir = tmp_path / "repo"
    sample_dir.mkdir()
    sample_file = sample_dir / "app.py"
    sample_file.write_text("print('hi')\n", encoding="utf-8")

    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        # 1. 12-card catalog endpoint
        cat = client.get("/api/tools/catalog").json()
        assert cat["total_count"] == 15
        ids = [t["engine_id"] for t in cat["tools"]]
        assert set(ids) == {"siig", "tirwifi", "tircloud", "tirdb", "tirinfra", "tirfirewall", "tirad", "tirscr", "tirweb", "tir", "tir_ios", "tirtcp", "tirllm", "tirai", "staarken_ai"}

        # 2. Validate local path API
        ok_file = client.post("/api/validate-path", json={"path": str(sample_file), "expect": "file"}).json()
        assert ok_file["exists"] is True and ok_file["valid"] is True and ok_file["kind"] == "file" and len(ok_file["sha256"]) == 64
        ok_dir = client.post("/api/validate-path", json={"path": str(sample_dir), "expect": "dir"}).json()
        assert ok_dir["exists"] is True and ok_dir["valid"] is True and ok_dir["kind"] == "dir"
        missing = client.post("/api/validate-path", json={"path": str(tmp_path / "nope.apk"), "expect": "file"}).json()
        assert missing["exists"] is False

        # 3. Synchronized workflow plan ordering & hand-offs
        wf = client.post(
            "/api/workflow/plan",
            json={"engine_ids": ["tirweb", "siig", "tirscr", "tirdb"], "include_llm_synthesis": True},
        ).json()
        assert wf["ordered_engines"] == ["siig", "tirdb", "tirscr", "tirweb", "staarken_ai"]
        handoff_pairs = {(h["from"], h["to"]) for h in wf["handoffs"]}
        assert ("siig", "tirweb") in handoff_pairs
        assert ("tirscr", "tirweb") in handoff_pairs
        assert ("tirscr", "staarken_ai") in handoff_pairs

        # 4. Real HTML (inline) + PDF (WeasyPrint) export verification
        eng = client.post("/api/engagements", json={"name": "Workflow PDF Check", "client": "Acme Bank"}).json()
        pdf_resp = client.get(f"/api/engagements/{eng['id']}/report?format=pdf")
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"] == "application/pdf"
        assert pdf_resp.content.startswith(b"%PDF-")

        html_resp = client.get(f"/api/engagements/{eng['id']}/report?format=html&inline=true")
        assert html_resp.status_code == 200
        assert "inline;" in html_resp.headers.get("content-disposition", "")


async def test_phase_synchronized_handoff_and_secret_scrubbing(tmp_path: Path) -> None:
    from unittest.mock import AsyncMock

    from tirshield.adapters.registry import create_default_registry
    from tirshield.catalog import sanitize_engine_params
    from tirshield.models import AdapterExecutionResult, JobStatus, RunStatus
    from tirshield.orchestrator import OrchestrationEngine
    from tirshield.storage import TIRshieldStorage

    # Password redaction helper check
    scrubbed = sanitize_engine_params({"tirdb": {"target": "10.0.0.1", "password": "SuperSecretPassword!"}})
    assert scrubbed["tirdb"]["password"] == "[REDACTED]"

    src_dir = tmp_path / "src_repo"
    src_dir.mkdir()
    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    storage = TIRshieldStorage(cfg.db_path, cfg.audit_log_path)
    reg = create_default_registry(cfg)
    eng = storage.create_engagement(name="Sync Handoff Test", client="Demo")

    call_order: list[str] = []
    seen_web_source_path: list[str] = []

    async def fake_siig(spec, out_dir, cancel_event=None):
        call_order.append("siig")
        return AdapterExecutionResult(status=JobStatus.COMPLETED, exit_code=0, duration_ms=5)

    async def fake_scr(spec, out_dir, cancel_event=None):
        call_order.append("tirscr")
        return AdapterExecutionResult(status=JobStatus.COMPLETED, exit_code=0, duration_ms=5)

    async def fake_web(spec, out_dir, cancel_event=None):
        call_order.append("tirweb")
        seen_web_source_path.append(str(spec.parameters.get("source_path") or ""))
        return AdapterExecutionResult(status=JobStatus.COMPLETED, exit_code=0, duration_ms=5)

    reg.get("siig").execute = AsyncMock(side_effect=fake_siig)  # type: ignore[method-assign]
    reg.get("tirscr").execute = AsyncMock(side_effect=fake_scr)  # type: ignore[method-assign]
    reg.get("tirweb").execute = AsyncMock(side_effect=fake_web)  # type: ignore[method-assign]

    orch = OrchestrationEngine(cfg, storage, reg)
    run, jobs, plan = orch.prepare_run(
        engagement_id=eng.id,
        prompt="",
        artifacts=[],
        engine_ids=["tirweb", "tirscr", "siig"],
        offline_mode=True,
        authorized=False,
        include_llm_synthesis=True,
        engine_params={
            "siig": {"domain": "example.com"},
            "tirscr": {"target_dir": str(src_dir)},
            "tirweb": {"target": "https://example.com"},
        },
    )
    final_run = await orch.execute_run(
        run,
        jobs,
        plan,
        [],
        engine_params={
            "siig": {"domain": "example.com"},
            "tirscr": {"target_dir": str(src_dir)},
            "tirweb": {"target": "https://example.com"},
        },
    )
    assert final_run.status == RunStatus.COMPLETED
    assert call_order == ["siig", "tirscr", "tirweb"]
    assert seen_web_source_path == [str(src_dir)]
    assert final_run.workflow_plan["llm_synthesis_enabled"] is True
    assert final_run.ai_summary != ""


def test_delete_engagement_removes_db_and_folder_safely(tmp_path: Path) -> None:
    cfg = Settings(
        workspace_root=tmp_path / "ws",
        data_dir=tmp_path / "data",
        ollama_url="http://127.0.0.1:1",
        staarken_ai_url="http://127.0.0.1:1",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        eng_a = client.post("/api/engagements", json={"name": "Delete Me", "client": "Acme"}).json()
        eng_b = client.post("/api/engagements", json={"name": "Keep Me", "client": "Beta"}).json()

        dir_a = cfg.engagements_dir / eng_a["id"] / "uploads"
        dir_b = cfg.engagements_dir / eng_b["id"] / "uploads"
        dir_a.mkdir(parents=True)
        dir_b.mkdir(parents=True)
        (dir_a / "sample.txt").write_text("temp", encoding="utf-8")
        (dir_b / "keep.txt").write_text("stay", encoding="utf-8")

        # Delete with delete_files=true removes DB entry + folder, leaving sibling intact
        resp = client.delete(f"/api/engagements/{eng_a['id']}?delete_files=true")
        assert resp.status_code == 200
        assert resp.json() == {"deleted": True, "files_deleted": True}
        assert not (cfg.engagements_dir / eng_a["id"]).exists()
        assert (dir_b / "keep.txt").exists()
        assert client.get(f"/api/engagements/{eng_a['id']}").status_code == 404

        # Delete with delete_files=false removes DB row but preserves folder on disk
        resp_b = client.delete(f"/api/engagements/{eng_b['id']}?delete_files=false")
        assert resp_b.status_code == 200
        assert resp_b.json() == {"deleted": True, "files_deleted": False}
        assert (dir_b / "keep.txt").exists()

        # Unknown engagement returns 404 and audit chain remains intact
        assert client.delete("/api/engagements/ENG-DOESNOTEXIST").status_code == 404
        health = client.get("/api/health").json()
        assert health["audit_chain_valid"] is True

        # UI contains delete button wiring & bumped cache-bust version
        html = client.get("/").text
        assert "app.js?v=1.8.0" in html
        assert "styles.css?v=1.8.0" in html
        js = Path("tirshield/web/static/app.js").read_text(encoding="utf-8")
        assert "eng-del-btn" in js and "window.confirm(" in js and "delete_files=true" in js

