"""Tests for TIRshield finding merging, PoC rendering, HTML->PDF fallback, native report download, and upgraded TIR/TIRweb/SIIG adapters."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from tirshield.adapters.base import EngineAdapter
from tirshield.adapters.registry import create_default_registry
from tirshield.app import create_app
from tirshield.config import DEFAULT_ENGINE_FOLDERS, Settings
from tirshield.models import (
    ArtifactRecord,
    EngineExecutionMode,
    FindingStatus,
    JobExecutionSpec,
    JobStatus,
    Severity,
    UnifiedFinding,
)
from tirshield.normalizer import consolidate_findings_by_rule, normalize_payload
from tirshield.reporting import (
    build_report_bundle,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    write_pdf_report,
)
from tirshield.storage import TIRshieldStorage


def test_consolidate_preserves_distinct_titles_and_merges_repeated_endpoints() -> None:
    findings = [
        UnifiedFinding(
            uid="u1", engagement_id="E1", run_id="R1", job_id="J1", engine_id="tir",
            engine_finding_id="AND-PLAT-08", title="Exported Unprotected Activity: com.a.ActOne",
            severity=Severity.HIGH, status=FindingStatus.CONFIRMED,
            asset="com.a.ActOne", location="com.a.ActOne",
            evidence="Exported without permission", poc_command="adb shell am start -n com.a/.ActOne",
            poc_expected="Denied", retest_procedure="Re-scan APK",
        ),
        UnifiedFinding(
            uid="u2", engagement_id="E1", run_id="R1", job_id="J1", engine_id="tir",
            engine_finding_id="AND-PLAT-08", title="Exported Unprotected Activity: com.a.ActTwo",
            severity=Severity.HIGH, status=FindingStatus.CONFIRMED,
            asset="com.a.ActTwo", location="com.a.ActTwo",
            evidence="Exported without permission", poc_command="adb shell am start -n com.a/.ActTwo",
        ),
        UnifiedFinding(
            uid="u3", engagement_id="E1", run_id="R1", job_id="J1", engine_id="tirweb",
            engine_finding_id="API-004", title="Missing rate limit on login",
            severity=Severity.MEDIUM, status=FindingStatus.OPEN,
            asset="https://app.test", location="https://app.test/login",
        ),
        UnifiedFinding(
            uid="u4", engagement_id="E1", run_id="R1", job_id="J1", engine_id="tirweb",
            engine_finding_id="API-004", title="Unbounded page size on search",
            severity=Severity.MEDIUM, status=FindingStatus.OPEN,
            asset="https://app.test", location="https://app.test/search",
        ),
    ]
    merged = consolidate_findings_by_rule(findings)
    assert len(merged) == 3

    act = next(f for f in merged if f.engine_id == "tir")
    assert act.occurrence_count == 2
    assert "2 occurrences" in act.title
    assert act.affected_locations == ["com.a.ActOne", "com.a.ActTwo"]
    assert "adb shell am start -n com.a/.ActOne" in act.poc_command
    assert act.poc_expected == "Denied"
    assert act.retest_procedure == "Re-scan APK"


def test_normalize_tir_and_render_html_pdf_md_csv_with_poc(tmp_path: Path) -> None:
    payload = {
        "package_name": "com.demo.app",
        "findings": [
            {
                "check_id": "AND-PLAT-08",
                "title": "Exported Unprotected Activity: com.demo.A",
                "severity": "High",
                "status": "Fail",
                "affected_component": "com.demo.A",
                "evidence": "exported=true",
                "remediation": "Restrict exported flag.",
                "poc_preconditions": "Authorized emulator",
                "poc_command": "adb shell am start -n com.demo/.A",
                "poc_expected": "SecurityException",
                "poc_observed": "Launched without auth",
                "reproduction_sequence": ["adb shell pm list packages", "adb shell am start -n com.demo/.A"],
                "retest_procedure": "Re-run scan after setting android:exported=false",
                "remediation_example": 'android:exported="false"',
            },
            {
                "check_id": "AND-PLAT-08",
                "title": "Exported Unprotected Activity: com.demo.B",
                "severity": "High",
                "status": "Fail",
                "affected_component": "com.demo.B",
                "evidence": "exported=true",
                "remediation": "Restrict exported flag.",
            },
        ],
    }
    norm = normalize_payload("tir", payload, engagement_id="ENG-T", run_id="RUN-T", job_id="JOB-T")
    assert len(norm) == 2
    assert norm[0].poc_command == "adb shell am start -n com.demo/.A"

    db = tmp_path / "t.db"
    storage = TIRshieldStorage(db, tmp_path / "audit.jsonl")
    eng = storage.create_engagement(name="Test Merge", client="Client")
    norm_for_eng = [f.model_copy(update={"engagement_id": eng.id}) for f in norm]
    storage.upsert_findings(norm_for_eng)
    loaded = storage.list_findings(eng.id)
    assert any(x.poc_command == "adb shell am start -n com.demo/.A" for x in loaded)

    bundle = build_report_bundle(eng, [], [], norm)
    assert bundle["summary"]["raw_finding_count"] == 2
    assert bundle["summary"]["merged_duplicates"] == 1
    assert bundle["summary"]["total_findings"] == 1

    html = render_html_report(bundle)
    assert "Merged: 2x" in html
    assert "Safe Proof of Concept" in html
    assert "adb shell am start -n com.demo/.A" in html
    assert "com.demo.B" in html
    assert "retest" in html.lower()

    md = render_markdown_report(bundle)
    assert "adb shell am start -n com.demo/.A" in md
    assert "Merged 2x" in md

    csv_text = render_csv_report(bundle)
    assert "occurrence_count" in csv_text and "poc_command" in csv_text

    pdf_out = tmp_path / "report.pdf"
    write_pdf_report(html, pdf_out)
    assert pdf_out.exists() and pdf_out.stat().st_size > 1000
    assert pdf_out.read_bytes().startswith(b"%PDF-")


def test_adapter_execute_auto_generates_pdf_companion_from_html(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    eng_dir = cfg.workspace_root / "Dummy"
    eng_dir.mkdir(parents=True)

    class _DummyAdapter(EngineAdapter):
        engine_id = "tir"
        category = "Test"
        execution_mode = EngineExecutionMode.CLI_SUBPROCESS

        @property
        def display_name(self) -> str:
            return "Dummy Test Engine"

        @property
        def engine_dir(self) -> Path:
            return eng_dir

        def resolve_runtime(self):
            from tirshield.models import EngineStatus
            return sys.executable, None, EngineStatus.READY, "ok"

        def build_command(self, spec: JobExecutionSpec, output_dir: Path):
            html_file = output_dir / "dummy.html"
            json_file = output_dir / "dummy.json"
            script = (
                "from pathlib import Path; "
                f"Path({str(html_file)!r}).write_text('<html><body><h1>Hello PDF</h1></body></html>', encoding='utf-8'); "
                f"Path({str(json_file)!r}).write_text('{{\"findings\": []}}', encoding='utf-8')"
            )
            return [sys.executable, "-c", script], eng_dir, [json_file, html_file], None

    spec = JobExecutionSpec(
        job_id="J1", run_id="R1", engagement_id="E1", client="C", prompt="p",
    )
    out_dir = tmp_path / "out"
    res = asyncio.run(_DummyAdapter(cfg).execute(spec, out_dir))
    assert res.status == JobStatus.COMPLETED
    pdf_file = out_dir / "dummy.pdf"
    assert pdf_file.exists() and pdf_file.read_bytes().startswith(b"%PDF-")
    assert str(pdf_file) in res.report_paths


def test_native_job_report_endpoint_streams_and_blocks_traversal(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=WORKSPACE_ROOT, data_dir=tmp_path / "data")
    app = create_app(cfg)
    storage: TIRshieldStorage = app.state.storage
    eng = storage.create_engagement(name="DL Test", client="Client")
    from tirshield.models import JobRecord, RunRecord
    run = storage.create_run(
        RunRecord(id="RUN-DL", engagement_id=eng.id, prompt="scan", selected_engines=["tir"])
    )

    safe_dir = cfg.engagements_dir / eng.id / "runs" / run.id / "tir"
    safe_dir.mkdir(parents=True)
    safe_html = safe_dir / "tir_report.html"
    safe_html.write_text("<html><body>native tir</body></html>", encoding="utf-8")
    outside_secret = tmp_path / "secret.txt"
    outside_secret.write_text("TOP_SECRET", encoding="utf-8")

    job = JobRecord(
        id="JOB-DL", run_id=run.id, engagement_id=eng.id, engine_id="tir",
        display_name="TIR", status=JobStatus.COMPLETED,
        report_paths=[str(safe_html), str(outside_secret)],
    )
    storage.create_job(job)

    client = TestClient(app)
    r_ok = client.get(f"/api/runs/{run.id}/jobs/{job.id}/report/0?inline=true")
    assert r_ok.status_code == 200
    assert "native tir" in r_ok.text

    r_block = client.get(f"/api/runs/{run.id}/jobs/{job.id}/report/1")
    assert r_block.status_code == 403
    assert "TOP_SECRET" not in r_block.text


def test_upgraded_tir_tirweb_siig_adapters_emit_html_pdf_and_actions(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path / "ws", data_dir=tmp_path / "data")
    for _, (folder, _) in DEFAULT_ENGINE_FOLDERS.items():
        (cfg.workspace_root / folder).mkdir(parents=True, exist_ok=True)
    apk = ArtifactRecord(
        id="A1", engagement_id="E1", original_name="t.apk", stored_path=str(tmp_path / "t.apk"),
        extension=".apk", size_bytes=10, sha256="0" * 64, detected_kind="android_package",
    )
    env_overrides = {f"TIRSHIELD_{eid.upper()}_PYTHON": sys.executable for eid in DEFAULT_ENGINE_FOLDERS}
    with patch.dict("os.environ", env_overrides):
        reg = create_default_registry(cfg)
        out = tmp_path / "out"

        argv, _, reports, _ = reg.get("tir").build_command(
            JobExecutionSpec(job_id="J1", run_id="R1", engagement_id="E1", client="C", prompt="p", artifacts=[apk]),
            out,
        )
        assert "--html-out" in argv and "--pdf-out" in argv and "--sarif-out" in argv
        assert "--openapi-output" in argv and "--api-config-output" in argv
        assert any(p.name == "tir_report.pdf" for p in reports)

        argv_sbom, _, _, _ = reg.get("tir").build_command(
            JobExecutionSpec(job_id="J2", run_id="R1", engagement_id="E1", client="C", prompt="p", artifacts=[apk], parameters={"action": "sbom", "sbom_format": "spdx"}),
            out,
        )
        assert "sbom" in argv_sbom and "spdx" in argv_sbom

        argv_web, _, _, _ = reg.get("tirweb").build_command(
            JobExecutionSpec(job_id="J3", run_id="R1", engagement_id="E1", client="C", prompt="p", targets=["https://app.test"], offline_mode=False, authorized=True, parameters={"allow_active_injection": True}),
            out,
        )
        assert "--csv-out" in argv_web and "--allow-active-injection" in argv_web

        argv_siig, _, _, _ = reg.get("siig").build_command(
            JobExecutionSpec(job_id="J4", run_id="R1", engagement_id="E1", client="C", prompt="p", parameters={"domain": "example.com", "username": "alice", "opsec_hash_only": True}),
            out,
        )
        assert "both" in argv_siig and "--username" in argv_siig and "--opsec-hash-only" in argv_siig

        html_idx = (WORKSPACE_ROOT / "tirshield" / "web" / "templates" / "index.html").read_text(encoding="utf-8")
        assert "14-Engine Workbench" in html_idx
        assert "styles.css?v=1.5.0" in html_idx and "app.js?v=1.5.0" in html_idx


WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
