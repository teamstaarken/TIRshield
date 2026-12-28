"""Tests for TIRweb multi-URL isolation and automated report QA warnings."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

from tirshield.adapters.engines import TIRwebAdapter
from tirshield.config import Settings
from tirshield.models import (
    AdapterExecutionResult,
    EngagementRecord,
    FindingStatus,
    JobExecutionSpec,
    JobStatus,
    Severity,
    UnifiedFinding,
)
from tirshield.reporting import build_report_bundle, render_html_report


def test_tirweb_adapter_split_targets_normalizes_and_dedups(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path)
    adapter = TIRwebAdapter(cfg)
    spec = JobExecutionSpec(
        engagement_id="ENG-MULTI",
        run_id="RUN-1",
        job_id="JOB-1",
        engine_id="tirweb",
        prompt="Scan multi-host",
        targets=["api-sok.example.com", "https://sokv2.example.com"],
        parameters={"target": "sokv2.example.com, https://api-sok.example.com\nhttps://admin.example.com"},
    )
    assert adapter._split_targets(spec) == [
        "https://sokv2.example.com",
        "https://api-sok.example.com",
        "https://admin.example.com",
    ]


def test_tirweb_adapter_executes_multi_targets_in_isolated_subdirs(tmp_path: Path) -> None:
    cfg = Settings(workspace_root=tmp_path)
    adapter = TIRwebAdapter(cfg)
    spec = JobExecutionSpec(
        engagement_id="ENG-MULTI",
        run_id="RUN-1",
        job_id="JOB-1",
        engine_id="tirweb",
        prompt="Scan multi-host",
        parameters={"target": "https://sokv2.example.com\nhttps://api-sok.example.com"},
    )
    seen_dirs: list[tuple[str, str]] = []

    async def fake_super_exec(self, sub_spec: JobExecutionSpec, sub_out: Path, cancel_event=None):
        seen_dirs.append((sub_spec.parameters["target"], sub_out.name))
        sub_out.mkdir(parents=True, exist_ok=True)
        host = sub_spec.parameters["target"]
        return AdapterExecutionResult(
            status=JobStatus.COMPLETED,
            worker_node="local",
            command_preview=f"tirweb scan {host}",
            exit_code=0,
            duration_ms=25,
            report_paths=[str(sub_out / "tirweb_report.json")],
            findings=[
                UnifiedFinding(
                    uid=f"F-{sub_out.name}",
                    engagement_id=sub_spec.engagement_id,
                    run_id=sub_spec.run_id,
                    job_id=sub_spec.job_id,
                    engine_id="tirweb",
                    engine_finding_id=f"WEB-HDR-{sub_out.name}",
                    title=f"Header finding on {host}",
                    severity=Severity.LOW,
                    asset=host,
                    evidence=f"GET {host} missing CSP",
                )
            ],
        )

    out_dir = tmp_path / "run_out"
    with patch("tirshield.adapters.engines.EngineAdapter.execute", new=fake_super_exec):
        result = asyncio.run(adapter.execute(spec, out_dir))

    assert result.status == JobStatus.COMPLETED
    assert result.duration_ms == 50
    assert seen_dirs == [
        ("https://sokv2.example.com", "site_1"),
        ("https://api-sok.example.com", "site_2"),
    ]
    assert len(result.findings) == 2
    assert {f.asset for f in result.findings} == {
        "https://sokv2.example.com",
        "https://api-sok.example.com",
    }
    assert result.error_message == ""


def test_report_bundle_flags_qa_warnings_and_renders_banner() -> None:
    eng = EngagementRecord(id="ENG-QA", name="QA Test", client="Acme")
    findings = [
        UnifiedFinding(
            uid="F-1",
            engagement_id="ENG-QA",
            run_id="RUN-1",
            job_id="JOB-1",
            engine_id="tirweb",
            engine_finding_id="WEB-004",
            title="Cloud origin leak",
            severity=Severity.LOW,
            cvss_score=6.9,
            status=FindingStatus.OPEN,
            asset="https://sokv2.example.com",
            evidence="Captured on https://api-sok.example.com/health; pending re-validation.",
        )
    ]
    bundle = build_report_bundle(eng, [], [], findings)
    warnings = bundle["summary"]["qa_warnings"]
    assert len(warnings) == 3
    msgs = " ".join(w["message"] for w in warnings)
    assert "6.9" in msgs and "Medium" in msgs
    assert "pending re-validation" in msgs
    assert "sokv2.example.com" in msgs and "api-sok.example.com" in msgs

    html_doc = render_html_report(bundle)
    assert "Automated Report QA Warnings (3)" in html_doc
    assert "WEB-004" in html_doc
