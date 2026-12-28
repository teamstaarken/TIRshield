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


def test_enhanced_bundle_qa_and_owasp_2025_normalization() -> None:
    from tirshield.normalizer import _make_finding

    f_norm = _make_finding(
        engagement_id="ENG-QA",
        run_id="RUN-1",
        job_id="JOB-1",
        engine_id="tirinfra",
        engine_finding_id="PROTO-TLS-006",
        title="Weak Diffie-Hellman Key Exchange (1024-bit group)",
        severity="Medium",
        asset="192.0.2.11:8443",
        cwe_ids=["CWE-326"],
    )
    assert "OWASP Top 10:2025: A04:2025 Cryptographic Failures" in f_norm.compliance_refs

    eng = EngagementRecord(id="ENG-QA2", name="QA2", client="Acme")
    findings = [
        UnifiedFinding(
            uid="F-DUP1",
            engagement_id="ENG-QA2",
            run_id="RUN-1",
            job_id="JOB-1",
            engine_id="tirweb",
            engine_finding_id="API-004",
            title="GraphQL Server-Side Panic Triggered by Malformed Input",
            severity=Severity.HIGH,
            asset="",
            description="CaseLog PDF generated for another user and downloaded unauthenticated (CVSS v3.1: 6.5).",
        ),
        UnifiedFinding(
            uid="F-DUP2",
            engagement_id="ENG-QA2",
            run_id="RUN-1",
            job_id="JOB-1",
            engine_id="tirweb",
            engine_finding_id="API-004",
            title="Missing headers",
            severity=Severity.LOW,
            asset="https://example.com",
            description="[What the issue is - 2 to 4 sentences.]",
        ),
    ]
    bundle = build_report_bundle(eng, [], [], findings)
    msgs = " | ".join(w["message"] for w in bundle["summary"]["qa_warnings"])
    assert "Duplicate finding ID" in msgs
    assert "blank" in msgs
    assert "panic" in msgs
    assert "placeholder" in msgs
    assert "6.5" in msgs and "Medium" in msgs

    # Mixed OWASP 2021 vs 2025 + repeated identical URL across 5 findings
    mixed_findings = [
        UnifiedFinding(
            uid=f"FM-{i}",
            engagement_id="ENG-QA3",
            run_id="RUN-1",
            job_id="JOB-1",
            engine_id="tirweb",
            engine_finding_id=f"S-{i}",
            title=f"Item {i}",
            severity=Severity.LOW,
            asset="https://netmail.example.com/suadmin/login",
            compliance_refs=["A05:2021" if i == 0 else "A02:2025"],
        )
        for i in range(5)
    ]
    b3 = build_report_bundle(EngagementRecord(id="ENG-QA3", name="QA3", client="Acme"), [], [], mixed_findings)
    m3 = " | ".join(w["message"] for w in b3["summary"]["qa_warnings"])
    assert "mixes OWASP Top 10:2021 and Top 10:2025" in m3
    assert "share identical affected URL" in m3
    f_csrf = _make_finding(
        engagement_id="ENG-QA3", run_id="RUN-1", job_id="JOB-1",
        engine_id="tirweb", engine_finding_id="CSRF-1", title="GET Logout CSRF",
        severity="Medium", asset="https://a.example.com", cwe_ids=["CWE-352", "CWE-598"],
    )
    assert "OWASP Top 10:2025: A01:2025 Broken Access Control" in f_csrf.compliance_refs
    assert "OWASP Top 10:2025: A04:2025 Cryptographic Failures" in f_csrf.compliance_refs
