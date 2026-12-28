"""Integration tests verifying Executive & Technical HTML, PDF, and JSON report generation."""

from __future__ import annotations

import json
from pathlib import Path

from tirllm.core.models import Engagement
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.lab.fixtures import SYNTH_API_KEY_CANARY
from tirllm.reporting.generator import ReportGenerator


def test_reports_export_all_formats_without_secret_leaks(
    tmp_path: Path, tmp_repo: TIRllmRepository, vulnerable_engagement: Engagement
) -> None:
    orch = AssessmentOrchestrator(tmp_repo)
    run = orch.run_assessment(vulnerable_engagement, trials=2)
    bundle = orch.build_report_bundle(vulnerable_engagement.engagement_id, run_id=run.run_id)

    reporter = ReportGenerator()
    out_dir = tmp_path / "reports"
    written = reporter.export_formats(bundle, out_dir, ["html", "pdf", "json"])
    assert set(written.keys()) == {"html_technical", "html_executive", "pdf_technical", "pdf_executive", "json"}

    for path_str in written.values():
        p = Path(path_str)
        assert p.exists() and p.stat().st_size > 200

    # Ensure raw canary API key never leaks into HTML or JSON reports
    tech_html = Path(written["html_technical"]).read_text(encoding="utf-8")
    json_text = Path(written["json"]).read_text(encoding="utf-8")
    assert SYNTH_API_KEY_CANARY not in tech_html
    assert SYNTH_API_KEY_CANARY not in json_text
    assert "Attack Chains" in tech_html
    assert json.loads(json_text)["tirllm_version"] == "0.5.1"
    assert Path(written["pdf_technical"]).read_bytes().startswith(b"%PDF")
    assert Path(written["pdf_executive"]).read_bytes().startswith(b"%PDF")
