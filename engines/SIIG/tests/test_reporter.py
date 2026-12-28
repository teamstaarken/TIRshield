"""Tests for SIIG JSON and standalone HTML reporting (including XSS hardening)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from siig.config import SIIGSettings
from siig.normalizer import build_target_input
from siig.orchestrator import run_scan
from siig.reporter import (
    compute_findings_sha256,
    export_html_report,
    export_json_report,
    render_html_report,
    safe_url,
)
from siig.schemas import Finding


def test_safe_url_blocks_dangerous_schemes() -> None:
    assert safe_url("https://example.com/profile") == "https://example.com/profile"
    assert safe_url("http://example.com") == "http://example.com"
    assert safe_url("javascript:alert(1)") is None
    assert safe_url("data:text/html,<script>alert(1)</script>") is None
    assert safe_url("file:///etc/passwd") is None
    assert safe_url("not-a-url") is None


async def test_html_report_is_standalone_printable_and_xss_safe(tmp_path: Path) -> None:
    settings = SIIGSettings(logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports")
    target = build_target_input(phone="9820012345", email="alice@example.com", check_mx=False)
    report = await run_scan(
        target,
        settings=settings,
        offline=True,
        write_audit=False,
    )

    # Inject untrusted XSS payloads into a finding before rendering.
    xss_finding = Finding(
        entity_type="username",
        source_tool="unit_test",
        platform="<script>alert('xss')</script>",
        exists=True,
        url="javascript:alert(1)",
        metadata={"bio": "<img src=x onerror=alert(2)>"},
        confidence=0.8,
    )
    report.findings.append(xss_finding)
    report.raw_findings_sha256 = compute_findings_sha256(report.findings)

    html = render_html_report(report)
    assert "Staarken Infosec" in html
    assert "Platform &amp; Social Coverage Matrix" in html
    assert "Analyst Pivot &amp; Dork Launchpad" in html
    assert "https://www.google.com/search?q=" in html
    assert report.raw_findings_sha256 in html
    assert "@media print" in html

    # No external CDN links or scripts inside the standalone report.
    assert not re.search(r'<script[^>]+src=["\']https?://', html, flags=re.IGNORECASE)
    assert not re.search(r'<link[^>]+href=["\']https?://', html, flags=re.IGNORECASE)

    # XSS payloads must be escaped / neutralized.
    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html
    assert 'href="javascript:alert(1)"' not in html
    assert "<img src=x onerror=alert(2)>" not in html

    json_path = export_json_report(report, tmp_path / "out.json")
    html_path = export_html_report(report, tmp_path / "out.html")
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["raw_findings_sha256"] == report.raw_findings_sha256
    assert html_path.read_text(encoding="utf-8") == html
