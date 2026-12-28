"""JSON and standalone printable HTML report exporter for SIIG."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from jinja2 import Environment, FileSystemLoader

from siig.graph import render_graph_svg
from siig.schemas import Finding, ScanReport

TEMPLATES_DIR: Path = Path(__file__).resolve().parent / "templates"


def safe_url(value: Any) -> str | None:
    """Permit only http:// and https:// URLs with a non-empty host (prevents javascript:/data: XSS)."""
    if not value or not isinstance(value, str):
        return None
    candidate = value.strip()
    parsed = urlparse(candidate)
    if parsed.scheme.lower() in {"http", "https"} and parsed.netloc:
        return candidate
    return None


def _pretty_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str)


def compute_findings_sha256(findings: list[Finding]) -> str:
    """Compute a deterministic SHA-256 hex digest over canonicalized raw findings."""
    payload = [f.model_dump(mode="json") for f in findings]
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _create_jinja_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["safe_url"] = safe_url
    env.filters["pretty_json"] = _pretty_json
    return env


def render_html_report(report: ScanReport) -> str:
    """Render a completely standalone, offline-ready, printable HTML report."""
    env = _create_jinja_env()
    template = env.get_template("report.html.j2")

    positive_findings = [f for f in report.findings if f.exists is True]
    error_findings = [f for f in report.findings if f.error]
    negative_findings = [f for f in report.findings if f.exists is False and not f.error]
    metadata_findings = [f for f in report.findings if f.exists is None and not f.error]

    stub_record = next(
        (f for f in report.findings if f.platform == "india_public_records"),
        None,
    )
    dork_links = (stub_record.metadata.get("dork_links") or []) if stub_record else []
    manual_social_links = (stub_record.metadata.get("manual_social_links") or []) if stub_record else []
    manual_portal_links = (stub_record.metadata.get("manual_portal_links") or []) if stub_record else []
    dns_record = next((f for f in report.findings if f.platform == "dns_posture"), None)
    auth_grade = dns_record.metadata.get("auth_grade") if dns_record else None
    spoofing_risk = dns_record.metadata.get("spoofing_risk") if dns_record else None
    spf_status = dns_record.metadata.get("spf_status") if dns_record else None
    dmarc_status = dns_record.metadata.get("dmarc_status") if dns_record else None
    spf_errors = (dns_record.metadata.get("spf_errors") or []) if dns_record else []
    dmarc_errors = (dns_record.metadata.get("dmarc_errors") or []) if dns_record else []
    graph_svg = render_graph_svg(report.graph)

    return template.render(
        report=report,
        positive_findings=positive_findings,
        metadata_findings=metadata_findings,
        error_findings=error_findings,
        negative_findings=negative_findings,
        dork_links=dork_links,
        manual_social_links=manual_social_links,
        manual_portal_links=manual_portal_links,
        auth_grade=auth_grade,
        spoofing_risk=spoofing_risk,
        spf_status=spf_status,
        dmarc_status=dmarc_status,
        spf_errors=spf_errors,
        dmarc_errors=dmarc_errors,
        graph_svg=graph_svg,
    )


def export_json_report(report: ScanReport, output_path: Path) -> Path:
    """Write standardized ScanReport JSON to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=False)
    output_path.write_text(content + "\n", encoding="utf-8")
    return output_path


def export_html_report(report: ScanReport, output_path: Path) -> Path:
    """Write standalone HTML report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    html = render_html_report(report)
    output_path.write_text(html, encoding="utf-8")
    return output_path
