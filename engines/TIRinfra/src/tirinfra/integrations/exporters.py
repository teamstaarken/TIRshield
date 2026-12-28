"""SIEM CEF formatter, GRC/ticketing export bundles, and optional webhook delivery (M20)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from tirinfra.core.models import FindingRecord
from tirinfra.core.redaction import redact_text

_CEF_SEV_MAP = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}


def _cef_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")


def format_finding_cef(finding: FindingRecord) -> str:
    """Format a finding as ArcSight/SIEM Common Event Format (CEF:0)."""
    sev_num = _CEF_SEV_MAP.get(finding.severity.value, 5)
    ext = (
        f"src={finding.ip} "
        f"dpt={finding.port or 0} "
        f"cs1={_cef_escape(finding.finding_id)} cs1Label=FindingID "
        f"cs2={_cef_escape(finding.engagement_id)} cs2Label=EngagementID "
        f"cs3={_cef_escape(finding.confidence_tier.value)} cs3Label=Confidence "
        f"cs4={_cef_escape(finding.cve_id or finding.rule_id)} cs4Label=RuleOrCVE "
        f"cfp1={finding.risk_score:.2f} cfp1Label=RiskScore"
    )
    return (
        f"CEF:0|StaarkenInfoSec|TIRinfra|1.0.0|"
        f"{_cef_escape(finding.rule_id or finding.finding_id)}|"
        f"{_cef_escape(redact_text(finding.title))}|{sev_num}|{ext}"
    )


def export_siem_cef(findings: list[FindingRecord], destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    lines = [format_finding_cef(f) for f in findings]
    destination.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return destination


def export_ticketing_bundle(findings: list[FindingRecord], destination: Path) -> Path:
    """Export normalized JSON payload suitable for Jira / ServiceNow / DefectDojo import."""
    tickets: list[dict[str, Any]] = [
        {
            "external_id": f.finding_id,
            "summary": f"[{f.severity.value.upper()}] {f.title} ({f.ip})",
            "priority": f.priority,
            "status": f.status.value,
            "owner": f.owner,
            "due_date": f.target_date,
            "labels": ["tirinfra", f.device_category.value, f.severity.value, *(["cisa-kev"] if f.kev_listed else [])],
            "description": redact_text(f"{f.description}\n\nRemediation:\n{f.remediation}"),
        }
        for f in findings
    ]
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps({"tickets": tickets}, indent=2), encoding="utf-8")
    return destination


def push_webhook(webhook_url: str, payload: dict[str, Any], *, timeout: float = 5.0) -> tuple[bool, str]:
    """Explicit opt-in HTTPS webhook delivery (never called automatically in offline mode)."""
    if not webhook_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return False, "Webhook URL must use HTTPS (or loopback for local testing)."
    try:
        resp = httpx.post(webhook_url, json=payload, timeout=timeout)
        return (200 <= resp.status_code < 300), f"HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        return False, str(exc)
