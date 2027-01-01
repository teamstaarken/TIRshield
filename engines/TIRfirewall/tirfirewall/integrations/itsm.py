"""M45 — Enterprise Workflow / ITSM Integration (ServiceNow, Jira, BMC Helix).

Offline-first safety:
- Default mode formats vendor-native ticket payloads and writes them to JSON (dry-run).
- Optional live HTTPS submission requires explicit `opt_in_send=True`, TLS verification
  ON by default, and credentials supplied solely via environment variable (never CLI/code).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx

from tirfirewall.core.exceptions import ScopeViolationError
from tirfirewall.core.finding import Finding

_SEV_PRIORITY = {
    "Critical": "1",
    "High": "2",
    "Medium": "3",
    "Low": "4",
    "Informational": "5",
}


def format_itsm_payload(finding: Finding, provider: str, project_or_group: str = "SECOPS") -> dict[str, Any]:
    p = provider.strip().lower()
    summary = f"[TIRfirewall {finding.finding_id}] {finding.asset_hostname}: {finding.title}"
    description = (
        f"Severity: {finding.severity.value} | Check: {finding.check_id} | CWE: {finding.cwe or 'N/A'}\n"
        f"Observation: {finding.observation}\n"
        f"Security Impact: {finding.security_impact}\n"
        f"Recommendation: {finding.recommendation}\n"
        f"Fingerprint: {finding.fingerprint}"
    )
    if p == "servicenow":
        return {
            "short_description": summary[:160],
            "description": description,
            "urgency": _SEV_PRIORITY.get(finding.severity.value, "3"),
            "impact": _SEV_PRIORITY.get(finding.severity.value, "3"),
            "assignment_group": project_or_group,
            "correlation_id": finding.fingerprint,
            "category": "security",
        }
    if p == "jira":
        jira_prio = {"Critical": "Highest", "High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Lowest"}.get(finding.severity.value, "Medium")
        return {
            "fields": {
                "project": {"key": project_or_group},
                "summary": summary[:250],
                "description": description,
                "issuetype": {"name": "Bug"},
                "priority": {"name": jira_prio},
                "labels": ["tirfirewall", f"sev-{finding.severity.value.lower()}", finding.check_id],
            }
        }
    if p == "bmc":
        return {
            "values": {
                "Description": summary[:100],
                "Detailed_Decription": description,
                "Impact": f"{_SEV_PRIORITY.get(finding.severity.value, '3')}-Moderate/Limited",
                "Urgency": f"{_SEV_PRIORITY.get(finding.severity.value, '3')}-Medium",
                "Assigned Group": project_or_group,
                "Reported Source": "TIRfirewall",
            }
        }
    raise ValueError(f"Unsupported ITSM provider '{provider}'. Choose: servicenow, jira, bmc.")


def export_itsm_tickets(
    findings: list[Finding],
    provider: str,
    output_path: Path,
    project_or_group: str = "SECOPS",
    min_severity: str = "High",
) -> Path:
    rank = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
    cutoff = rank.get(min_severity, 4)
    tickets = [
        format_itsm_payload(f, provider, project_or_group)
        for f in findings
        if rank.get(f.severity.value, 0) >= cutoff
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "provider": provider.lower(),
        "ticket_count": len(tickets),
        "mode": "dry_run_export",
        "tickets": tickets,
    }
    output_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return output_path


def send_itsm_ticket_live(
    endpoint_url: str,
    payload: dict[str, Any],
    opt_in_send: bool = False,
    token_env: str = "TIRFIREWALL_ITSM_TOKEN",  # noqa: S107
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Optional HTTPS ticket dispatch — strictly opt-in with TLS verify=True & env-var auth."""
    if not opt_in_send:
        raise ScopeViolationError("Live ITSM submission blocked: set opt_in_send=True explicitly.")
    if not endpoint_url.lower().startswith("https://"):
        raise ScopeViolationError("Live ITSM endpoint must use HTTPS.")
    token = os.environ.get(token_env, "").strip()
    if not token:
        raise ScopeViolationError(f"Missing ITSM authentication token in environment variable {token_env}.")
    with httpx.Client(verify=True, timeout=timeout_seconds, follow_redirects=False) as client:
        resp = client.post(
            endpoint_url,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json=payload,
        )
        resp.raise_for_status()
        return {"status_code": resp.status_code, "response": resp.json() if resp.content else {}}
