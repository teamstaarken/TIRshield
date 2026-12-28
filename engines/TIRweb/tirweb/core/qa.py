"""OWASP Top 10:2025 mapping & automated Report QA validator for TIRweb."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

OWASP_2025_BY_CWE: dict[str, str] = {
    "CWE-284": "A01:2025 Broken Access Control",
    "CWE-285": "A01:2025 Broken Access Control",
    "CWE-306": "A01:2025 Broken Access Control",
    "CWE-639": "A01:2025 Broken Access Control",
    "CWE-862": "A01:2025 Broken Access Control",
    "CWE-863": "A01:2025 Broken Access Control",
    "CWE-16": "A02:2025 Security Misconfiguration",
    "CWE-200": "A02:2025 Security Misconfiguration",
    "CWE-215": "A02:2025 Security Misconfiguration",
    "CWE-359": "A02:2025 Security Misconfiguration",
    "CWE-650": "A02:2025 Security Misconfiguration",
    "CWE-693": "A02:2025 Security Misconfiguration",
    "CWE-749": "A02:2025 Security Misconfiguration",
    "CWE-915": "A02:2025 Security Misconfiguration",
    "CWE-942": "A02:2025 Security Misconfiguration",
    "CWE-1021": "A02:2025 Security Misconfiguration",
    "CWE-1104": "A03:2025 Software Supply Chain Failures",
    "CWE-1395": "A03:2025 Software Supply Chain Failures",
    "CWE-319": "A04:2025 Cryptographic Failures",
    "CWE-326": "A04:2025 Cryptographic Failures",
    "CWE-327": "A04:2025 Cryptographic Failures",
    "CWE-79": "A05:2025 Injection",
    "CWE-89": "A05:2025 Injection",
    "CWE-287": "A07:2025 Authentication Failures",
    "CWE-345": "A07:2025 Authentication Failures",
    "CWE-347": "A07:2025 Authentication Failures",
    "CWE-522": "A07:2025 Authentication Failures",
    "CWE-613": "A07:2025 Authentication Failures",
    "CWE-209": "A10:2025 Mishandling of Exceptional Conditions",
    "CWE-755": "A10:2025 Mishandling of Exceptional Conditions",
}

_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.\-]+)")


def map_cwe_to_owasp_2025(cwe: str | None) -> str | None:
    if not cwe:
        return None
    key = cwe.strip().upper()
    if not key.startswith("CWE-"):
        return None
    return OWASP_2025_BY_CWE.get(key)


def cvss_expected_severity(score: float | None) -> str | None:
    """Return canonical CVSS v3.x/v4.0 qualitative severity rating band."""
    if score is None:
        return None
    s = float(score)
    if s <= 0.0:
        return "Info"
    if s < 4.0:
        return "Low"
    if s < 7.0:
        return "Medium"
    if s < 9.0:
        return "High"
    return "Critical"


def validate_findings_qa(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """
    Validate report quality before client delivery:
    1. CVSS score vs declared severity band consistency.
    2. Evidence URL hostname vs affected URL hostname mismatch.
    3. Unconfirmed observations incorrectly marked 'Open' instead of 'Needs Validation'.
    """
    warnings: list[dict[str, str]] = []
    for f in findings:
        fid = str(f.get("finding_id") or f.get("rule_id") or f.get("uid") or "UNKNOWN")
        sev = str(f.get("severity") or "Info").capitalize()
        raw_cvss = f.get("cvss_score")
        if raw_cvss is not None:
            try:
                cvss_val = float(raw_cvss)
                expected = cvss_expected_severity(cvss_val)
                if expected and expected.lower() != sev.lower() and not (expected == "Info" and sev == "Informational"):
                    warnings.append({
                        "finding_id": fid,
                        "kind": "cvss_severity_mismatch",
                        "message": f"Declared severity '{sev}' conflicts with CVSS {cvss_val:.1f} (expected '{expected}').",
                    })
            except (TypeError, ValueError):
                warnings.append({
                    "finding_id": fid,
                    "kind": "invalid_cvss",
                    "message": f"Invalid CVSS score value '{raw_cvss}'.",
                })

        # Unconfirmed observation status guard
        status = str(f.get("status") or "")
        desc = f"{f.get('description', '')} {f.get('evidence', '')}".lower()
        if status.lower() == "open" and ("not confirmed" in desc or "pending re-validation" in desc):
            warnings.append({
                "finding_id": fid,
                "kind": "unconfirmed_marked_open",
                "message": "Finding notes say unconfirmed / pending re-validation but status is 'Open'; change to 'Needs Validation'.",
            })

        # Host mismatch check (e.g., affected URL sokv2.* vs evidence screenshot api-sok.*)
        affected = str(f.get("affected_url") or f.get("asset") or "")
        ev_text = str(f.get("response_evidence") or f.get("evidence") or "")
        if affected.startswith(("http://", "https://")) and ev_text:
            aff_host = (urlparse(affected).hostname or "").lower()
            ev_hosts = {h.lower() for h in _URL_HOST_RE.findall(ev_text)}
            if aff_host and ev_hosts and aff_host not in ev_hosts:
                warnings.append({
                    "finding_id": fid,
                    "kind": "evidence_host_mismatch",
                    "message": f"Affected host '{aff_host}' differs from host(s) in evidence ({', '.join(sorted(ev_hosts))}).",
                })
    return warnings
