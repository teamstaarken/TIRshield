"""OWASP Top 10:2025 mapping & automated Report QA validator for TIRweb."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

OWASP_2025_BY_CWE: dict[str, str] = {
    "CWE-284": "A01:2025 Broken Access Control",
    "CWE-285": "A01:2025 Broken Access Control",
    "CWE-269": "A01:2025 Broken Access Control",
    "CWE-306": "A01:2025 Broken Access Control",
    "CWE-552": "A01:2025 Broken Access Control",
    "CWE-601": "A01:2025 Broken Access Control",
    "CWE-639": "A01:2025 Broken Access Control",
    "CWE-862": "A01:2025 Broken Access Control",
    "CWE-863": "A01:2025 Broken Access Control",
    "CWE-939": "A01:2025 Broken Access Control",
    "CWE-16": "A02:2025 Security Misconfiguration",
    "CWE-200": "A02:2025 Security Misconfiguration",
    "CWE-213": "A02:2025 Security Misconfiguration",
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
    "CWE-312": "A04:2025 Cryptographic Failures",
    "CWE-319": "A04:2025 Cryptographic Failures",
    "CWE-326": "A04:2025 Cryptographic Failures",
    "CWE-327": "A04:2025 Cryptographic Failures",
    "CWE-329": "A04:2025 Cryptographic Failures",
    "CWE-922": "A04:2025 Cryptographic Failures",
    "CWE-79": "A05:2025 Injection",
    "CWE-89": "A05:2025 Injection",
    "CWE-190": "A06:2025 Insecure Design",
    "CWE-352": "A01:2025 Broken Access Control",
    "CWE-548": "A02:2025 Security Misconfiguration",
    "CWE-598": "A04:2025 Cryptographic Failures",
    "CWE-681": "A06:2025 Insecure Design",
    "CWE-434": "A06:2025 Insecure Design",
    "CWE-287": "A07:2025 Authentication Failures",
    "CWE-307": "A07:2025 Authentication Failures",
    "CWE-345": "A07:2025 Authentication Failures",
    "CWE-347": "A07:2025 Authentication Failures",
    "CWE-522": "A07:2025 Authentication Failures",
    "CWE-613": "A07:2025 Authentication Failures",
    "CWE-798": "A07:2025 Authentication Failures",
    "CWE-532": "A09:2025 Security Logging and Alerting Failures",
    "CWE-209": "A10:2025 Mishandling of Exceptional Conditions",
    "CWE-248": "A10:2025 Mishandling of Exceptional Conditions",
    "CWE-755": "A10:2025 Mishandling of Exceptional Conditions",
}

_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.\-]+)")
_PROSE_CVSS_RE = re.compile(r"cvss\s*(?:v?[34]\.[01])?\s*[:=]\s*(\d+(?:\.\d+)?)", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(
    r"(\[critical\s*/\s*high|\[score\]|\[cwe-xxx\]|\[step\s+1\]|2\s+to\s+4\s+sentences)",
    re.IGNORECASE,
)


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
    seen_ids: dict[str, int] = {}
    owasp_editions: set[str] = set()
    url_counts: dict[str, int] = {}
    for f in findings:
        aff_norm = str(f.get("affected_url") or f.get("asset") or "").strip().lower()
        if aff_norm:
            url_counts[aff_norm] = url_counts.get(aff_norm, 0) + 1
        comp_str = " ".join(str(x) for x in (f.get("compliance_refs") or [])) + " " + str(f.get("category") or "")
        if ":2021" in comp_str:
            owasp_editions.add("2021")
        if ":2025" in comp_str:
            owasp_editions.add("2025")
    if len(owasp_editions) > 1:
        warnings.append({
            "finding_id": "REPORT-WIDE",
            "kind": "mixed_owasp_editions",
            "message": "Report mixes OWASP Top 10:2021 and Top 10:2025 tags; standardize to one edition.",
        })
    if len(findings) >= 5:
        for u, cnt in url_counts.items():
            if cnt == len(findings) and u.startswith(("http://", "https://")):
                warnings.append({
                    "finding_id": "REPORT-WIDE",
                    "kind": "repeated_identical_url",
                    "message": f"All {cnt} findings share identical affected URL '{u}'; verify per-finding endpoint/port accuracy.",
                })
    for f in findings:
        fid = str(f.get("finding_id") or f.get("rule_id") or f.get("uid") or "UNKNOWN")
        seen_ids[fid] = seen_ids.get(fid, 0) + 1
        if seen_ids[fid] > 1:
            warnings.append({
                "finding_id": fid,
                "kind": "duplicate_finding_id",
                "message": f"Duplicate finding ID '{fid}' appears {seen_ids[fid]} time(s); assign unique IDs before delivery.",
            })

        sev = str(f.get("severity") or "Info").capitalize()
        raw_cvss = f.get("cvss_score")
        title = str(f.get("title") or "")
        desc_raw = str(f.get("description") or "")
        if raw_cvss is None:
            m_cvss = _PROSE_CVSS_RE.search(f"{sev} {title} {desc_raw}")
            if m_cvss:
                raw_cvss = m_cvss.group(1)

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

        # Unfilled template placeholder guard
        full_blob = f"{sev} {title} {desc_raw} {f.get('evidence', '')} {f.get('remediation', '')}"
        if _PLACEHOLDER_RE.search(full_blob):
            warnings.append({
                "finding_id": fid,
                "kind": "unfilled_placeholder",
                "message": "Finding contains unfilled template placeholder text; complete all fields before client delivery.",
            })

        # Blank affected URL / asset guard
        affected = str(f.get("affected_url") or f.get("asset") or "").strip()
        if not affected:
            warnings.append({
                "finding_id": fid,
                "kind": "missing_affected_url",
                "message": "Affected URL / asset is blank; populate exact scope target before delivery.",
            })

        # Title vs description contradiction guard (e.g., GraphQL panic title on CaseLog PDF description)
        t_low = title.lower()
        d_low = desc_raw.lower()
        if d_low and "panic" in t_low and "panic" not in d_low and "exception" not in d_low:
            warnings.append({
                "finding_id": fid,
                "kind": "title_description_mismatch",
                "message": "Title mentions server panic, but description does not describe a panic/exception; check for copy-paste error.",
            })

        # Unconfirmed observation status guard
        status = str(f.get("status") or "")
        desc = f"{desc_raw} {f.get('evidence', '')}".lower()
        if status.lower() == "open" and ("not confirmed" in desc or "pending re-validation" in desc):
            warnings.append({
                "finding_id": fid,
                "kind": "unconfirmed_marked_open",
                "message": "Finding notes say unconfirmed / pending re-validation but status is 'Open'; change to 'Needs Validation'.",
            })

        # Host mismatch check (e.g., affected URL sokv2.* vs evidence screenshot api-sok.*)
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
