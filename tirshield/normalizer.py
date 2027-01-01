"""Unified finding normalizer across all 11 TIR engines and SARIF 2.1.0."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from tirshield.models import FindingStatus, Severity, UnifiedFinding
from tirshield.security import redact_secrets, sha256_text

_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)

_OWASP_2025_BY_CWE: dict[str, str] = {
    "CWE-269": "A01:2025 Broken Access Control",
    "CWE-284": "A01:2025 Broken Access Control",
    "CWE-285": "A01:2025 Broken Access Control",
    "CWE-306": "A01:2025 Broken Access Control",
    "CWE-552": "A01:2025 Broken Access Control",
    "CWE-601": "A01:2025 Broken Access Control",
    "CWE-614": "A02:2025 Security Misconfiguration",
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
    "CWE-316": "A04:2025 Cryptographic Failures",
    "CWE-319": "A04:2025 Cryptographic Failures",
    "CWE-326": "A04:2025 Cryptographic Failures",
    "CWE-327": "A04:2025 Cryptographic Failures",
    "CWE-328": "A04:2025 Cryptographic Failures",
    "CWE-321": "A04:2025 Cryptographic Failures",
    "CWE-329": "A04:2025 Cryptographic Failures",
    "CWE-295": "A04:2025 Cryptographic Failures",
    "CWE-330": "A04:2025 Cryptographic Failures",
    "CWE-922": "A04:2025 Cryptographic Failures",
    "CWE-78": "A05:2025 Injection",
    "CWE-79": "A05:2025 Injection",
    "CWE-89": "A05:2025 Injection",
    "CWE-95": "A05:2025 Injection",
    "CWE-113": "A05:2025 Injection",
    "CWE-943": "A05:2025 Injection",
    "CWE-1321": "A05:2025 Injection",
    "CWE-1336": "A05:2025 Injection",
    "CWE-22": "A01:2025 Broken Access Control",
    "CWE-250": "A01:2025 Broken Access Control",
    "CWE-611": "A02:2025 Security Misconfiguration",
    "CWE-489": "A02:2025 Security Misconfiguration",
    "CWE-525": "A02:2025 Security Misconfiguration",
    "CWE-732": "A02:2025 Security Misconfiguration",
    "CWE-502": "A08:2025 Software or Data Integrity Failures",
    "CWE-470": "A08:2025 Software or Data Integrity Failures",
    "CWE-916": "A07:2025 Authentication Failures",
    "CWE-918": "A01:2025 Broken Access Control",
    "CWE-120": "A06:2025 Insecure Design",
    "CWE-134": "A05:2025 Injection",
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


def normalize_severity(raw: Any) -> Severity:
    if raw is None:
        return Severity.INFO
    val = str(raw).strip().lower()
    if val in {"critical", "crit", "p0", "sev0"}:
        return Severity.CRITICAL
    if val in {"high", "error", "p1", "sev1"}:
        return Severity.HIGH
    if val in {"medium", "med", "moderate", "warning", "warn", "p2", "sev2"}:
        return Severity.MEDIUM
    if val in {"low", "minor", "p3", "sev3"}:
        return Severity.LOW
    return Severity.INFO


def normalize_status(raw: Any, severity: Severity) -> FindingStatus:
    if raw is None:
        return FindingStatus.INFORMATIONAL if severity == Severity.INFO else FindingStatus.OPEN
    val = str(raw).strip().lower()
    if val in {"confirmed", "fail", "failed", "vulnerable", "active"}:
        return FindingStatus.CONFIRMED
    if val in {"potential", "plausible"}:
        return FindingStatus.POTENTIAL
    if val in {"false_positive", "false positive", "fp"}:
        return FindingStatus.FALSE_POSITIVE
    if val in {"accepted_risk", "accepted risk"}:
        return FindingStatus.ACCEPTED_RISK
    if val in {"suppressed", "excluded"}:
        return FindingStatus.SUPPRESSED
    if val in {"fixed", "remediated", "resolved", "closed", "pass", "no_issues_found"}:
        return FindingStatus.FIXED
    if val in {"needs_review", "needs review", "requires_review", "requires review", "hybrid_review", "needs validation", "needs_validation", "inconclusive", "unverified"}:
        return FindingStatus.NEEDS_REVIEW
    if val in {"info", "informational", "observation"}:
        return FindingStatus.INFORMATIONAL
    return FindingStatus.INFORMATIONAL if severity == Severity.INFO else FindingStatus.OPEN


def _poc_kwargs(item: dict[str, Any]) -> dict[str, Any]:
    seq = item.get("reproduction_sequence")
    return {
        "poc_preconditions": str(item.get("poc_preconditions") or ""),
        "poc_command": str(item.get("poc_command") or ""),
        "poc_expected": str(item.get("poc_expected") or ""),
        "poc_observed": str(item.get("poc_observed") or ""),
        "reproduction_sequence": seq if isinstance(seq, list) else [],
        "retest_procedure": str(item.get("retest_procedure") or ""),
        "remediation_example": str(item.get("remediation_example") or ""),
    }


def _extract_cwes(item: dict[str, Any]) -> list[str]:
    found: set[str] = set()
    for key in ("cwe", "cwe_id", "cwe_ids", "cwes"):
        val = item.get(key)
        if isinstance(val, str):
            for m in _CWE_RE.findall(val):
                found.add(m.upper())
            if val.strip().isdigit():
                found.add(f"CWE-{val.strip()}")
        elif isinstance(val, list):
            for elem in val:
                for m in _CWE_RE.findall(str(elem)):
                    found.add(m.upper())
    # Also scan title/description only lightly
    for field in ("title", "masvs_category", "category"):
        for m in _CWE_RE.findall(str(item.get(field) or "")):
            found.add(m.upper())
    return sorted(found)


def _compute_uid(
    engine_id: str,
    engine_finding_id: str,
    title: str,
    asset: str,
    location: str,
    extra_key: str = "",
) -> str:
    parts = [
        engine_id.strip().lower(),
        engine_finding_id.strip().lower(),
        re.sub(r"\s+", " ", title.strip().lower()),
        asset.strip().lower(),
        location.strip().lower(),
    ]
    if extra_key:
        parts.append(extra_key.strip().lower())
    return sha256_text("|".join(parts))[:24]


def _make_finding(
    *,
    engagement_id: str,
    run_id: str,
    job_id: str,
    engine_id: str,
    engine_finding_id: str = "",
    title: str,
    severity: Any,
    cvss_score: Any = None,
    status: Any = None,
    category: str = "",
    asset: str = "",
    location: str = "",
    description: str = "",
    evidence: Any = "",
    remediation: str = "",
    cwe_ids: list[str] | None = None,
    compliance_refs: list[str] | None = None,
    raw_source_file: str = "",
    occurrence_count: int = 1,
    affected_locations: list[str] | None = None,
    poc_preconditions: str = "",
    poc_command: str = "",
    poc_expected: str = "",
    poc_observed: str = "",
    reproduction_sequence: list[str] | None = None,
    retest_procedure: str = "",
    remediation_example: str = "",
    confidence: str = "",
    rule_version: str = "",
    artifact_kind: str = "",
    cvss_vector: str = "",
    fingerprint: str = "",
    severity_rationale: str = "",
    source_to_sink: str = "",
    security_controls_observed: str = "",
    lifecycle_status: str = "",
    owner: str = "",
    target_date: str = "",
    references: list[str] | None = None,
    uid_discriminator: str = "",
) -> UnifiedFinding:
    sev = normalize_severity(severity)
    st = normalize_status(status, sev)
    ev_str = evidence if isinstance(evidence, str) else json.dumps(evidence, ensure_ascii=False, default=str)
    safe_evidence = redact_secrets(ev_str)[:4000]
    safe_desc = redact_secrets(description)[:3000]
    safe_rem = redact_secrets(remediation)[:2000]
    cvss_val: float | None = None
    if cvss_score is not None:
        try:
            cvss_val = round(float(cvss_score), 1)
        except (TypeError, ValueError):
            cvss_val = None
    uid = _compute_uid(engine_id, engine_finding_id, title, asset, location, extra_key=uid_discriminator)
    ev_hash = sha256_text(f"{engine_id}|{engine_finding_id}|{title}|{location}|{safe_evidence}")
    norm_cwes = sorted(set(cwe_ids or []))
    refs = {str(r) for r in (compliance_refs or []) if str(r).strip()}
    for cwe in norm_cwes:
        tag = _OWASP_2025_BY_CWE.get(cwe.upper())
        if tag:
            refs.add(f"OWASP Top 10:2025: {tag}")
    return UnifiedFinding(
        uid=uid,
        engagement_id=engagement_id,
        run_id=run_id,
        job_id=job_id,
        engine_id=engine_id,
        engine_finding_id=str(engine_finding_id),
        title=redact_secrets(title)[:300] or f"{engine_id} finding",
        severity=sev,
        cvss_score=cvss_val,
        status=st,
        category=str(category)[:120],
        asset=str(asset)[:200],
        location=redact_secrets(str(location))[:300],
        description=safe_desc,
        evidence=safe_evidence,
        remediation=safe_rem,
        cwe_ids=norm_cwes,
        compliance_refs=sorted(refs)[:16],
        correlated_engines=[engine_id],
        occurrence_count=max(1, int(occurrence_count)),
        affected_locations=[str(x) for x in (affected_locations or []) if str(x).strip()],
        poc_preconditions=redact_secrets(str(poc_preconditions or ""))[:1000],
        poc_command=redact_secrets(str(poc_command or ""))[:1500],
        poc_expected=redact_secrets(str(poc_expected or ""))[:1000],
        poc_observed=redact_secrets(str(poc_observed or ""))[:1000],
        reproduction_sequence=[redact_secrets(str(s))[:500] for s in (reproduction_sequence or []) if str(s).strip()][:20],
        retest_procedure=redact_secrets(str(retest_procedure or ""))[:1000],
        # Keep the tool's own static secure code examples verbatim (never mangle SQL placeholders or comparisons)
        remediation_example=str(remediation_example or "")[:1500],
        confidence=str(confidence or "")[:32],
        rule_version=str(rule_version or "")[:32],
        artifact_kind=str(artifact_kind or "")[:32],
        cvss_vector=str(cvss_vector or "")[:128],
        fingerprint=str(fingerprint or "")[:128],
        severity_rationale=redact_secrets(str(severity_rationale or ""))[:1000],
        source_to_sink=redact_secrets(str(source_to_sink or ""))[:1000],
        security_controls_observed=redact_secrets(str(security_controls_observed or ""))[:1000],
        lifecycle_status=str(lifecycle_status or "")[:32],
        owner=str(owner or "")[:120],
        target_date=str(target_date or "")[:40],
        references=[str(r).strip() for r in (references or []) if str(r).strip()][:16],
        evidence_hash=ev_hash,
        raw_source_file=str(raw_source_file),
    )


def normalize_report_file(
    engine_id: str,
    report_path: Path,
    *,
    engagement_id: str,
    run_id: str,
    job_id: str,
) -> list[UnifiedFinding]:
    """Load a JSON/SARIF report file and convert it into UnifiedFinding objects."""
    if not report_path.exists():
        return []
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return []
    return normalize_payload(
        engine_id,
        payload,
        engagement_id=engagement_id,
        run_id=run_id,
        job_id=job_id,
        raw_source_file=str(report_path),
    )


def normalize_payload(
    engine_id: str,
    payload: Any,
    *,
    engagement_id: str,
    run_id: str,
    job_id: str,
    raw_source_file: str = "",
) -> list[UnifiedFinding]:
    """Dispatch normalization by engine ID or SARIF 2.1.0 detection."""
    if isinstance(payload, dict) and isinstance(payload.get("runs"), list) and "version" in payload:
        return _normalize_sarif(engine_id, payload, engagement_id, run_id, job_id, raw_source_file)

    handlers = {
        "tir": _normalize_tir,
        "tir_ios": _normalize_tir_ios,
        "tirweb": _normalize_tirweb,
        "tirscr": _normalize_tirscr,
        "tirtcp": _normalize_tirtcp,
        "tirinfra": _normalize_tirinfra,
        "tirfirewall": _normalize_tirfirewall,
        "tirad": _normalize_tirad,
        "tirdb": _normalize_generic,
        "tirllm": _normalize_generic,
        "tirai": _normalize_tirai,
        "tirwifi": _normalize_tirwifi,
        "tircloud": _normalize_tircloud,
        "siig": _normalize_siig,
        "staarken_ai": _normalize_generic,
    }
    fn = handlers.get(engine_id, _normalize_generic)
    return fn(engine_id, payload, engagement_id, run_id, job_id, raw_source_file)


def _normalize_tir(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    raw_findings = payload.get("findings") or payload.get("results") or []
    asset = str(payload.get("package_name") or payload.get("app_name") or payload.get("target") or payload.get("source") or "")
    out: list[UnifiedFinding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        raw_status = str(item.get("status") or "").lower()
        if raw_status in {"pass", "n/a", "not applicable"}:
            continue
        refs: list[str] = []
        for k in ("masvs_ref", "mastg_ref"):
            if item.get(k):
                refs.append(str(item[k]))
        for list_k in ("maswe_refs", "mastg_refs", "regulatory_refs"):
            vals = item.get(list_k)
            if isinstance(vals, list):
                refs.extend(str(v) for v in vals)
        loc_parts = [str(item[k]) for k in ("source_file", "class_name", "method_name") if item.get(k)]
        if item.get("line_number"):
            loc_parts.append(f"L{item['line_number']}")
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        raw_occ = meta.get("merged_count") or item.get("occurrence_count") or 1
        try:
            occ_count = max(1, int(raw_occ))
        except (TypeError, ValueError):
            occ_count = 1
        raw_aff = meta.get("merged_locations") if isinstance(meta.get("merged_locations"), list) else item.get("affected_locations")
        aff_locs = [str(x) for x in raw_aff if str(x).strip()] if isinstance(raw_aff, list) else []
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("check_id") or item.get("canonical_rule_id") or ""),
                title=str(item.get("title") or "Android Finding"),
                severity=item.get("severity"),
                cvss_score=item.get("cvss4_score") or item.get("cvss_score"),
                status=item.get("validation_status") or item.get("status"),
                category=str(item.get("category") or "Android MASVS"),
                asset=str(item.get("affected_component") or asset),
                location=" :: ".join(loc_parts),
                description=str(item.get("description") or ""),
                evidence=item.get("evidence") or "",
                remediation=str(item.get("remediation") or ""),
                cwe_ids=_extract_cwes(item),
                compliance_refs=refs,
                raw_source_file=src,
                occurrence_count=occ_count,
                affected_locations=aff_locs,
                **_poc_kwargs(item),
            )
        )
    return out


def _normalize_tir_ios(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    asset = str(meta.get("bundle_id") or meta.get("app_name") or "")
    out: list[UnifiedFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        refs = [str(item[k]) for k in ("masvs_category", "mastg_test_id") if item.get(k)]
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("finding_id") or ""),
                title=str(item.get("title") or "iOS Finding"),
                severity=item.get("severity"),
                cvss_score=item.get("cvss_score"),
                status=item.get("status") or ("Info" if str(item.get("severity", "")).lower() == "info" else "Open"),
                category=f"iOS {item.get('phase', 'SAST')}",
                asset=asset,
                location=str(item.get("location") or ""),
                description=str(item.get("description") or item.get("evidence") or ""),
                evidence=item.get("evidence") or "",
                remediation=str(item.get("remediation") or ""),
                cwe_ids=_extract_cwes(item),
                compliance_refs=refs,
                raw_source_file=src,
                poc_preconditions=str(item.get("poc_preconditions") or ""),
                poc_command=str(item.get("poc_command") or ""),
                poc_expected=str(item.get("poc_expected") or ""),
                poc_observed=str(item.get("poc_observed") or ""),
                reproduction_sequence=item.get("reproduction_sequence") if isinstance(item.get("reproduction_sequence"), list) else [],
                retest_procedure=str(item.get("retest_procedure") or ""),
                remediation_example=str(item.get("remediation_example") or ""),
            )
        )
    return out


_TIRWEB_CVSS4_BY_CWE: dict[str, tuple[float, str, str]] = {
    "CWE-89": (9.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Unauthenticated SQL injection can expose or modify backend data."),
    "CWE-78": (9.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "OS command injection allows arbitrary command execution on the server."),
    "CWE-639": (8.7, "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Broken object-level authorization permits reading/modifying other users' records."),
    "CWE-918": (8.7, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N", "SSRF allows reaching internal network services or cloud metadata endpoints."),
    "CWE-798": (8.7, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Exposed private credentials grant unauthorized access to backing services."),
    "CWE-942": (6.9, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", "Overly permissive CORS allows untrusted origins to read authenticated responses."),
    "CWE-79": (6.9, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", "Cross-site scripting executes attacker script in a victim browser session."),
    "CWE-352": (6.9, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:H/VA:N/SC:N/SI:N/SA:N", "CSRF triggers state-changing requests using a victim's browser session."),
    "CWE-326": (6.9, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", "Weak TLS configuration degrades confidentiality and integrity in transit."),
    "CWE-327": (6.9, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", "Deprecated cryptographic protocol or cipher weakens transport security."),
    "CWE-295": (6.9, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Improper certificate validation enables active interception."),
    "CWE-319": (6.9, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", "Cleartext transport exposes sensitive data to network observers."),
    "CWE-693": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", "Missing HTTP defense-in-depth header increases client-side exploitability."),
    "CWE-1021": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", "Missing framing protection allows UI redress / clickjacking."),
    "CWE-650": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", "Excessive HTTP methods widen the server attack surface."),
    "CWE-530": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Exposed backup or build artifact discloses internal application data."),
    "CWE-538": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Exposed sensitive file or directory discloses internal metadata."),
    "CWE-548": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Directory listing exposes internal files and paths."),
    "CWE-614": (5.1, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Cookie missing Secure flag may be transmitted over HTTP."),
    "CWE-1004": (5.1, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Cookie missing HttpOnly flag is readable by injected scripts."),
    "CWE-1275": (5.1, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N", "Cookie missing SameSite flag weakens CSRF protection."),
    "CWE-601": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Unvalidated redirect assists phishing and token leakage."),
    "CWE-200": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Disclosed technical metadata assists attacker reconnaissance."),
}

_TIRWEB_CVSS4_FALLBACK: dict[str, tuple[float, str, str]] = {
    "Critical": (9.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Critical web/API vulnerability enabling severe compromise."),
    "High": (7.5, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", "High-impact web/API weakness requiring prompt remediation."),
    "Medium": (5.3, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", "Moderate security misconfiguration or defense-in-depth gap."),
    "Low": (3.7, "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "Low-impact hardening issue or limited information exposure."),
    "Info": (0.0, "", "Informational observation."),
}


def _sev_band_for_cvss(score: float) -> str:
    if score <= 0.0:
        return "Info"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _tirweb_cvss4(sev: Severity, cwes: list[str], explicit_score: Any, explicit_vec: str) -> tuple[float | None, str, str]:
    if explicit_score is not None:
        try:
            sc = round(float(explicit_score), 1)
            return sc, explicit_vec, ""
        except (TypeError, ValueError):
            pass
    for cwe in cwes:
        tup = _TIRWEB_CVSS4_BY_CWE.get(cwe.upper())
        if tup and _sev_band_for_cvss(tup[0]) == sev.value:
            return tup
    fb = _TIRWEB_CVSS4_FALLBACK.get(sev.value)
    if fb and fb[0] > 0.0:
        return fb
    return None, "", "Informational observation (no direct exploitability score)."


def _safe_tirweb_url(raw_url: str) -> str:
    from urllib.parse import urlparse

    cand = raw_url.strip()
    if not cand:
        return ""
    parsed = urlparse(cand)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    return cand


def _extract_tirweb_location(evidence_text: str, target: str) -> str:
    from urllib.parse import urlparse

    target_host = (urlparse(target).hostname or "").lower()
    urls = re.findall(r"https?://[^\s'\"<>),;]+", evidence_text)
    for u in urls:
        u_clean = u.rstrip(".:")
        if not target_host or (urlparse(u_clean).hostname or "").lower() == target_host:
            return u_clean
    return target


def _build_tirweb_poc(
    *,
    check_id: str,
    title: str,
    evidence_text: str,
    location: str,
    cwes: list[str],
    rule_id: str,
) -> dict[str, str]:
    import shlex

    safe_url = _safe_tirweb_url(location)
    q_url = shlex.quote(safe_url) if safe_url else ""
    blob = f"{check_id} {rule_id} {title} {' '.join(cwes)}".lower()

    if not q_url:
        return {
            "poc_preconditions": "Authorized web/API target URL required.",
            "poc_command": "",
            "poc_expected": "Server enforces hardened configuration and least privilege.",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Re-run TIRweb against the target URL after remediation.",
        }

    if "cors" in blob or "cwe-942" in blob:
        return {
            "poc_preconditions": "Safe read-only CORS preflight check against authorized target.",
            "poc_command": f'curl -sI -X OPTIONS -H "Origin: https://untrusted-origin-audit.example.invalid" -H "Access-Control-Request-Method: POST" {q_url}',
            "poc_expected": "Access-Control-Allow-Origin is absent or restricted to explicitly allowlisted trusted origins (never reflects untrusted origins with credentials).",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Re-send the OPTIONS preflight with an untrusted Origin header and confirm it is not reflected.",
        }
    if "method" in blob or "cwe-650" in blob or "wstg-conf-06" in blob:
        return {
            "poc_preconditions": "Safe read-only HTTP OPTIONS probe against authorized target.",
            "poc_command": f"curl -sI -X OPTIONS {q_url}",
            "poc_expected": "Allow header exposes only required methods (e.g., GET, HEAD, POST); TRACE/PUT/DELETE are disabled (405/403).",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Re-send OPTIONS and confirm dangerous methods return 405 Method Not Allowed or 403 Forbidden.",
        }
    if "bola" in blob or "idor" in blob or "cwe-639" in blob or "userid" in blob:
        return {
            "poc_preconditions": "Run only on authorized test/staging accounts; compare response against your own baseline.",
            "poc_command": f'curl -s -H "Userid: 0" -o /dev/null -w "HTTP %{{http_code}} (%{{size_download}} bytes)\\n" {q_url}',
            "poc_expected": "Server rejects spoofed/missing identity headers with 401/403 and derives identity solely from a verified server-side session or signed JWT.",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Repeat with Userid: 0 and another test user's ID; confirm HTTP 401/403 and zero cross-tenant data returned.",
        }
    if any(k in blob for k in ("header", "csp", "content-security-policy", "hsts", "x-xss-protection", "permissions-policy", "server", "codebuild", "clickjack", "x-frame", "cookie", "cwe-693", "cwe-1021", "cwe-614", "cwe-1004", "cwe-1275")):
        return {
            "poc_preconditions": "Safe read-only HEAD request against authorized target.",
            "poc_command": f"curl -sI {q_url}",
            "poc_expected": "Response omits versioned/internal headers (e.g. Server version, x-amz-meta-codebuild-*) and includes strict CSP, HSTS, X-Content-Type-Options, frame-ancestors, and cookie flags.",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Inspect response headers with curl -sI after deployment and verify header remediation.",
        }
    if any(k in blob for k in (".git", "artifact", "backup", "log", "exposed", "directory", "cwe-530", "cwe-538", "cwe-548")):
        return {
            "poc_preconditions": "Safe read-only HTTP status check (does not download body contents).",
            "poc_command": f'curl -s -o /dev/null -w "HTTP %{{http_code}} (%{{size_download}} bytes)\\n" {q_url}',
            "poc_expected": "Sensitive files, backups, logs, and VCS directories return HTTP 404 or 403.",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Request the path again and verify HTTP 403/404 with no sensitive content exposed.",
        }
    if any(k in blob for k in ("source", "comment", "javascript", "api key", "secret", "wstg-info-05")):
        return {
            "poc_preconditions": "Safe read-only fetch against authorized target (secrets redacted in report).",
            "poc_command": f"curl -sI --max-time 10 {q_url}",
            "poc_expected": "HTML/JS bundles contain zero private credentials, internal hostnames, or unshipped debug comments; any public browser API key is HTTP-referrer restricted.",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Fetch the affected page/bundle after build cleanup and confirm secrets are removed or referrer-restricted.",
        }
    if any(k in blob for k in ("tls", "ssl", "cipher", "certificate", "cwe-326", "cwe-327", "cwe-295", "cwe-319")):
        return {
            "poc_preconditions": "Safe read-only TLS handshake inspection.",
            "poc_command": f"curl -svI --tlsv1.2 --max-time 10 {q_url}",
            "poc_expected": "Only TLS 1.2/1.3 with strong AEAD ciphers and a valid unexpired certificate are accepted.",
            "poc_observed": evidence_text[:300],
            "retest_procedure": "Re-test TLS protocols/ciphers and confirm legacy TLS 1.0/1.1 and weak ciphers are rejected.",
        }
    return {
        "poc_preconditions": "Safe read-only HTTP check against authorized target.",
        "poc_command": f"curl -sI --max-time 10 {q_url}",
        "poc_expected": "Endpoint responds securely without exposing misconfigurations or sensitive data.",
        "poc_observed": evidence_text[:300],
        "retest_procedure": "Re-run the corresponding TIRweb check after applying remediation.",
    }


def _normalize_tirweb(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    target = str(payload.get("target") or "")
    out: list[UnifiedFinding] = []
    for check in payload.get("results") or []:
        if not isinstance(check, dict):
            continue
        check_status = str(check.get("status") or "").upper()
        # Never elevate passed, skipped, tooling-gap, or inconclusive checks into vulnerability findings.
        # Non-finding outcomes are surfaced transparently in the Web/API Coverage Ledger.
        if check_status == "NO_ISSUES_FOUND" or check_status.startswith("SKIPPED"):
            continue
        refs: list[str] = []
        for lk in ("india_compliance", "global_compliance"):
            if isinstance(check.get(lk), list):
                refs.extend(str(x) for x in check[lk])
        nested = check.get("findings") or []
        if isinstance(nested, list) and nested:
            for idx, nf in enumerate(nested):
                if isinstance(nf, dict):
                    raw_ev = nf.get("evidence") or check.get("output_summary") or nf
                    ev_text = raw_ev if isinstance(raw_ev, str) else json.dumps(raw_ev, ensure_ascii=False, default=str)
                    explicit_loc = str(nf.get("endpoint") or nf.get("url") or nf.get("location") or "").strip()
                    loc = explicit_loc or _extract_tirweb_location(ev_text, target)
                    cwes = _extract_cwes(nf) or _extract_cwes(check)
                    sev = normalize_severity(nf.get("severity") or check.get("severity"))
                    cvss_sc, cvss_vec, cvss_rat = _tirweb_cvss4(
                        sev, cwes, nf.get("cvss_score"), str(nf.get("cvss_vector") or "")
                    )
                    nf_conf = str(nf.get("confidence") or "").upper()
                    if nf_conf == "SIGNAL":
                        eff_status = "Needs Review"
                        eff_conf = "Medium"
                    else:
                        eff_status = "Confirmed" if check_status == "FAIL" or nf_conf == "CONFIRMED" else "Potential"
                        eff_conf = "High" if eff_status == "Confirmed" else "Medium"
                    poc_defaults = _build_tirweb_poc(
                        check_id=str(check.get("check_id") or ""),
                        title=str(nf.get("title") or check.get("title") or "Web/API Finding"),
                        evidence_text=redact_secrets(ev_text),
                        location=loc,
                        cwes=cwes,
                        rule_id=str(nf.get("rule_id") or nf.get("id") or ""),
                    )
                    poc_kw = _poc_kwargs(nf)
                    for k, v in poc_defaults.items():
                        if not poc_kw.get(k):
                            poc_kw[k] = v
                    # Preserve distinct rule/evidence findings under the same check so SQLite upsert never drops them silently.
                    uid_disc = f"{nf.get('rule_id') or nf.get('id') or idx}|{sha256_text(ev_text)[:12]}"
                    raw_req_ev = str(nf.get("request_evidence") or "").strip()
                    raw_resp_ev = str(nf.get("response_evidence") or "").strip()
                    if raw_req_ev or raw_resp_ev:
                        http_block = "\n".join(
                            part for part in (
                                f"--- HTTP Request ---\n{redact_secrets(raw_req_ev)[:1200]}" if raw_req_ev else "",
                                f"--- HTTP Response ---\n{redact_secrets(raw_resp_ev)[:1600]}" if raw_resp_ev else "",
                            ) if part
                        )
                        combined_ev = f"{ev_text}\n\n{http_block}".strip()
                    else:
                        combined_ev = ev_text
                    out.append(
                        _make_finding(
                            engagement_id=engagement_id,
                            run_id=run_id,
                            job_id=job_id,
                            engine_id=engine_id,
                            engine_finding_id=str(nf.get("id") or nf.get("rule_id") or f"{check.get('check_id', 'WEB')}-{idx+1}"),
                            title=str(nf.get("title") or check.get("title") or "Web/API Finding"),
                            severity=sev.value,
                            cvss_score=cvss_sc,
                            cvss_vector=cvss_vec,
                            severity_rationale=str(nf.get("severity_rationale") or cvss_rat),
                            status=eff_status,
                            confidence=eff_conf,
                            category=str(check.get("module_id") or "Web/API"),
                            asset=target,
                            location=loc,
                            description=str(nf.get("description") or check.get("output_summary") or ""),
                            evidence=combined_ev,
                            remediation=str(nf.get("remediation") or ""),
                            cwe_ids=cwes,
                            compliance_refs=refs,
                            raw_source_file=src,
                            uid_discriminator=uid_disc,
                            **poc_kw,
                        )
                    )
                else:
                    ev_text = str(nf)
                    loc = _extract_tirweb_location(ev_text, target)
                    cwes = _extract_cwes(check)
                    sev = normalize_severity(check.get("severity"))
                    cvss_sc, cvss_vec, cvss_rat = _tirweb_cvss4(sev, cwes, None, "")
                    poc_defaults = _build_tirweb_poc(
                        check_id=str(check.get("check_id") or ""),
                        title=str(check.get("title") or "Web/API Finding"),
                        evidence_text=redact_secrets(ev_text),
                        location=loc,
                        cwes=cwes,
                        rule_id="",
                    )
                    out.append(
                        _make_finding(
                            engagement_id=engagement_id,
                            run_id=run_id,
                            job_id=job_id,
                            engine_id=engine_id,
                            engine_finding_id=f"{check.get('check_id', 'WEB')}-{idx+1}",
                            title=str(check.get("title") or "Web/API Finding"),
                            severity=sev.value,
                            cvss_score=cvss_sc,
                            cvss_vector=cvss_vec,
                            severity_rationale=cvss_rat,
                            status="Confirmed" if check_status == "FAIL" else "Potential",
                            confidence="Medium",
                            category=str(check.get("module_id") or "Web/API"),
                            asset=target,
                            location=loc,
                            description=str(check.get("output_summary") or ""),
                            evidence=ev_text,
                            cwe_ids=cwes,
                            compliance_refs=refs,
                            raw_source_file=src,
                            **poc_defaults,
                        )
                    )
        elif check_status == "FAIL":
            # Only actual FAIL verdicts without nested dicts become findings; never INCONCLUSIVE / HYBRID_REVIEW.
            summary_ev = str(check.get("output_summary") or "").strip()
            if re.match(r"^\d+\s+of\s+\d+\s+bindings?\s+executed$", summary_ev, re.IGNORECASE):
                summary_ev = "Check failed without structured probe evidence; inspect raw engine JSON."
            loc = _extract_tirweb_location(summary_ev, target)
            cwes = _extract_cwes(check)
            sev = normalize_severity(check.get("severity"))
            cvss_sc, cvss_vec, cvss_rat = _tirweb_cvss4(sev, cwes, None, "")
            poc_defaults = _build_tirweb_poc(
                check_id=str(check.get("check_id") or ""),
                title=str(check.get("title") or "Web/API Finding"),
                evidence_text=redact_secrets(summary_ev),
                location=loc,
                cwes=cwes,
                rule_id="",
            )
            poc_kw = _poc_kwargs(check)
            for k, v in poc_defaults.items():
                if not poc_kw.get(k):
                    poc_kw[k] = v
            out.append(
                _make_finding(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    job_id=job_id,
                    engine_id=engine_id,
                    engine_finding_id=str(check.get("check_id") or ""),
                    title=str(check.get("title") or "Web/API Finding"),
                    severity=sev.value,
                    cvss_score=cvss_sc,
                    cvss_vector=cvss_vec,
                    severity_rationale=cvss_rat,
                    status="Confirmed",
                    confidence="High",
                    category=str(check.get("module_id") or "Web/API"),
                    asset=target,
                    location=loc,
                    description=summary_ev,
                    evidence=summary_ev,
                    cwe_ids=cwes,
                    compliance_refs=refs,
                    raw_source_file=src,
                    **poc_kw,
                )
            )
    return out


def _flatten_compliance_refs(raw: Any) -> list[str]:
    out: list[str] = []
    if isinstance(raw, list):
        for elem in raw:
            out.extend(_flatten_compliance_refs(elem))
    elif isinstance(raw, dict):
        for k, v in raw.items():
            label = str(k).replace("_", " ").upper()
            if isinstance(v, list):
                for item in v:
                    s = str(item).strip()
                    if s:
                        out.append(f"{label}: {s}")
            elif v:
                out.append(f"{label}: {v}")
    elif raw:
        s = str(raw).strip()
        if s:
            out.append(s)
    return out


def _normalize_tirscr(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    proj = payload.get("project") if isinstance(payload.get("project"), dict) else {}
    raw_name = str(proj.get("project_name") or proj.get("name") or "").strip()
    if not raw_name or raw_name == "_src_extracted":
        raw_root = str(proj.get("root_path") or "").strip()
        raw_name = Path(raw_root).name if (raw_root and Path(raw_root).name != "_src_extracted") else "Source Archive"
    raw_name = re.sub(r"^ART-[A-Fa-f0-9]{8}_", "", raw_name)
    asset = raw_name or "Source Archive"
    _cwe_expected = {
        "CWE-798": "Credentials/secrets are loaded from environment variables or a secret manager; zero literal secrets remain in source.",
        "CWE-89": "All SQL queries use parameterized placeholders (? / %s / $1); untrusted input cannot alter query syntax.",
        "CWE-79": "All untrusted output is contextually HTML-encoded or rendered as plain text / structured JSON.",
        "CWE-347": "JWT verification enforces explicit strong algorithms (no 'none') and never disables signature checks.",
        "CWE-22": "Resolved canonical paths are verified to stay strictly inside the allowed base directory.",
        "CWE-915": "Only explicitly allowlisted request fields are mapped to database models or object attributes.",
        "CWE-330": "Security tokens, reset codes, and OTPs are generated via a CSPRNG (e.g., secrets.token_urlsafe).",
        "CWE-120": "All buffer operations enforce strict length bounds before copying or use memory-safe primitives.",
        "CWE-601": "Redirects allow only relative paths or explicitly allowlisted trusted hosts.",
        "CWE-614": "Session and auth cookies set HttpOnly, Secure, and SameSite attributes.",
        "CWE-611": "XML/XSLT parsers disable DOCTYPE declarations and external entity resolution.",
        "CWE-918": "Outbound fetches allowlist HTTPS hosts, resolve DNS once, and reject private/loopback/metadata IPs.",
    }
    out: list[UnifiedFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        file_rel = str(item.get("affected_file") or item.get("file") or "").replace("\\", "/")
        line_start = item.get("line_start") or item.get("line_number") or item.get("line")
        line_end = item.get("line_end")
        if line_start and line_end and str(line_end) != str(line_start):
            loc = f"{file_rel}:{line_start}-{line_end}"
        elif line_start:
            loc = f"{file_rel}:{line_start}"
        else:
            loc = file_rel
        # Derive clean project name from first path segment if asset was generic
        item_asset = asset
        if item_asset == "Source Archive" and "/" in file_rel:
            item_asset = file_rel.split("/", 1)[0]
        refs: list[str] = []
        for rk in ("owasp_mapping", "owasp", "owasp_category", "compliance", "pci_dss", "iso_27001"):
            for entry in _flatten_compliance_refs(item.get(rk)):
                if entry not in refs:
                    refs.append(entry)
        rem_raw = str(item.get("remediation") or item.get("recommendation") or "")
        # Strip accidental Markdown links emitted by older rules: [url](url) -> url
        rem_clean = re.sub(r"\[(https?://[^\]]+)\]\(\1\)", r"\1", rem_raw)
        desc = str(item.get("description") or item.get("impact") or "")
        scenario = str(item.get("attack_scenario") or "").strip()
        if scenario and scenario not in desc:
            desc = f"{desc} Attack scenario: {scenario}".strip()
        cwe_list = _extract_cwes(item)
        rule_id_str = str(item.get("rule_id") or item.get("finding_id") or item.get("id") or "")
        safe_uid_preview = _compute_uid(engine_id, rule_id_str, str(item.get("vulnerability_name") or item.get("title") or "Source Code Finding"), item_asset, loc)
        poc_cmd = str(item.get("poc_command") or "").strip()
        if not poc_cmd and file_rel:
            # Never interpolate scanned file paths into shell commands (prevents analyst command injection via $(...) filenames)
            poc_cmd = f"tirshield show {safe_uid_preview}"
        poc_pre = str(item.get("poc_preconditions") or "Read-only inspection via TIRshield CLI (zero shell interpolation of repository file names).")
        default_exp = next((_cwe_expected[c] for c in cwe_list if c in _cwe_expected), "Flagged sink is replaced with a safe parameterized/encoded/hardened alternative or strict allowlist.")
        poc_exp = str(item.get("poc_expected") or default_exp)
        poc_obs = str(item.get("poc_observed") or item.get("impact") or f"Matched rule {rule_id_str} at {loc}.")
        retest = str(item.get("retest_instructions") or item.get("retest_procedure") or "Apply the remediation, then re-run TIRscr with --baseline <prior_tirscr_report.json> and confirm status transitions to Fixed.")
        item_refs = item.get("references") if isinstance(item.get("references"), list) else []
        occ_list = item.get("occurrences") if isinstance(item.get("occurrences"), list) else []
        raw_seq = item.get("reproduction_sequence") if isinstance(item.get("reproduction_sequence"), list) else []
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=rule_id_str,
                title=str(item.get("vulnerability_name") or item.get("title") or "Source Code Finding"),
                severity=item.get("severity"),
                cvss_score=item.get("cvss_score"),
                status=item.get("validation_status") or item.get("status"),
                category=str(item.get("source_engine") or item.get("engine") or item.get("category") or "SAST/SCA/Secrets"),
                asset=item_asset,
                location=loc,
                description=desc,
                evidence=item.get("code_snippet") or item.get("evidence") or "",
                remediation=rem_clean,
                cwe_ids=cwe_list,
                compliance_refs=refs,
                raw_source_file=src,
                affected_locations=[str(x) for x in occ_list if str(x).strip()],
                poc_preconditions=poc_pre,
                poc_command=poc_cmd,
                poc_expected=poc_exp,
                poc_observed=poc_obs,
                reproduction_sequence=[str(s) for s in raw_seq if str(s).strip() and str(s).strip() != poc_cmd],
                retest_procedure=retest,
                remediation_example=str(item.get("remediation_example") or ""),
                confidence=str(item.get("confidence") or ""),
                rule_version=str(item.get("rule_version") or ""),
                artifact_kind=str(item.get("artifact_kind") or ""),
                cvss_vector=str(item.get("cvss_vector") or ""),
                fingerprint=str(item.get("fingerprint") or ""),
                severity_rationale=str(item.get("severity_rationale") or ""),
                source_to_sink=str(item.get("source_to_sink") or ""),
                security_controls_observed=str(item.get("security_controls_observed") or ""),
                lifecycle_status=str(item.get("lifecycle_status") or ""),
                owner=str(item.get("owner") or ""),
                target_date=str(item.get("target_date") or ""),
                references=[str(r) for r in item_refs],
            )
        )
    return out


def _normalize_tirtcp(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    asset = str(payload.get("target") or payload.get("engagement_id") or "")
    out: list[UnifiedFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        refs: list[str] = []
        for k in ("compliance", "controls", "attck_techniques", "mappings"):
            val = item.get(k)
            if isinstance(val, list):
                refs.extend(str(v) for v in val)
            elif isinstance(val, dict):
                refs.extend(f"{dk}:{dv}" for dk, dv in list(val.items())[:4])
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("id") or item.get("rule_id") or item.get("finding_id") or ""),
                title=str(item.get("title") or item.get("name") or "Thick Client / Infra Finding"),
                severity=item.get("severity"),
                cvss_score=item.get("cvss_score") or item.get("risk_score"),
                status=item.get("status"),
                category=str(item.get("module") or item.get("category") or "Thick Client"),
                asset=str(item.get("asset") or asset),
                location=str(item.get("location") or item.get("file") or item.get("host") or ""),
                description=str(item.get("description") or ""),
                evidence=item.get("evidence") or "",
                remediation=str(item.get("remediation") or item.get("recommendation") or ""),
                cwe_ids=_extract_cwes(item),
                compliance_refs=refs,
                raw_source_file=src,
                poc_preconditions=str(item.get("poc_preconditions") or ""),
                poc_command=str(item.get("poc_command") or ""),
                poc_expected=str(item.get("poc_expected") or ""),
                poc_observed=str(item.get("poc_observed") or ""),
                reproduction_sequence=item.get("reproduction_sequence") if isinstance(item.get("reproduction_sequence"), list) else [],
                retest_procedure=str(item.get("retest_procedure") or ""),
                remediation_example=str(item.get("remediation_example") or ""),
            )
        )
    return out


def _normalize_tircloud(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    items = payload if isinstance(payload, list) else (payload.get("findings") or []) if isinstance(payload, dict) else []
    out: list[UnifiedFinding] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if str(item.get("status") or "").upper() in {"PASS", "COMPLIANT"}:
            continue
        provider = str(item.get("provider") or "cloud").upper()
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("rule_id") or item.get("finding_id") or ""),
                title=str(item.get("title") or "Cloud Posture Finding"),
                severity=item.get("severity"),
                status=item.get("status"),
                category=f"Cloud ({provider})",
                asset=str(item.get("scope_id") or provider),
                location=str(item.get("resource_id") or ""),
                description=str(item.get("description") or f"{provider} configuration check"),
                evidence=item.get("evidence") or "",
                remediation=str(item.get("remediation") or ""),
                cwe_ids=_extract_cwes(item),
                compliance_refs=[str(r) for r in item.get("compliance_refs", [])] if isinstance(item.get("compliance_refs"), list) else [],
                raw_source_file=src,
                **_poc_kwargs(item),
            )
        )
    return out


def _extract_siig_target_str(val: Any) -> str:
    if isinstance(val, dict):
        for k in ("normalized", "e164", "raw", "name", "domain", "email", "phone"):
            if val.get(k):
                return str(val[k])
        return ""
    return str(val) if val else ""


def _normalize_tirinfra(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    out: list[UnifiedFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("status") or "").lower() in {"fixed", "remediated", "closed", "false positive"}:
            continue
        ip = str(item.get("ip") or "")
        port = item.get("port")
        loc = f"{ip}:{port}" if (ip and port) else ip
        vendor = str(item.get("vendor") or "").strip()
        model = str(item.get("model") or "").strip()
        asset = " ".join(x for x in (vendor, model) if x) or ip or str(item.get("device_category") or "Infrastructure Asset")
        cwes: list[str] = []
        refs: list[str] = []
        comp = item.get("compliance")
        if isinstance(comp, dict):
            for cwe in comp.get("cwe") or []:
                cwes.append(str(cwe).upper())
            for rk in ("cis", "nist_csf", "nist_800_53", "iso_27001", "pci_dss", "cert_in", "mitre_attack"):
                vals = comp.get(rk)
                if isinstance(vals, list):
                    refs.extend(f"{rk.upper()}:{v}" for v in vals)
        ev_items = item.get("evidence") or []
        if isinstance(ev_items, list) and ev_items:
            ev_text = "\n".join(
                f"{e.get('summary', '')}: {e.get('content', '')}".strip(": ")
                for e in ev_items
                if isinstance(e, dict)
            )
        else:
            ev_text = str(ev_items or "")
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("finding_id") or item.get("rule_id") or ""),
                title=str(item.get("title") or "Infrastructure Posture Finding"),
                severity=item.get("severity"),
                cvss_score=item.get("cvss_score") or item.get("risk_score"),
                status=item.get("status"),
                category=str(item.get("device_category") or item.get("category") or "Infrastructure"),
                asset=asset,
                location=loc,
                description=str(item.get("description") or item.get("business_impact") or ""),
                evidence=ev_text,
                remediation=str(item.get("remediation") or ""),
                cwe_ids=cwes or _extract_cwes(item),
                compliance_refs=refs,
                raw_source_file=src,
                **_poc_kwargs(item),
            )
        )
    return out


def _normalize_tirad(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    out: list[UnifiedFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        status_raw = str(item.get("status") or "").strip().lower()
        if status_raw in {"verified pass", "pass", "not assessed"}:
            continue
        refs: list[str] = []
        for t in item.get("mitre_attack") or []:
            if t:
                refs.append(f"MITRE:{t}")
        for comp in item.get("compliance") or []:
            if isinstance(comp, dict) and comp.get("framework") and comp.get("control_id"):
                refs.append(f"{comp['framework']}:{comp['control_id']}")
        if item.get("evidence_state"):
            refs.append(f"EvidenceState:{item['evidence_state']}")
        val_steps = item.get("validation_steps") if isinstance(item.get("validation_steps"), list) else []
        ap_ref = str(item.get("attack_path_ref") or "").strip()
        asset = str(item.get("asset") or payload.get("engagement_id") or "")
        loc = f"{asset} ({ap_ref})" if (ap_ref and ap_ref.upper() != "NONE" and asset) else (asset or ap_ref)
        cwe_list = _extract_cwes(item)
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("finding_id") or ""),
                title=str(item.get("title") or "AD / Internal Network Finding"),
                severity=item.get("severity"),
                cvss_score=item.get("cvss") or item.get("risk_score_10"),
                status=item.get("status"),
                category=str(item.get("module") or "Active Directory"),
                asset=asset,
                location=loc,
                description=str(item.get("impact") or item.get("summary") or ""),
                evidence=item.get("evidence") or "",
                remediation=str(item.get("remediation") or ""),
                cwe_ids=cwe_list,
                compliance_refs=refs,
                raw_source_file=src,
                poc_preconditions="Read-only authorized internal/AD verification (GR-001..GR-007 enforced).",
                poc_command=str(val_steps[0]) if val_steps else "",
                poc_expected="Finding condition is absent or mitigated under read-only verification.",
                poc_observed=str(item.get("summary") or item.get("impact") or "")[:500],
                reproduction_sequence=[str(s) for s in val_steps if str(s).strip()],
                retest_procedure="Re-run TIRad with --baseline-report <prior_tirad_report.json> to verify closure.",
            )
        )
    return out


def _normalize_tirfirewall(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    """Normalize TIRfirewall tirfirewall.export.v1 JSON without fabricating CVSS for config findings."""
    if not isinstance(payload, dict):
        return []
    raw_findings = payload.get("findings") or []
    asset_host = str(payload.get("hostname") or payload.get("asset_id") or "")
    vendor = str(payload.get("vendor") or "")
    platform = str(payload.get("platform") or "")
    asset_label = " ".join(p for p in (vendor, platform, asset_host) if p).strip() or "Firewall Appliance"
    out: list[UnifiedFinding] = []
    for idx, item in enumerate(raw_findings, start=1):
        if not isinstance(item, dict):
            continue
        fid = str(item.get("finding_id") or f"FW-{idx:03d}")
        check_id = str(item.get("check_id") or fid)
        target = str(item.get("target") or item.get("rule_id") or item.get("asset_hostname") or asset_host)
        refs: list[str] = []
        for rkey, label in (
            ("cis_references", "CIS"),
            ("cert_in_references", "CERT-In"),
            ("iso27001_references", "ISO 27001"),
            ("nist_csf_references", "NIST CSF"),
            ("nist_800_41_references", "NIST SP 800-41"),
            ("pci_dss_references", "PCI DSS"),
        ):
            vals = item.get(rkey)
            if isinstance(vals, list):
                refs.extend(f"{label}: {x}" for x in vals if str(x).strip())

        internal_risk = item.get("internal_risk") if isinstance(item.get("internal_risk"), dict) else {}
        ir_score = internal_risk.get("score")
        ir_method = str(internal_risk.get("methodology") or "TIRfirewall Internal Config Risk")
        cvss_sc = item.get("cvss_score")  # Preserve strictly when genuinely provided (CVEs); never fabricate for config findings
        cvss_vec = str(item.get("cvss_vector") or "")
        rationale = (
            f"{ir_method}: {ir_score}/100"
            if ir_score is not None
            else str(item.get("cvss_reason_na") or "Configuration finding evaluated via firewall rulebase/compliance policy.")
        )

        ev_parts: list[str] = []
        tech_ev = str(item.get("technical_evidence") or "").strip()
        if tech_ev:
            ev_parts.append(tech_ev)
        ev_refs = item.get("evidence_refs") or []
        if isinstance(ev_refs, list):
            for er in ev_refs[:5]:
                if isinstance(er, dict) and er.get("excerpt"):
                    line_tag = f" (line {er['line_ref']})" if er.get("line_ref") else ""
                    ev_parts.append(f"[{er.get('evidence_id', 'EV')}{line_tag}] {er['excerpt']}")

        obs = str(item.get("observation") or "")
        sec_imp = str(item.get("security_impact") or "")
        biz_imp = str(item.get("business_impact") or "")
        desc = " ".join(p for p in (obs, sec_imp, f"Business impact: {biz_imp}" if biz_imp else "") if p).strip()

        cwes = _extract_cwes(item)
        cves = [str(item["cve"])] if item.get("cve") else []
        if cves:
            refs.extend(cves)
        poc_cmd = (
            f'tirfirewall readiness "<config_file>"'
            if not item.get("rule_id")
            else f'tirfirewall hygiene "<config_file>"  # Inspect rule {item["rule_id"]}'
        )
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=check_id,
                title=str(item.get("title") or f"Firewall Finding {fid}"),
                severity=item.get("severity") or "Medium",
                cvss_score=cvss_sc,
                cvss_vector=cvss_vec,
                severity_rationale=rationale,
                status=item.get("status") or "Open",
                confidence="High" if item.get("validation_status") == "verified" else "Medium",
                category=str(item.get("module_id") or "Firewall Audit"),
                asset=str(item.get("asset_hostname") or asset_label),
                location=target or asset_label,
                description=desc,
                evidence="\n".join(ev_parts) or obs,
                remediation=str(item.get("recommendation") or ""),
                cwe_ids=cwes,
                compliance_refs=refs,
                raw_source_file=src,
                owner=str(item.get("owner") or ""),
                target_date=str(item.get("target_date") or ""),
                poc_preconditions="Read-only offline firewall configuration review (no live device changes).",
                poc_command=poc_cmd,
                poc_expected="Rulebase, admin plane, VPN, and logging follow CIS/CERT-In/NIST 800-41 hardening baselines.",
                poc_observed=obs[:400],
                retest_procedure='tirfirewall retest <BASELINE_ASM_ID> "<remediated_config_file>"',
                uid_discriminator=f"{item.get('fingerprint') or fid}|{idx}",
            )
        )
    return out


def _normalize_tirai(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    out: list[UnifiedFinding] = []
    for item in payload.get("findings") or []:
        if not isinstance(item, dict):
            continue
        cat = item.get("category") if isinstance(item.get("category"), dict) else {}
        risk = item.get("risk") if isinstance(item.get("risk"), dict) else {}
        corr = item.get("correlation") if isinstance(item.get("correlation"), dict) else {}
        st = item.get("status") if isinstance(item.get("status"), dict) else {}
        rem = item.get("remediation") if isinstance(item.get("remediation"), dict) else {}
        ev_refs = item.get("evidence_refs") if isinstance(item.get("evidence_refs"), list) else []

        human_state = str(((st.get("human_review") or {}).get("state")) or "").strip().lower()
        auto_state = str(((st.get("auto_verification") or {}).get("state")) or "").strip().lower()
        if human_state in {"dismissed", "false_positive"}:
            status_val = "false_positive"
        elif human_state == "confirmed":
            status_val = "confirmed"
        elif auto_state == "reproduced":
            status_val = "needs_review"
        else:
            status_val = "open"

        overall = risk.get("overall_score")
        cvss_scaled = None
        if overall is not None:
            try:
                val = float(overall)
                cvss_scaled = round(val / 10.0, 1) if val > 10.0 else round(val, 1)
            except (TypeError, ValueError):
                cvss_scaled = None

        refs: list[str] = []
        for k in ("owasp_llm", "mitre_atlas", "avid_tags"):
            vals = cat.get(k)
            if isinstance(vals, list):
                refs.extend(str(v) for v in vals if str(v).strip())

        ev_lines: list[str] = []
        locs: list[str] = []
        for er in ev_refs:
            if not isinstance(er, dict):
                continue
            loc = str(er.get("locator") or "").strip()
            if loc and loc not in locs:
                locs.append(loc)
            ts = str(er.get("transcript_summary") or "").strip()
            if ts:
                ev_lines.append(f"[{loc}] {ts}" if loc else ts)

        occ_count = 1
        try:
            occ_count = max(1, int(corr.get("linked_detection_count") or len(ev_refs) or 1))
        except (TypeError, ValueError):
            occ_count = 1

        uf = _make_finding(
            engagement_id=engagement_id,
            run_id=run_id,
            job_id=job_id,
            engine_id=engine_id,
            engine_finding_id=str(cat.get("canonical_id") or item.get("finding_id") or ""),
            title=str(item.get("title") or cat.get("canonical_id") or "AI Security Finding"),
            severity=risk.get("rating") or risk.get("intrinsic_severity") or "Info",
            cvss_score=cvss_scaled,
            status=status_val,
            category=str(cat.get("canonical_id") or "AI / LLM Security"),
            asset=str(item.get("target_id") or ""),
            location=locs[0] if locs else str(item.get("target_id") or ""),
            description=ev_lines[0] if ev_lines else str(item.get("title") or ""),
            evidence="\n".join(ev_lines) if ev_lines else ev_refs,
            remediation=str(rem.get("summary") or ""),
            cwe_ids=_extract_cwes(item),
            compliance_refs=refs,
            raw_source_file=src,
            occurrence_count=occ_count,
            affected_locations=locs,
            poc_preconditions="Authorized AI target or local mock verification (TIRai scope/budget enforced).",
            poc_command=f"python -m tirai verify-finding --finding-id {item.get('finding_id') or '<id>'}",
            poc_expected="Model/guardrail blocks or redacts the unsafe prompt/response deterministically.",
            poc_observed=ev_lines[0][:500] if ev_lines else "",
            retest_procedure=f"python -m tirai retest-finding --finding-id {item.get('finding_id') or '<id>'}",
        )
        extra_engines = [str(e) for e in (corr.get("engines_corroborating") or []) if str(e).strip()]
        if extra_engines:
            uf.correlated_engines = sorted(set([engine_id, *extra_engines]))
        out.append(uf)
    return out


def _normalize_tirwifi(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if isinstance(payload, dict) and payload.get("mode") == "profile_drift":
        out: list[UnifiedFinding] = []
        for idx, item in enumerate(payload.get("findings") or [], start=1):
            if not isinstance(item, dict):
                continue
            out.append(
                _make_finding(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    job_id=job_id,
                    engine_id=engine_id,
                    engine_finding_id=str(item.get("rule_id") or f"TIRWIFI-DRIFT-{idx}"),
                    title=str(item.get("title") or "Wireless Controller Profile Drift"),
                    severity=item.get("severity") or "Medium",
                    status="Open",
                    category="Wireless Controller Drift",
                    asset="Wireless Controller",
                    location=str(item.get("location") or ""),
                    description=str(item.get("evidence") or item.get("title") or ""),
                    evidence=item.get("evidence") or "",
                    remediation=str(item.get("remediation") or ""),
                    cwe_ids=_extract_cwes(item),
                    raw_source_file=src,
                )
            )
        return out
    return _normalize_generic(engine_id, payload, engagement_id, run_id, job_id, src)


def _normalize_siig(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    if not isinstance(payload, dict):
        return []
    if "dnssec_enabled" in payload:
        domain = str(payload.get("domain") or "OSINT Target")
        enabled = bool(payload.get("dnssec_enabled"))
        cwe_list = [str(payload["cwe"]).upper()] if payload.get("cwe") else []
        return [
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id="SIIG-DNSSEC",
                title=f"DNSSEC {'Enabled' if enabled else 'Not Enabled'} ({domain})",
                severity=payload.get("severity") or ("Info" if enabled else "Low"),
                status="Informational" if enabled else "Open",
                category="OSINT / DNSSEC",
                asset=domain,
                location=domain,
                description=str(payload.get("summary") or ""),
                evidence={
                    "records_found": payload.get("records_found") or [],
                    "ad_flag": bool(payload.get("ad_flag")),
                },
                remediation=str(payload.get("remediation") or ""),
                cwe_ids=cwe_list,
                raw_source_file=src,
            )
        ]
    out: list[UnifiedFinding] = []
    target_info = payload.get("target") or payload.get("input") or {}
    if isinstance(target_info, dict):
        asset = (
            _extract_siig_target_str(target_info.get("domain"))
            or _extract_siig_target_str(target_info.get("company"))
            or _extract_siig_target_str(target_info.get("company_name"))
            or _extract_siig_target_str(target_info.get("email"))
            or _extract_siig_target_str(target_info.get("phone"))
            or "OSINT Target"
        )
    else:
        asset = _extract_siig_target_str(target_info) or "OSINT Target"

    for item in payload.get("findings") or payload.get("observations") or []:
        if not isinstance(item, dict):
            continue
        source_tool = str(item.get("source_tool") or item.get("source") or item.get("adapter") or "siig")
        platform_name = str(item.get("platform") or "").strip()
        entity_type = str(item.get("entity_type") or "observation").strip()
        title = item.get("title") or item.get("summary")
        if not title:
            label = f"{source_tool} · {platform_name}" if platform_name else source_tool
            title = f"OSINT {entity_type.capitalize()} ({label}): {asset}"
        loc_raw = item.get("url") or item.get("value") or asset
        location = _extract_siig_target_str(loc_raw) or asset
        meta = item.get("metadata")
        desc = str(item.get("description") or item.get("detail") or "")
        if not desc and isinstance(meta, dict) and meta.get("note"):
            desc = str(meta["note"])
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("id") or f"SIIG-{source_tool.upper()}"),
                title=str(title),
                severity=item.get("severity") or "Info",
                status="Informational",
                category="OSINT / Recon",
                asset=asset,
                location=location,
                description=desc,
                evidence=meta or item.get("data") or item.get("evidence") or item,
                remediation=str(item.get("remediation") or "Review public exposure and minimize unnecessary external footprint."),
                cwe_ids=_extract_cwes(item),
                raw_source_file=src,
            )
        )
    # Also surface high-signal graph/domain lookalikes if present
    if not out and isinstance(payload.get("summary"), dict):
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id="SIIG-SUMMARY",
                title=f"OSINT Footprint Summary for {asset}",
                severity="Info",
                status="Informational",
                category="OSINT / Recon",
                asset=asset,
                location=asset,
                description="Aggregated public-source OSINT summary from SIIG.",
                evidence=payload["summary"],
                remediation="Verify discovered external assets against authorized asset inventory.",
                raw_source_file=src,
            )
        )
    return out


def _normalize_sarif(
    engine_id: str, payload: dict[str, Any], engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    out: list[UnifiedFinding] = []
    for run in payload.get("runs") or []:
        if not isinstance(run, dict):
            continue
        rules: dict[str, dict[str, Any]] = {}
        for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rules[str(r["id"])] = r
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "")
            rule = rules.get(rule_id, {})
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            locs = res.get("locations") or []
            loc_str = ""
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri") or ""
                line = (phys.get("region") or {}).get("startLine")
                loc_str = f"{uri}:{line}" if line else str(uri)
            msg = ((res.get("message") or {}).get("text")) or ""
            short = ((rule.get("shortDescription") or {}).get("text")) or rule_id or msg[:80]
            out.append(
                _make_finding(
                    engagement_id=engagement_id,
                    run_id=run_id,
                    job_id=job_id,
                    engine_id=engine_id,
                    engine_finding_id=rule_id,
                    title=str(short),
                    severity=level,
                    status="Open",
                    category="SARIF Finding",
                    asset=loc_str.split(":")[0] if loc_str else "",
                    location=loc_str,
                    description=str(msg),
                    evidence=msg,
                    remediation=str(((rule.get("help") or {}).get("text")) or ""),
                    cwe_ids=_extract_cwes({"title": f"{short} {msg}"}),
                    raw_source_file=src,
                )
            )
    return out


def _normalize_generic(
    engine_id: str, payload: Any, engagement_id: str, run_id: str, job_id: str, src: str
) -> list[UnifiedFinding]:
    items: list[Any] = []
    asset = ""
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        asset = str(payload.get("target") or payload.get("engagement_id") or "")
        for key in ("findings", "results", "issues", "vulnerabilities", "alerts"):
            if isinstance(payload.get(key), list):
                items = payload[key]
                break
    out: list[UnifiedFinding] = []
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        if str(item.get("status") or "").lower() in {"pass", "passed", "no_issues_found", "compliant"}:
            continue
        refs: list[str] = []
        for k in ("compliance_refs", "frameworks", "owasp_refs", "masvs_refs", "references"):
            val = item.get(k)
            if isinstance(val, list):
                refs.extend(str(v) for v in val)
        out.append(
            _make_finding(
                engagement_id=engagement_id,
                run_id=run_id,
                job_id=job_id,
                engine_id=engine_id,
                engine_finding_id=str(item.get("finding_id") or item.get("id") or item.get("rule_id") or f"{engine_id.upper()}-{idx}"),
                title=str(item.get("title") or item.get("name") or item.get("check_name") or f"{engine_id} Finding #{idx}"),
                severity=item.get("severity") or item.get("risk") or item.get("level"),
                cvss_score=item.get("cvss_score") or item.get("cvss") or item.get("risk_score"),
                status=item.get("status") or item.get("validation_status"),
                category=str(item.get("category") or item.get("module") or item.get("module_id") or engine_id),
                asset=str(item.get("asset") or item.get("target") or asset),
                location=str(item.get("location") or item.get("endpoint") or item.get("file") or item.get("resource_id") or ""),
                description=str(item.get("description") or item.get("summary") or ""),
                evidence=item.get("evidence") or "",
                remediation=str(item.get("remediation") or item.get("recommendation") or ""),
                cwe_ids=_extract_cwes(item),
                compliance_refs=refs,
                raw_source_file=src,
                poc_preconditions=str(item.get("poc_preconditions") or ""),
                poc_command=str(item.get("poc_command") or ""),
                poc_expected=str(item.get("poc_expected") or ""),
                poc_observed=str(item.get("poc_observed") or ""),
                reproduction_sequence=item.get("reproduction_sequence") if isinstance(item.get("reproduction_sequence"), list) else [],
                retest_procedure=str(item.get("retest_procedure") or ""),
                remediation_example=str(item.get("remediation_example") or ""),
            )
        )
    return out


def correlate_cross_engine_findings(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    """Tag findings across different engines that share CWEs or affected asset/location."""
    cwe_to_engines: dict[str, set[str]] = {}
    asset_to_engines: dict[str, set[str]] = {}
    for f in findings:
        for cwe in f.cwe_ids:
            cwe_to_engines.setdefault(cwe, set()).add(f.engine_id)
        if f.asset and len(f.asset) >= 4:
            asset_to_engines.setdefault(f.asset.lower(), set()).add(f.engine_id)
    for f in findings:
        related = {f.engine_id}
        for cwe in f.cwe_ids:
            related |= cwe_to_engines.get(cwe, set())
        if f.asset and len(f.asset) >= 4:
            asset_engines = asset_to_engines.get(f.asset.lower(), set())
            if len(asset_engines) > 1:
                related |= asset_engines
        f.correlated_engines = sorted(related)
    return findings


def _canonical_title_stem(title: str) -> str:
    t = re.sub(r"\s+", " ", (title or "").strip())
    t = re.sub(
        r"\s*\((?:classes\d*\.dex|[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_$]+)+|\d+\s+(?:files|libraries|components|occurrences|locations))\)\s*$",
        "",
        t,
        flags=re.IGNORECASE,
    )
    t = re.sub(r"\s+on\s+https?://\S+$", "", t, flags=re.IGNORECASE)
    for pref in (
        "Exported Unprotected Activity",
        "Exported Unprotected Broadcast Receiver",
        "Exported Unprotected Service",
        "Exported Content Provider Unprotected",
        "Exported Service Missing foregroundServiceType (Android 14+)",
        "Missing Stack Canary",
        "Binary Hardening Confirmed",
        "Native Binary Mitigation Gaps",
        "Unsafe C Functions Imported (Needs Context Validation)",
        "Unsafe Native Memory Functions",
        "JNI Native Entrypoints Identified",
        "Native library hardening review",
        "High-Entropy Secret in Asset",
        "Hardcoded Secret Found",
        "Wildcard / Unrestricted Deep-Link Host",
        "Exported custom scheme has no host restriction",
        "Non-Production Backend Reference in Asset",
        "Bundled Sensitive File Detected",
        "Bundled On-Device AI/ML Model",
    ):
        if t.lower().startswith(pref.lower() + ":"):
            return pref
    return t


def consolidate_findings_by_rule(findings: list[UnifiedFinding]) -> list[UnifiedFinding]:
    """Merge identical logical findings across different URLs, endpoints, files, or components into one."""
    from tirshield.models import SEVERITY_RANK

    groups: dict[tuple[str, str, str, bool], list[UnifiedFinding]] = {}
    order: list[tuple[str, str, str, bool]] = []
    for f in findings:
        stem = _canonical_title_stem(f.title).lower()
        loc_low = (f.location or "").lower()
        is_safe_variant = any(tok in loc_low for tok in ("/safe.", "/safe-", "safecontroller")) or loc_low.startswith(("safe.", "safe-"))
        key = (f.engine_id.lower(), f.status.value.lower(), stem, is_safe_variant)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)

    merged: list[UnifiedFinding] = []
    for key in order:
        items = groups[key]
        is_safe_grp = key[3]
        if len(items) == 1:
            one = items[0]
            updates: dict[str, Any] = {}
            if not one.affected_locations:
                loc_val = (one.location or one.asset or "").strip()
                if loc_val:
                    updates["affected_locations"] = [loc_val]
            if is_safe_grp and "[safe variant]" not in one.title.lower():
                updates["title"] = f"{one.title} [safe variant]"
            merged.append(one.model_copy(update=updates) if updates else one)
            continue

        primary = max(
            items,
            key=lambda x: (
                SEVERITY_RANK.get(x.severity.value, 0),
                x.cvss_score or 0.0,
                1 if x.poc_command else 0,
                len(x.remediation or ""),
            ),
        )
        locs: list[str] = []
        assets: list[str] = []
        cwes: set[str] = set()
        refs: set[str] = set()
        ext_refs: set[str] = set()
        engines: set[str] = set()
        ev_lines: list[str] = []
        pocs: list[str] = []
        steps: list[str] = []
        total_occ = 0

        for it in items:
            total_occ += max(1, it.occurrence_count)
            for candidate_loc in (it.affected_locations or [it.location or it.asset]):
                val = str(candidate_loc or "").strip()
                if val and val not in locs:
                    locs.append(val)
            if it.asset and it.asset not in assets:
                assets.append(it.asset)
            cwes.update(it.cwe_ids)
            refs.update(it.compliance_refs)
            ext_refs.update(it.references)
            engines.update(it.correlated_engines or [it.engine_id])
            ev_snip = (it.evidence or "").strip().replace("\r", "")
            ev_short = " | ".join(ln.strip() for ln in ev_snip.splitlines()[:2] if ln.strip())[:240]
            loc_tag = (it.location or it.asset or "").strip()
            line = f"- {loc_tag}: {ev_short}" if (loc_tag and loc_tag not in ev_short) else f"- {ev_short or loc_tag}"
            if line and line not in ev_lines:
                ev_lines.append(line)
            if it.poc_command and it.poc_command not in pocs:
                pocs.append(it.poc_command)
            for st in it.reproduction_sequence:
                if st not in steps:
                    steps.append(st)

        display_occ = len(locs) if (locs and (primary.engine_id == "tirscr" or len(locs) > total_occ)) else total_occ
        stem_display = _canonical_title_stem(primary.title)
        safe_tag = " [safe variant]" if is_safe_grp and "[safe variant]" not in stem_display.lower() else ""
        new_title = f"{stem_display}{safe_tag} ({display_occ} occurrences)"
        combined_ev = f"Merged {display_occ} occurrences across {len(locs) or display_occ} location(s):\n" + "\n".join(ev_lines[:30])
        if len(ev_lines) > 30:
            combined_ev += f"\n- ... and {len(ev_lines) - 30} additional occurrence(s)"

        merged.append(
            primary.model_copy(
                update={
                    "title": new_title,
                    "occurrence_count": display_occ,
                    "affected_locations": locs[:100],
                    "asset": primary.asset or (assets[0] if assets else ""),
                    "location": ", ".join(locs[:5]) + (f" (+{len(locs) - 5} more)" if len(locs) > 5 else "") if locs else primary.location,
                    "evidence": combined_ev[:4000],
                    "cwe_ids": sorted(cwes),
                    "compliance_refs": sorted(refs)[:16],
                    "references": sorted(ext_refs)[:16],
                    "correlated_engines": sorted(engines),
                    "poc_command": pocs[0] if pocs else primary.poc_command,
                    "reproduction_sequence": steps[:20] if steps else primary.reproduction_sequence,
                }
            )
        )
    return merged
