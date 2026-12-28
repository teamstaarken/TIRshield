"""API Rate Limiting / Resource Consumption & Sensitive Data Exposure Assessment Modules."""

from __future__ import annotations

import re

import httpx

from ..core.evidence import capture_http_exchange
from ..core.redaction import redact_text
from ..models import AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext, build_async_client, resolve_endpoint

RATE_LIMIT_HEADERS = (
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "ratelimit-limit",
    "ratelimit-remaining",
    "retry-after",
)

SENSITIVE_DATA_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("Email Address PII", "Medium", re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]{2,}\b")),
    ("Indian PAN Identifier", "High", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("Indian Aadhaar-Like 12-Digit ID", "High", re.compile(r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b")),
    ("Indian Mobile Number", "Medium", re.compile(r"\b(?:\+91[-\s]?)?[6-9]\d{9}\b")),
    ("Embedded JWT Token", "High", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("AWS Access Key ID", "Critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Material", "Critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]


def _mask_match(val: str) -> str:
    if len(val) <= 6:
        return "***"
    return f"{val[:3]}***{val[-2:]}"


async def probe_api_rate_limiting(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    OWASP API4:2023 (Unrestricted Resource Consumption):
    Verify presence of rate-limit headers and perform bounded non-destructive GET burst check.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Rate-limit burst testing disabled in passive mode.",
            conclusive=False,
        )

    endpoints = [ep for ep in (ctx.probe_endpoints or []) if "?" not in ep][:5]
    if not endpoints:
        endpoints = ["/"]

    burst_size = 8
    findings: list[ProbeFinding] = []
    tested = 0

    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in endpoints:
            url = resolve_endpoint(target, ep)
            saw_429 = False
            saw_rate_headers = False
            statuses: list[int] = []

            for _ in range(burst_size):
                try:
                    resp = await client.get(url)
                except httpx.HTTPError:
                    break
                statuses.append(resp.status_code)
                if resp.status_code == 429:
                    saw_429 = True
                    break
                lower_hdrs = {k.lower() for k in resp.headers}
                if any(h in lower_hdrs for h in RATE_LIMIT_HEADERS):
                    saw_rate_headers = True

            if not statuses:
                continue
            tested += 1

            if not saw_429 and not saw_rate_headers and all(200 <= s < 400 for s in statuses):
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_rate_limit:missing:{ep}",
                        title=f"No Rate-Limiting Headers or Throttling Observed on '{ep}'",
                        severity="Medium",
                        evidence=(
                            f"Sent {len(statuses)} rapid GET requests to {url}; all returned HTTP {statuses[0]} "
                            "with no RateLimit-* / X-RateLimit-* headers or HTTP 429 response."
                        ),
                        remediation="Configure per-IP / per-identity rate limiting at the API gateway and return standard RateLimit headers / HTTP 429.",
                        cwe="CWE-770",
                        confidence="SIGNAL",
                        finding_type="MISCONFIGURATION",
                        endpoint=ep,
                        method="GET",
                        owasp_api="API4:2023 Unrestricted Resource Consumption",
                    )
                )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Rate-limit assessment flagged {len(findings)} endpoint(s) lacking throttling signals."
            if findings
            else f"Rate-limiting controls or headers observed across {tested} endpoint(s)."
        ),
        conclusive=tested > 0,
    )


async def probe_api_sensitive_data(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Scan live API responses across discovered/configured endpoints for PII, financial/government IDs,
    tokens, and internal system details (with automatic masking in report evidence).
    """
    endpoints = (ctx.probe_endpoints or [])[:15]
    if not endpoints:
        endpoints = ["/"]

    findings: list[ProbeFinding] = []
    scanned = 0

    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in endpoints:
            url = resolve_endpoint(target, ep)
            try:
                resp = await client.get(url)
            except httpx.HTTPError:
                continue
            scanned += 1
            if resp.status_code >= 400 or not resp.text:
                continue

            body_sample = resp.text[:25000]
            for label, severity, pattern in SENSITIVE_DATA_PATTERNS:
                matches = pattern.findall(body_sample)
                if not matches:
                    continue
                masked_samples = ", ".join(_mask_match(str(m)) for m in matches[:3])
                req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_sensitive_data:{label.lower().replace(' ', '_')}:{ep}",
                        title=f"Sensitive Data Exposure ({label}) on '{ep}'",
                        severity=severity,  # type: ignore[arg-type]
                        evidence=f"GET {url} exposed {len(matches)} {label} match(es) (masked samples: {masked_samples}).",
                        remediation="Minimize, mask, or tokenize PII/credentials in API responses and enforce field-level authorization (DPDP Rules 2025 Rule 6).",
                        cwe="CWE-359",
                        confidence="SIGNAL" if label in {"Email Address PII", "Indian Mobile Number"} else "CONFIRMED",
                        endpoint=ep,
                        method="GET",
                        owasp_api="API3:2023 Broken Object Property Level Authorization",
                        request_evidence=req_ev,
                        response_evidence=redact_text(resp_ev),
                    )
                )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Sensitive data scan inspected {scanned} endpoint(s); flagged {len(findings)} potential PII/secret exposure(s)."
            if findings
            else f"Sensitive data scan inspected {scanned} endpoint(s); no unmasked PII or secret patterns detected."
        ),
        conclusive=scanned > 0,
    )
