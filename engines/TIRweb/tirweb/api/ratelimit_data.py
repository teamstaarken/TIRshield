"""API Rate Limiting / Resource Consumption & Sensitive Data Exposure Assessment Modules."""

from __future__ import annotations

import json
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

PII_FIELD_NAMES = {
    "customer_mobile", "mobile", "mobile_number", "phone", "phone_number",
    "email", "customer_email", "payment_id", "card_number", "pan", "aadhaar",
}
DRF_BROWSABLE_MARKERS = ("django rest framework", "rest_framework/", 'class="request-info"')
TOKEN_LOGIN_HINTS = ("kiosk-login", "guest_login", "device-login", "device-auth", "device_login")
PUBLIC_CODE_FIELDS = {"store_code", "kiosk_code", "device_code", "tenant_code", "branch_code"}


def _inspect_paginated_pii_json(body_text: str) -> tuple[list[str], int, int]:
    """Detect paginated unauthenticated collection responses carrying PII-named keys & multi-store IDs."""
    try:
        data = json.loads(body_text)
    except ValueError:
        return [], 0, 0
    if not isinstance(data, dict):
        return [], 0, 0
    is_paginated = any(k in data for k in ("total_count", "count", "next", "results"))
    records: list[dict] = []
    if isinstance(data.get("results"), list):
        records = [r for r in data["results"] if isinstance(r, dict)]
    elif isinstance(data.get("data"), list):
        records = [r for r in data["data"] if isinstance(r, dict)]
    if not records:
        return [], 0, 0
    pii_keys: set[str] = set()
    store_ids: set[str] = set()
    for rec in records[:50]:
        for k, v in rec.items():
            kl = str(k).lower()
            if kl in PII_FIELD_NAMES and v not in (None, "", []):
                pii_keys.add(str(k))
            if kl in {"store_id", "tenant_id", "branch_id"} and v not in (None, ""):
                store_ids.add(str(v))
    return sorted(pii_keys), len(store_ids), (len(records) if is_paginated else 0)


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

        # Bounded safe-active POST login anti-automation check (max 6 dummy attempts — never 100-req flooding) (AORA WEB-01)
        login_eps = [ep for ep in endpoints if any(k in ep.lower() for k in ("/login", "/signin", "/auth/token"))][:2]
        for lep in login_eps:
            lurl = resolve_endpoint(target, lep)
            l_statuses: list[int] = []
            saw_defense = False
            for idx in range(6):
                try:
                    lresp = await client.post(
                        lurl,
                        json={"username": f"tirweb_nonexistent_{idx}@example.invalid", "password": "InvalidAuditPassword!0"},
                    )
                except httpx.HTTPError:
                    break
                l_statuses.append(lresp.status_code)
                lh = {k.lower() for k in lresp.headers}
                body_l = lresp.text.lower()
                if lresp.status_code == 429 or any(h in lh for h in RATE_LIMIT_HEADERS) or any(
                    tok in body_l for tok in ("captcha", "recaptcha", "hcaptcha", "turnstile", "locked", "too many attempts")
                ):
                    saw_defense = True
                    break
            if l_statuses:
                tested += 1
                if not saw_defense and len(l_statuses) >= 5 and all(s in {200, 400, 401, 403, 422} for s in l_statuses):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_rate_limit:login_no_throttling:{lep}",
                            title=f"No Login Rate-Limiting or Anti-Automation Signals on '{lep}'",
                            severity="High",
                            evidence=(
                                f"Submitted {len(l_statuses)} bounded invalid POST login attempts to {lurl}; "
                                "no HTTP 429, RateLimit-*/Retry-After headers, lockout, or CAPTCHA signals were observed."
                            ),
                            remediation="Implement server-side rate limiting by IP and account identifier, progressive backoff/lockout, and risk-based anti-automation.",
                            cwe="CWE-307",
                            confidence="SIGNAL",
                            finding_type="MISCONFIGURATION",
                            endpoint=lep,
                            method="POST",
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
            body_low = body_sample.lower()

            # Detect Django REST Framework Browsable API exposure on unauthenticated/API endpoints (WEB-005 / WEB-010)
            if any(m in body_low for m in DRF_BROWSABLE_MARKERS):
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_sensitive_data:drf_browsable:{ep}",
                        title=f"Django REST Framework Browsable API Enabled on '{ep}'",
                        severity="Low",
                        evidence=f"GET {url} (HTTP {resp.status_code}) rendered DRF browsable HTML interface.",
                        remediation="Disable BrowsableAPIRenderer in production REST_FRAMEWORK DEFAULT_RENDERER_CLASSES.",
                        cwe="CWE-200",
                        confidence="CONFIRMED",
                        finding_type="MISCONFIGURATION",
                        endpoint=ep,
                        method="GET",
                        owasp_api="API8:2023 Security Misconfiguration",
                    )
                )

            # Detect unauthenticated paginated collection exposing PII keys / cross-store records (WEB-005)
            if not ctx.primary_auth.is_authenticated and resp.status_code == 200:
                pii_keys, store_count, page_items = _inspect_paginated_pii_json(resp.text[:100000])
                if pii_keys or store_count >= 2:
                    req_ev, resp_ev = capture_http_exchange(resp.request, resp)
                    scope_note = (
                        f"spanning {store_count} distinct store/tenant IDs"
                        if store_count >= 2
                        else f"across {page_items} paginated record(s)"
                    )
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_sensitive_data:unauth_pii_list:{ep}",
                            title=f"Unauthenticated Access to Collection Containing PII/Multi-Store Records on '{ep}'",
                            severity="High",
                            evidence=f"Unauthenticated GET {url} returned HTTP 200 {scope_note}; populated PII field(s): {', '.join(pii_keys) or 'multi-store scoping drift'}.",
                            remediation="Require authentication + server-side object/tenant scoping, apply default-deny permissions, and omit/mask customer_mobile in list responses (DPDP Act 2023).",
                            cwe="CWE-306",
                            confidence="CONFIRMED" if pii_keys else "SIGNAL",
                            endpoint=ep,
                            method="GET",
                            owasp_api="API2:2023 Broken Authentication",
                            request_evidence=req_ev,
                            response_evidence=redact_text(resp_ev),
                        )
                    )

            # Defensive check for token/login routes lacking rate-limit headers (WEB-007)
            if any(h in ep.lower() for h in TOKEN_LOGIN_HINTS):
                hdr_keys = {k.lower() for k in resp.headers.keys()}
                if not hdr_keys.intersection(RATE_LIMIT_HEADERS):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_sensitive_data:token_login_no_ratelimit:{ep}",
                            title=f"Token/Login Endpoint '{ep}' Missing Rate-Limit Headers (Verify Device Auth)",
                            severity="Medium",
                            evidence=f"Endpoint '{ep}' matched device/guest token login pattern with no rate-limit headers. Manually verify it cannot issue tokens solely from public store/kiosk codes.",
                            remediation="Require enrolled per-device secrets/mTLS/signed certificates (never public URL codes alone) and enforce strict per-device/IP rate limiting.",
                            cwe="CWE-287",
                            confidence="SIGNAL",
                            finding_type="MISCONFIGURATION",
                            endpoint=ep,
                            method="GET",
                            owasp_api="API2:2023 Broken Authentication",
                        )
                    )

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
