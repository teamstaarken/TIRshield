"""Identity-binding, token revocation, presigned URL, upload validation & schema omission probes."""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from ..core.evidence import capture_http_exchange
from ..models import AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext, build_async_client, resolve_endpoint

ZERO_UUID = "00000000-0000-4000-8000-000000000000"
IDENTITY_HEADERS = ("Userid", "X-User-Id", "X-Tenant-Id", "X-Customer-Id")
CUSTOM_TOKEN_HEADERS = ("Xx-Authentication-Token", "Sessionkey", "X-Auth-Token", "X-Session-Key")
SCOPE_QUERY_PARAMS = {"vehicleno", "vehicle_no", "storeid", "store_id", "customerid", "customer_id", "tenantid", "tenant_id"}
PRIMARY_ID_KEYS = {"dono", "orderno", "sysorderno", "referenceno", "order_id", "sys_order_no"}


def _decode_jwt_exp(token: str) -> int | float | None:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        exp = payload.get("exp") if isinstance(payload, dict) else None
        return exp if isinstance(exp, (int, float)) else None
    except (ValueError, TypeError, UnicodeDecodeError):
        return None


def compare_access_refresh_token_ttl(
    access_token: str | None,
    refresh_token: str | None,
    *,
    check_id: str = "API-IAM-001",
) -> ProbeFinding | None:
    """Flag access tokens whose expiration equals or exceeds the refresh token lifetime (FX-10)."""
    if not access_token or not refresh_token:
        return None
    acc_exp = _decode_jwt_exp(access_token)
    ref_exp = _decode_jwt_exp(refresh_token)
    if acc_exp is None or ref_exp is None:
        return None
    if acc_exp >= ref_exp:
        return ProbeFinding(
            rule_id=f"{check_id}:api_session_auth:equal_access_refresh_ttl",
            title="Access Token Lifetime Equals or Exceeds Refresh Token Lifetime",
            severity="Medium",
            evidence=f"access.exp={int(acc_exp)} >= refresh.exp={int(ref_exp)}. Access tokens must expire well before refresh tokens.",
            remediation="Issue short-lived access tokens (5-15 minutes), longer rotating refresh tokens, and enforce server-side revocation on logout.",
            cwe="CWE-613",
            confidence="CONFIRMED",
            finding_type="MISCONFIGURATION",
            owasp_api="API2:2023 Broken Authentication",
        )
    return None


async def probe_identity_binding_headers(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Verify identity-binding & custom auth header enforcement (non-destructive GET checks):
    1. Mutating Userid / X-User-Id to '0' and '999999999' with valid caller auth (CWE-639 / CWE-345).
    2. Sending empty/invalid custom auth headers (Xx-Authentication-Token / Sessionkey) (CWE-287).
    3. Substituting X-API-Key on a Bearer-protected endpoint (cross-auth-type BFLA, CWE-285).
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Active identity-binding header checks disabled in passive mode.",
            conclusive=False,
        )

    endpoints = (ctx.probe_endpoints or [])[:8]
    if not endpoints:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_ENDPOINTS: Provide --endpoint for identity-binding header checks.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    tested = 0
    base_headers = ctx.primary_auth.to_http_headers()
    lower_base = {k.lower(): k for k in base_headers}

    async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as client:
        for ep in endpoints:
            url = resolve_endpoint(target, ep)
            try:
                baseline = await client.get(url, headers=base_headers)
            except httpx.HTTPError:
                continue
            tested += 1
            if baseline.status_code >= 400:
                continue

            # 1. Identity header mismatch & '0' fallback check
            for hdr in IDENTITY_HEADERS:
                if hdr.lower() not in lower_base and not ctx.primary_auth.is_authenticated:
                    continue
                if hdr.lower() in lower_base:
                    for probe_val in ("0", "999999999"):
                        if str(base_headers[lower_base[hdr.lower()]]) == probe_val:
                            continue
                        mut_headers = dict(base_headers)
                        mut_headers[lower_base[hdr.lower()]] = probe_val
                        try:
                            mresp = await client.get(url, headers=mut_headers)
                        except httpx.HTTPError:
                            continue
                        if 200 <= mresp.status_code < 300:
                            req_ev, resp_ev = capture_http_exchange(mresp.request, mresp)
                            sev = "High" if probe_val == "0" and mresp.text != baseline.text else "Medium"
                            findings.append(
                                ProbeFinding(
                                    rule_id=f"{check.id}:api_identity_binding:{hdr.lower()}:{probe_val}:{ep}",
                                    title=f"Endpoint Accepted Mismatched '{hdr}: {probe_val}' Header on '{ep}'",
                                    severity=sev,  # type: ignore[arg-type]
                                    evidence=(
                                        f"GET {url} with valid session and tampered {hdr}={probe_val} returned HTTP {mresp.status_code} "
                                        f"(baseline len={len(baseline.text)}, mutated len={len(mresp.text)})."
                                    ),
                                    remediation=(
                                        f"Derive user/tenant identity strictly from the verified server-side token; reject mismatched '{hdr}' "
                                        "values (and remove any '0' fallback) with HTTP 401/403."
                                    ),
                                    cwe="CWE-639" if probe_val == "0" else "CWE-345",
                                    confidence="CONFIRMED" if mresp.text != baseline.text else "SIGNAL",
                                    endpoint=ep,
                                    method="GET",
                                    owasp_api="API1:2023 Broken Object Level Authorization",
                                    request_evidence=req_ev,
                                    response_evidence=resp_ev,
                                )
                            )
                            break

            # 2. Empty / invalid custom token header integrity check
            for tok_hdr in CUSTOM_TOKEN_HEADERS:
                if tok_hdr.lower() not in lower_base:
                    continue
                for label, bad_val in (("empty", ""), ("invalid", "tirweb_invalid_token_xyz")):
                    bad_headers = dict(base_headers)
                    bad_headers[lower_base[tok_hdr.lower()]] = bad_val
                    try:
                        bresp = await client.get(url, headers=bad_headers)
                    except httpx.HTTPError:
                        continue
                    is_success_flag = '"issuccess":true' in bresp.text.lower().replace(" ", "")
                    if 200 <= bresp.status_code < 300 and (is_success_flag or len(bresp.text) > 10):
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_custom_token:{tok_hdr.lower()}:{label}:{ep}",
                                title=f"API Accepted {label.capitalize()} '{tok_hdr}' Header on '{ep}'",
                                severity="High",
                                evidence=f"GET {url} with {tok_hdr}='{bad_val}' returned HTTP {bresp.status_code}.",
                                remediation=f"Validate '{tok_hdr}' server-side on every protected route and return HTTP 401 when empty or invalid.",
                                cwe="CWE-287",
                                confidence="CONFIRMED" if is_success_flag else "SIGNAL",
                                endpoint=ep,
                                method="GET",
                                owasp_api="API2:2023 Broken Authentication",
                            )
                        )
                        break

            # 3. Cross-auth-type check: X-API-Key substituted on Bearer-protected endpoint
            if "authorization" in lower_base and "x-api-key" in lower_base:
                key_only = {k: v for k, v in base_headers.items() if k.lower() != "authorization"}
                try:
                    kresp = await client.get(url, headers=key_only)
                    if 200 <= kresp.status_code < 300:
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_cross_auth:apikey_bypass_jwt:{ep}",
                                title=f"Endpoint Accepted X-API-Key Without Bearer JWT on '{ep}'",
                                severity="Medium",
                                evidence=f"GET {url} returned HTTP {kresp.status_code} when Authorization Bearer header was stripped and only X-API-Key was supplied.",
                                remediation="Enforce explicit auth-type and scope guards on user-facing routes; do not allow generic API keys to satisfy human JWT session routes.",
                                cwe="CWE-285",
                                confidence="SIGNAL",
                                endpoint=ep,
                                method="GET",
                                owasp_api="API5:2023 Broken Function Level Authorization",
                            )
                        )
                except httpx.HTTPError:
                    pass

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Identity-binding/token audit flagged {len(findings)} issue(s) across {tested} endpoint(s)."
            if findings
            else f"Identity-binding and custom token checks found no issues across {tested} endpoint(s)."
        ),
        conclusive=tested > 0,
    )


async def probe_logout_revocation(
    target: str,
    check: ChecklistItem,
    ctx: ScanContext,
    *,
    logout_url: str | None = None,
) -> ProbeOutcome:
    """
    Opt-in server-side session invalidation check (WEB-02 AORA):
    Disabled unless logout_url is explicitly passed alongside an authenticated session.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE or not logout_url:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_OPT_IN_REQUIRED: Supply an explicit logout_url in safe-active mode to test token revocation.",
            conclusive=False,
        )
    if not ctx.primary_auth.is_authenticated or not ctx.probe_endpoints:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_MISSING_AUTH_OR_ENDPOINT: Authenticated session and read-only probe endpoint required.",
            conclusive=False,
        )

    probe_url = resolve_endpoint(target, ctx.probe_endpoints[0])
    resolved_logout = resolve_endpoint(target, logout_url)
    auth_headers = ctx.primary_auth.to_http_headers()
    findings: list[ProbeFinding] = []

    async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as client:
        try:
            pre = await client.get(probe_url, headers=auth_headers)
            if not (200 <= pre.status_code < 300):
                return ProbeOutcome(
                    findings=[],
                    summary=f"INCONCLUSIVE: Baseline GET {probe_url} returned HTTP {pre.status_code}.",
                    conclusive=False,
                )
            await client.post(resolved_logout, headers=auth_headers)
            post = await client.get(probe_url, headers=auth_headers)
            if 200 <= post.status_code < 300:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_logout:token_not_revoked",
                        title="Authentication Token Still Accepted After Server Logout",
                        severity="Medium",
                        evidence=f"POST {resolved_logout} completed, yet replaying the prior token to GET {probe_url} still returned HTTP {post.status_code}.",
                        remediation="Maintain a server-side token denylist or session store and revoke access/refresh tokens immediately on logout.",
                        cwe="CWE-613",
                        confidence="CONFIRMED",
                        endpoint=ctx.probe_endpoints[0],
                        method="GET",
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )
        except httpx.HTTPError as exc:
            return ProbeOutcome(
                findings=[],
                summary=f"INCONCLUSIVE_UNREACHABLE: Logout revocation check failed ({exc}).",
                conclusive=False,
            )

    return ProbeOutcome(
        findings=findings,
        summary=(
            "Token remained valid after logout."
            if findings
            else "Server invalidated the authentication token on logout."
        ),
        conclusive=True,
    )


async def probe_presigned_and_report_exposure(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Detect:
    1. Presigned upload URL endpoints accepting fabricated zero UUID + arbitrary filename (FX-11).
    2. Generated PDF/report download routes accessible without authentication (API-005 Docked).
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Presigned URL and report download probes disabled in passive mode.",
            conclusive=False,
        )

    endpoints = ctx.probe_endpoints or []
    findings: list[ProbeFinding] = []
    tested = 0

    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in endpoints[:15]:
            ep_low = ep.lower()
            if any(k in ep_low for k in ("signedurl", "signed-url", "presign")):
                # Replace path UUID/id segment with fabricated zero UUID
                parsed = urlparse(ep)
                path_parts = [
                    ZERO_UUID if (len(seg) >= 32 and "-" in seg) or seg == "{id}" else seg
                    for seg in parsed.path.split("/")
                ]
                fab_path = "/".join(path_parts)
                url = resolve_endpoint(target, fab_path)
                tested += 1
                try:
                    resp = await client.post(url, json={"name": "tirweb_probe_nonexistent.txt"})
                    if resp.status_code == 200 and any(
                        m in resp.text.lower() for m in ("generated_url", "presigned", "s3.amazonaws.com", "tirweb_probe_nonexistent.txt")
                    ):
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_presign_idor:{fab_path}",
                                title=f"Presigned Upload URL Minted for Fabricated Resource ID on '{fab_path}'",
                                severity="High",
                                evidence=f"POST {url} with zero UUID {ZERO_UUID} and arbitrary filename returned HTTP 200 containing upload URL/key.",
                                remediation="Verify object ownership server-side before issuing presigned URLs and generate immutable object keys server-side.",
                                cwe="CWE-639",
                                confidence="CONFIRMED",
                                endpoint=fab_path,
                                method="POST",
                                owasp_api="API1:2023 Broken Object Level Authorization",
                            )
                        )
                except httpx.HTTPError:
                    continue

            if any(k in ep_low for k in (".pdf", "/download", "/export", "/report")):
                url = resolve_endpoint(target, ep)
                tested += 1
                try:
                    async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as unauth:
                        r = await unauth.get(url)
                        ctype = r.headers.get("content-type", "").lower()
                        if r.status_code == 200 and ("application/pdf" in ctype or r.content.startswith(b"%PDF-")):
                            findings.append(
                                ProbeFinding(
                                    rule_id=f"{check.id}:api_unauth_pdf:{ep}",
                                    title=f"Generated PDF/Report Accessible Without Authentication on '{ep}'",
                                    severity="High",
                                    evidence=f"Unauthenticated GET {url} returned HTTP 200 ({ctype or 'PDF bytes'}).",
                                    remediation="Require authentication and ownership authorization on every report/PDF download; do not rely on bearer URLs alone.",
                                    cwe="CWE-306",
                                    confidence="CONFIRMED",
                                    endpoint=ep,
                                    method="GET",
                                    owasp_api="API1:2023 Broken Object Level Authorization",
                                )
                            )
                except httpx.HTTPError:
                    continue

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Presigned/report access check flagged {len(findings)} issue(s)."
            if findings
            else (
                f"Checked {tested} presigned/report route(s); no exposures confirmed."
                if tested
                else "SKIPPED_NO_CANDIDATES: No signedurl/presign or PDF/report endpoints configured."
            )
        ),
        conclusive=tested > 0,
    )


async def probe_file_upload_validation(
    target: str,
    check: ChecklistItem,
    ctx: ScanContext,
    *,
    upload_url: str | None = None,
) -> ProbeOutcome:
    """
    Opt-in safe file-upload validation check (CWE-434):
    Disabled by default unless upload_url is explicitly specified. Uses a tiny harmless text marker
    with a disallowed extension (.tirweb_disallowed) — never real executable binaries or malware.
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE or not upload_url:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_OPT_IN_REQUIRED: Supply an explicit upload_url in safe-active mode for benign upload validation.",
            conclusive=False,
        )

    url = resolve_endpoint(target, upload_url)
    marker_bytes = b"TIRWEB_BENIGN_UPLOAD_VALIDATION_MARKER\n"
    findings: list[ProbeFinding] = []
    async with build_async_client(ctx, follow_redirects=False) as client:
        try:
            resp = await client.post(
                url,
                files={"file": ("tirweb_test_marker.tirweb_disallowed", marker_bytes, "application/octet-stream")},
            )
        except httpx.HTTPError as exc:
            return ProbeOutcome(
                findings=[],
                summary=f"INCONCLUSIVE_UNREACHABLE: Upload validation probe failed ({exc}).",
                conclusive=False,
            )

        if 200 <= resp.status_code < 300:
            findings.append(
                ProbeFinding(
                    rule_id=f"{check.id}:api_upload_validation:disallowed_ext_accepted",
                    title=f"Upload Endpoint Accepted Unsupported File Extension on '{upload_url}'",
                    severity="Medium",
                    evidence=f"POST {url} accepted benign file 'tirweb_test_marker.tirweb_disallowed' (HTTP {resp.status_code}).",
                    remediation="Enforce a strict server-side allowlist of extensions, MIME types, and magic bytes; store uploads outside web root.",
                    cwe="CWE-434",
                    confidence="CONFIRMED",
                    endpoint=upload_url,
                    method="POST",
                    owasp_api="API8:2023 Security Misconfiguration",
                )
            )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Upload endpoint accepted disallowed extension ({upload_url})."
            if findings
            else f"Upload endpoint rejected unsupported test extension ({upload_url})."
        ),
        conclusive=True,
    )


def _extract_list_len(data: Any) -> int | None:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for k in ("items", "results", "data", "records"):
            if isinstance(data.get(k), list):
                return len(data[k])
    return None


async def probe_api_schema_and_param_omission(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    Detect:
    1. Bulk enumeration via optional scoping query-parameter omission (e.g., removing vehicleNo/storeId) (TMS-A-001).
    2. Client-supplied primary-ID echo advisory in JSON payloads (DoNo/orderNo/sysOrderNo) (API-005).
    """
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: Query-omission enumeration probes disabled in passive mode.",
            conclusive=False,
        )

    findings: list[ProbeFinding] = []
    tested = 0
    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in (ctx.probe_endpoints or [])[:12]:
            if "?" not in ep:
                continue
            parsed = urlparse(resolve_endpoint(target, ep))
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            scope_keys = [k for k, _ in pairs if k.lower() in SCOPE_QUERY_PARAMS]
            if not scope_keys:
                continue
            try:
                base_resp = await client.get(urlunparse(parsed))
                base_len = _extract_list_len(base_resp.json()) if base_resp.status_code == 200 else None
            except (httpx.HTTPError, ValueError):
                continue

            for sk in scope_keys:
                reduced = [(k, v) for k, v in pairs if k != sk]
                omitted_url = urlunparse(parsed._replace(query=urlencode(reduced)))
                tested += 1
                try:
                    om_resp = await client.get(omitted_url)
                    if om_resp.status_code != 200:
                        continue
                    om_len = _extract_list_len(om_resp.json())
                except (httpx.HTTPError, ValueError):
                    continue
                if om_len is not None and om_len >= 2 and (base_len is None or om_len > base_len):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_param_omission:{sk}:{parsed.path}",
                            title=f"Bulk Enumeration via Omitted Scoping Parameter '{sk}' on '{parsed.path}'",
                            severity="High",
                            evidence=f"GET {parsed.path} returned {base_len} item(s) with '{sk}', but {om_len} item(s) when '{sk}' was omitted.",
                            remediation=f"Require explicit bulk-read authorization or make '{sk}' mandatory and enforce tenant-scoped server-side filters.",
                            cwe="CWE-213",
                            confidence="CONFIRMED",
                            endpoint=parsed.path,
                            method="GET",
                            owasp_api="API1:2023 Broken Object Level Authorization",
                        )
                    )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"Parameter-omission check flagged {len(findings)} bulk enumeration endpoint(s)."
            if findings
            else (
                f"Checked {tested} scoped query parameter(s); no bulk enumeration drift detected."
                if tested
                else "SKIPPED_NO_SCOPED_PARAMS: No endpoints with scoping query parameters configured."
            )
        ),
        conclusive=tested > 0,
    )


_BASE64_PII_KEYS = ("mail=", "email=", "mobile=", "phone=", "po=", "sapid=", "rcode=", "flag=", "sysid=")
_INT32_MAX = 2147483647


def inspect_unsigned_base64_url_params(url: str, *, check_id: str = "WEB-INF-001") -> list[ProbeFinding]:
    """Detect unsigned Base64-encoded URL query strings exposing PII or workflow identifiers (PO portal)."""
    parsed = urlparse(url)
    raw_q = parsed.query or ""
    if not raw_q:
        return []
    candidates = [raw_q] + [v for _, v in parse_qsl(raw_q, keep_blank_values=False)]
    findings: list[ProbeFinding] = []
    seen_hits: set[str] = set()
    for tok in candidates:
        if len(tok) < 16:
            continue
        padded = tok + "=" * (-len(tok) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        d_low = decoded.lower()
        matched_keys = sorted({k.rstrip("=") for k in _BASE64_PII_KEYS if k in d_low})
        if len(matched_keys) >= 2 and tok not in seen_hits:
            seen_hits.add(tok)
            findings.append(
                ProbeFinding(
                    rule_id=f"{check_id}:api_url_token:unsigned_base64_params",
                    title="Unsigned Base64 URL Token Exposes PII / Workflow Parameters",
                    severity="Medium",
                    evidence=f"URL '{parsed.path}' query contains reversible unsigned Base64 parameters ({', '.join(matched_keys)}).",
                    remediation="Replace Base64 blobs with opaque server-side single-use tokens (or HMAC-SHA256/JWS signed tokens) and set Referrer-Policy: no-referrer.",
                    cwe="CWE-598",
                    confidence="CONFIRMED",
                    endpoint=parsed.path,
                    owasp_api="API2:2023 Broken Authentication",
                )
            )
    return findings


def inspect_json_response_hygiene(body_text: str, url: str, *, check_id: str = "WEB-INF-001") -> list[ProbeFinding]:
    """Detect CSRF tokens exposed in JSON bodies and repeated int32 ceiling saturation (2147483647)."""
    try:
        data = json.loads(body_text)
    except ValueError:
        return []
    findings: list[ProbeFinding] = []
    blob_low = body_text.lower()
    if ('"token_name"' in blob_low and '"token_value"' in blob_low) or '"csrf_token"' in blob_low or '"csrftoken"' in blob_low:
        findings.append(
            ProbeFinding(
                rule_id=f"{check_id}:api_json_hygiene:csrf_token_in_body",
                title="Active CSRF Token Exposed in JSON API Response Body",
                severity="Low",
                evidence=f"Response from {url} includes CSRF token fields inside JSON payload.",
                remediation="Do not return live CSRF tokens in JSON data payloads; deliver them via SameSite HttpOnly cookies or hardened dedicated token flow.",
                cwe="CWE-200",
                confidence="CONFIRMED",
                finding_type="MISCONFIGURATION",
            )
        )
    int32_hits = 0

    def _walk(obj: Any) -> None:
        nonlocal int32_hits
        if isinstance(obj, bool):
            return
        if isinstance(obj, int) and obj == _INT32_MAX:
            int32_hits += 1
        elif isinstance(obj, dict):
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for item in obj[:200]:
                _walk(item)

    _walk(data)
    if int32_hits >= 2:
        findings.append(
            ProbeFinding(
                rule_id=f"{check_id}:api_json_hygiene:int32_saturation",
                title="Apparent 32-Bit Signed Integer Ceiling Saturation (2,147,483,647)",
                severity="Medium",
                evidence=f"Response from {url} contains {int32_hits} occurrences of INT32_MAX ({_INT32_MAX}), indicating possible truncation/overflow.",
                remediation="Verify with the application owner and migrate byte/volume counters from INT (32-bit) to BIGINT (64-bit).",
                cwe="CWE-190",
                confidence="SIGNAL",
                finding_type="OBSERVATION",
            )
        )
    return findings


async def probe_get_logout_csrf(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """Detect logout endpoints reachable via GET without CSRF protection (trainghub #5)."""
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: GET logout CSRF check disabled in passive mode.",
            conclusive=False,
        )
    candidates = [ep for ep in (ctx.probe_endpoints or []) if "logout" in ep.lower()] or ["/logout", "/Account/Logout"]
    findings: list[ProbeFinding] = []
    tested = 0
    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in candidates[:4]:
            url = resolve_endpoint(target, ep)
            try:
                resp = await client.get(url)
            except httpx.HTTPError:
                continue
            tested += 1
            if resp.status_code in {200, 302, 303}:
                loc = resp.headers.get("location", "").lower()
                if resp.status_code == 200 or "login" in loc or "sign" in loc or "home" in loc or ep.lower().endswith("logout"):
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_csrf_logout:get:{ep}",
                            title=f"Logout Endpoint Accepts Unprotected GET Request ('{ep}')",
                            severity="Medium",
                            evidence=f"GET {url} returned HTTP {resp.status_code} (Location='{resp.headers.get('location', 'n/a')}').",
                            remediation="Convert logout to POST protected by an anti-CSRF token, validate Origin/Referer, and set SameSite=Strict/Lax cookies.",
                            cwe="CWE-352",
                            confidence="SIGNAL",
                            endpoint=ep,
                            method="GET",
                        )
                    )
    return ProbeOutcome(
        findings=findings,
        summary=f"GET logout CSRF check flagged {len(findings)} route(s)." if findings else "No GET-accessible logout endpoints detected.",
        conclusive=tested > 0,
    )


async def probe_form_auth_and_pii_hygiene(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """Inspect login/reset/complaint HTML forms for client-supplied UserId inputs and PAN/Aadhaar fields."""
    import re as _re

    paths = (ctx.probe_endpoints or ["/", "/login", "/Account/ResetPassword", "/complaint.php"])[:8]
    findings: list[ProbeFinding] = []
    tested = 0
    async with build_async_client(ctx, follow_redirects=True) as client:
        for p in paths:
            url = resolve_endpoint(target, p)
            try:
                resp = await client.get(url)
            except httpx.HTTPError:
                continue
            tested += 1
            if resp.status_code >= 400 or "<form" not in resp.text.lower():
                continue
            if any(k in p.lower() for k in ("reset", "login")) and _re.search(
                r'name=["\'](?:userid|user_id)["\']', resp.text, _re.IGNORECASE
            ):
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_form_idor:userid_param:{p}",
                        title=f"Verify Client-Supplied UserId Binding on '{p}'",
                        severity="High",
                        evidence=f"Form on {url} exposes UserId/user_id input field; manually verify server binds it strictly to verified password/session.",
                        remediation="Resolve account identity server-side from verified credentials/session and reject tampered UserId parameters.",
                        cwe="CWE-639",
                        confidence="SIGNAL",
                        endpoint=p,
                        method="POST",
                    )
                )
            if _re.search(r'name=["\'][^"\']*(?:pan|aadhaar|aadhar)[^"\']*["\']', resp.text, _re.IGNORECASE):
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_pii_form:pan_aadhaar:{p}",
                        title=f"Sensitive Indian PII Form Fields (PAN/Aadhaar) Detected on '{p}'",
                        severity="Medium",
                        evidence=f"Form on {url} collects PAN/Aadhaar identifiers; confirm request-body masking/log redaction and DPDP Act 2023 safeguards.",
                        remediation="Avoid logging request bodies, mask/tokenize PAN/Aadhaar values, and consider application-layer encryption where required.",
                        cwe="CWE-359",
                        confidence="SIGNAL",
                        finding_type="OBSERVATION",
                        endpoint=p,
                    )
                )
    return ProbeOutcome(
        findings=findings,
        summary=f"Form auth/PII hygiene check flagged {len(findings)} item(s)." if findings else "No risky UserId/PAN/Aadhaar form patterns detected.",
        conclusive=tested > 0,
    )


async def probe_otp_rate_limiting(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """Bounded safe-active OTP throttling check (max 6 dummy invalid codes — never brute force)."""
    if ctx.assessment_mode == AssessmentMode.PASSIVE:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_PASSIVE_MODE: OTP throttling check disabled in passive mode.",
            conclusive=False,
        )
    otp_eps = [ep for ep in (ctx.probe_endpoints or []) if any(k in ep.lower() for k in ("otp", "verify"))]
    if not otp_eps:
        return ProbeOutcome(
            findings=[],
            summary="SKIPPED_NO_OTP_ENDPOINTS: Provide an explicit OTP verification --endpoint.",
            conclusive=False,
        )
    findings: list[ProbeFinding] = []
    tested = 0
    rl_hdrs = {"x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit", "retry-after"}
    async with build_async_client(ctx, follow_redirects=False) as client:
        for ep in otp_eps[:2]:
            url = resolve_endpoint(target, ep)
            statuses: list[int] = []
            defended = False
            for idx in range(6):
                try:
                    resp = await client.post(url, json={"otp": f"00000{idx}"})
                except httpx.HTTPError:
                    break
                statuses.append(resp.status_code)
                if resp.status_code == 429 or rl_hdrs.intersection({k.lower() for k in resp.headers}) or any(
                    tok in resp.text.lower() for tok in ("captcha", "locked", "too many", "expired")
                ):
                    defended = True
                    break
            if statuses:
                tested += 1
                if not defended and len(statuses) >= 5:
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_otp_ratelimit:missing:{ep}",
                            title=f"No OTP Verification Rate-Limiting / Lockout Signals on '{ep}'",
                            severity="High",
                            evidence=f"Submitted {len(statuses)} bounded invalid OTP checks to {url} with no HTTP 429, RateLimit-*, lockout, or CAPTCHA signals.",
                            remediation="Invalidate OTP after 3-5 failed tries, enforce per-account + per-IP throttling (HTTP 429), and keep OTP TTL to 2-5 minutes.",
                            cwe="CWE-307",
                            confidence="SIGNAL",
                            endpoint=ep,
                            method="POST",
                        )
                    )
    return ProbeOutcome(
        findings=findings,
        summary=f"OTP throttling check flagged {len(findings)} endpoint(s)." if findings else "OTP throttling signals observed.",
        conclusive=tested > 0,
    )
