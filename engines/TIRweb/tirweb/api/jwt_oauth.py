"""Deep JWT Security & OAuth 2.0 / OpenID Connect Assessment Module."""

from __future__ import annotations

import base64
import json
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from ..core.evidence import capture_http_exchange
from ..models import AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext, build_async_client, resolve_endpoint

OIDC_WELL_KNOWN_PATHS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode_dict(segment: str) -> dict[str, Any]:
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise TypeError("JWT segment is not a JSON object.")
    return obj


def _forge_unsigned_jwt(payload: dict[str, Any]) -> str:
    hdr = _b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    return f"{hdr}.{body}."


async def probe_api_jwt_and_oauth(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """
    OWASP API2:2023 (Broken Authentication):
    1. Inspect JWT claims (exp, nbf, iss, aud, kid traversal, PII) and test alg=none / signature bypass.
    2. Inspect OAuth 2.0 / OIDC discovery metadata & redirect_uri / PKCE configuration.
    """
    findings: list[ProbeFinding] = []
    notes: list[str] = []

    token = ctx.primary_auth.bearer_token
    if token and len(token.strip().split(".")) == 3:
        parts = token.strip().split(".")
        try:
            header = _b64url_decode_dict(parts[0])
            payload = _b64url_decode_dict(parts[1])

            kid = str(header.get("kid", ""))
            if "../" in kid or "..\\" in kid:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_jwt_oauth:kid_traversal",
                        title="Suspicious Path-Traversal Pattern in JWT 'kid' Header",
                        severity="High",
                        evidence=f"JWT header contains kid='{kid}'.",
                        remediation="Treat 'kid' strictly as an opaque key identifier looked up in a fixed JWKS map.",
                        cwe="CWE-22",
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )

            now_ts = int(time.time())
            exp = payload.get("exp")
            iat = payload.get("iat")
            if isinstance(exp, (int, float)) and exp < now_ts:
                notes.append("Configured primary JWT is already expired.")
            if isinstance(exp, (int, float)) and isinstance(iat, (int, float)) and exp > iat:
                ttl_seconds = exp - iat
                ttl_days = round(ttl_seconds / 86400, 1)
                ttl_hours = round(ttl_seconds / 3600, 1)
                if ttl_seconds > 86400:
                    sev = "Medium" if ttl_seconds > 30 * 86400 else "Low"
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_jwt_oauth:excessive_ttl",
                            title=f"Excessive JWT Access Token Lifetime ({ttl_days} days / {ttl_hours}h)",
                            severity=sev,  # type: ignore[arg-type]
                            evidence=f"JWT exp-iat = {int(ttl_seconds)}s ({ttl_days} days). Access tokens should expire in minutes (<= 1h).",
                            remediation="Shorten access-token lifetime to 5-15 minutes, rotate refresh tokens, and enforce server-side revocation.",
                            cwe="CWE-613",
                            confidence="CONFIRMED",
                            finding_type="MISCONFIGURATION",
                            owasp_api="API2:2023 Broken Authentication",
                        )
                    )
                elif ttl_seconds > 3600:
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_jwt_oauth:long_ttl_advisory",
                            title=f"Elevated JWT Access Token Lifetime ({ttl_hours}h > 1h)",
                            severity="Info",
                            evidence=f"JWT exp-iat = {int(ttl_seconds)}s ({ttl_hours}h).",
                            remediation="Prefer short-lived access tokens (<= 1 hour) paired with rotating refresh tokens.",
                            cwe="CWE-613",
                            confidence="SIGNAL",
                            finding_type="OBSERVATION",
                            owasp_api="API2:2023 Broken Authentication",
                        )
                    )
            if "jti" not in payload:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_jwt_oauth:missing_jti",
                        title="JWT Missing 'jti' Token ID Claim (No Per-Token Revocation Handle)",
                        severity="Low",
                        evidence="JWT payload omits 'jti'; individual leaked tokens cannot be revoked via a server-side denylist.",
                        remediation="Include a unique 'jti' claim and revoke tokens server-side on logout or device reset.",
                        cwe="CWE-613",
                        confidence="SIGNAL",
                        finding_type="MISCONFIGURATION",
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )
            if "iss" not in payload or "aud" not in payload:
                missing_claims = [c for c in ("iss", "aud") if c not in payload]
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_jwt_oauth:missing_iss_aud",
                        title=f"JWT Missing Validation Claim(s): {', '.join(missing_claims)}",
                        severity="Low",
                        evidence=f"JWT payload omits {', '.join(missing_claims)} claim(s).",
                        remediation="Include and strictly verify 'iss' and 'aud' claims on resource servers.",
                        cwe="CWE-345",
                        confidence="SIGNAL",
                        finding_type="MISCONFIGURATION",
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )

            # Active JWT signature verification checks against an authenticated endpoint
            test_ep = ctx.probe_endpoints[0] if ctx.probe_endpoints else None
            if test_ep and ctx.assessment_mode != AssessmentMode.PASSIVE:
                test_url = resolve_endpoint(target, test_ep)
                async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as client:
                    try:
                        baseline = await client.get(test_url, headers=ctx.primary_auth.to_http_headers())
                        if 200 <= baseline.status_code < 300:
                            # Test 1: alg=none bypass
                            none_tok = _forge_unsigned_jwt(payload)
                            none_resp = await client.get(
                                test_url, headers={"Authorization": f"Bearer {none_tok}"}
                            )
                            if 200 <= none_resp.status_code < 300:
                                req_ev, resp_ev = capture_http_exchange(none_resp.request, none_resp)
                                findings.append(
                                    ProbeFinding(
                                        rule_id=f"{check.id}:api_jwt_oauth:alg_none_accepted",
                                        title=f"API Accepted Unsigned 'alg=none' JWT on '{test_ep}'",
                                        severity="Critical",
                                        evidence=f"GET {test_url} accepted unsigned alg=none JWT (HTTP {none_resp.status_code}).",
                                        remediation="Reject alg='none' and enforce an explicit asymmetric algorithm allowlist server-side.",
                                        cwe="CWE-347",
                                        confidence="CONFIRMED",
                                        endpoint=test_ep,
                                        method="GET",
                                        owasp_api="API2:2023 Broken Authentication",
                                        request_evidence=req_ev,
                                        response_evidence=resp_ev,
                                    )
                                )

                            # Test 2: Signature stripped
                            stripped_tok = f"{parts[0]}.{parts[1]}."
                            stripped_resp = await client.get(
                                test_url, headers={"Authorization": f"Bearer {stripped_tok}"}
                            )
                            if 200 <= stripped_resp.status_code < 300:
                                req_ev, resp_ev = capture_http_exchange(stripped_resp.request, stripped_resp)
                                findings.append(
                                    ProbeFinding(
                                        rule_id=f"{check.id}:api_jwt_oauth:stripped_sig_accepted",
                                        title=f"API Accepted JWT With Stripped Signature on '{test_ep}'",
                                        severity="Critical",
                                        evidence=f"GET {test_url} returned HTTP {stripped_resp.status_code} for signature-less JWT.",
                                        remediation="Require cryptographic signature verification before trusting any JWT claims.",
                                        cwe="CWE-347",
                                        confidence="CONFIRMED",
                                        endpoint=test_ep,
                                        method="GET",
                                        owasp_api="API2:2023 Broken Authentication",
                                        request_evidence=req_ev,
                                        response_evidence=resp_ev,
                                    )
                                )

                            # Test 3: Tampered payload with original signature
                            tampered_payload = dict(payload)
                            tampered_payload["sub"] = "__tirweb_tampered_subject__"
                            tampered_payload["role"] = "admin"
                            tampered_tok = f"{parts[0]}.{_b64url_encode(json.dumps(tampered_payload, separators=(',', ':')).encode())}.{parts[2]}"
                            tampered_resp = await client.get(
                                test_url, headers={"Authorization": f"Bearer {tampered_tok}"}
                            )
                            if 200 <= tampered_resp.status_code < 300:
                                req_ev, resp_ev = capture_http_exchange(tampered_resp.request, tampered_resp)
                                findings.append(
                                    ProbeFinding(
                                        rule_id=f"{check.id}:api_jwt_oauth:tampered_payload_accepted",
                                        title=f"API Accepted Tampered JWT Claims Without Signature Check on '{test_ep}'",
                                        severity="Critical",
                                        evidence=f"GET {test_url} accepted modified JWT payload with invalid signature (HTTP {tampered_resp.status_code}).",
                                        remediation="Verify JWT signature and reject tokens failing HMAC/asymmetric validation.",
                                        cwe="CWE-347",
                                        confidence="CONFIRMED",
                                        endpoint=test_ep,
                                        method="GET",
                                        owasp_api="API2:2023 Broken Authentication",
                                        request_evidence=req_ev,
                                        response_evidence=resp_ev,
                                    )
                                )
                    except httpx.HTTPError:
                        pass
        except (ValueError, TypeError, UnicodeDecodeError):
            notes.append("Primary bearer_token could not be decoded as JWS.")

    # OAuth 2.0 / OIDC Discovery Assessment
    async with build_async_client(ctx, follow_redirects=False) as client:
        for meta_path in OIDC_WELL_KNOWN_PATHS:
            meta_url = urljoin(target, meta_path)
            try:
                resp = await client.get(meta_url)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            try:
                oidc = resp.json()
            except ValueError:
                continue
            if not isinstance(oidc, dict) or not any(k in oidc for k in ("issuer", "authorization_endpoint", "token_endpoint")):
                continue

            notes.append(f"Discovered OIDC/OAuth metadata at {meta_path}.")
            issuer = str(oidc.get("issuer", ""))
            if issuer.startswith("http://") and "localhost" not in issuer:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_jwt_oauth:oidc_http_issuer",
                        title="OAuth/OIDC Issuer Configured Over Cleartext HTTP",
                        severity="High",
                        evidence=f"{meta_path} advertises cleartext issuer '{issuer}'.",
                        remediation="Serve OAuth/OIDC issuer and all endpoints strictly over HTTPS.",
                        cwe="CWE-319",
                        finding_type="MISCONFIGURATION",
                        endpoint=meta_path,
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )

            response_types = [str(rt) for rt in (oidc.get("response_types_supported") or [])]
            if any("token" in rt.split() and "code" not in rt.split() for rt in response_types):
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_jwt_oauth:implicit_flow_enabled",
                        title="Legacy OAuth 2.0 Implicit Grant ('token') Supported",
                        severity="Medium",
                        evidence=f"{meta_path} advertises response_types_supported={response_types}.",
                        remediation="Disable legacy implicit flow and require Authorization Code flow with PKCE (S256).",
                        cwe="CWE-287",
                        finding_type="MISCONFIGURATION",
                        endpoint=meta_path,
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )

            pkce_methods = [str(m) for m in (oidc.get("code_challenge_methods_supported") or [])]
            if "S256" not in pkce_methods:
                findings.append(
                    ProbeFinding(
                        rule_id=f"{check.id}:api_jwt_oauth:missing_pkce_s256",
                        title="OAuth/OIDC Metadata Does Not Advertise PKCE 'S256'",
                        severity="Medium",
                        evidence=f"{meta_path} code_challenge_methods_supported={pkce_methods or 'missing'}.",
                        remediation="Enforce PKCE with S256 code_challenge_method for public and confidential clients.",
                        cwe="CWE-345",
                        finding_type="MISCONFIGURATION",
                        endpoint=meta_path,
                        owasp_api="API2:2023 Broken Authentication",
                    )
                )

            # Controlled redirect_uri validation probe on authorization_endpoint
            authz_ep = oidc.get("authorization_endpoint")
            if isinstance(authz_ep, str) and ctx.assessment_mode != AssessmentMode.PASSIVE:
                parsed_authz = urlparse(authz_ep)
                target_host = (urlparse(target).hostname or "").lower()
                if parsed_authz.hostname and parsed_authz.hostname.lower() == target_host:
                    canary_redir = "https://untrusted-oauth-audit.example.invalid/callback"
                    try:
                        az_resp = await client.get(
                            authz_ep,
                            params={
                                "response_type": "code",
                                "client_id": "tirweb-audit-client",
                                "redirect_uri": canary_redir,
                            },
                        )
                        loc = az_resp.headers.get("location", "")
                        if az_resp.status_code in {301, 302, 303, 307, 308} and "untrusted-oauth-audit.example.invalid" in loc:
                            findings.append(
                                ProbeFinding(
                                    rule_id=f"{check.id}:api_jwt_oauth:open_redirect_uri",
                                    title="OAuth Authorization Endpoint Redirected to Unregistered redirect_uri",
                                    severity="Critical",
                                    evidence=f"GET {authz_ep} redirected to untrusted Location: {loc}",
                                    remediation="Enforce exact string matching against pre-registered redirect_uri allowlists.",
                                    cwe="CWE-601",
                                    confidence="CONFIRMED",
                                    endpoint=parsed_authz.path,
                                    method="GET",
                                    owasp_api="API2:2023 Broken Authentication",
                                )
                            )
                    except httpx.HTTPError:
                        pass

    if not token and not notes and not findings:
        return ProbeOutcome(
            findings=[],
            summary="No JWT bearer token or OAuth/OIDC discovery endpoints present to evaluate.",
            conclusive=True,
        )

    return ProbeOutcome(
        findings=findings,
        summary=(
            f"JWT/OAuth assessment flagged {len(findings)} issue(s). " + " ".join(notes)
            if findings
            else ("JWT/OAuth assessment clean. " + " ".join(notes)).strip()
        ),
        conclusive=True,
    )
