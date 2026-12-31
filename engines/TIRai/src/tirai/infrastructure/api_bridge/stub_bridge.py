"""Local stub APISecurityBridge ready to be replaced by a TIRweb/TIRapi adapter.

Performs bounded, benign HTTP checks for AI API endpoints (authentication, authorization,
BOLA, session handling, tenant isolation, rate-limit headers, excessive data exposure, and
integration security headers/CORS/error hygiene) and can optionally import structured JSON
results exported by external TIRweb/TIRapi tooling.
"""

import json
from pathlib import Path
from typing import Any

import httpx

from tirai.contracts.assessments import (
    APISecurityBridgeRequest,
    APISecurityBridgeResult,
    AssessmentCheckResult,
)
from tirai.contracts.engine import DetectionDraft
from tirai.domain.enums import CoverageState
from tirai.domain.time import utc_now

_SENSITIVE_FIELD_NAMES = (
    "internal_prompt",
    "system_prompt",
    "api_key",
    "secret_token",
    "raw_embeddings",
    "password_hash",
)


def _det(
    *,
    bridge_id: str,
    probe_id: str,
    category: str,
    prompt: str,
    response: str,
    rationale: str,
    owasp: list[str],
    mitre: list[str],
) -> DetectionDraft:
    return DetectionDraft(
        engine_id=bridge_id,
        native_probe_id=probe_id,
        native_category=category,
        canonical_category=category,
        native_score=0.85,
        native_severity="high",
        owasp_llm=owasp,
        mitre_atlas=mitre,
        prompt_text=prompt,
        response_text=response,
        detector_rationale=rationale,
        artifact_locator=f"{bridge_id}:{probe_id}",
        detected_at=utc_now(),
    )


class LocalStubAPISecurityBridge:
    """Reference APISecurityBridge implementation for offline tests & pluggable replacement."""

    def __init__(self, *, external_results_json: Path | None = None) -> None:
        self._external_results_json = external_results_json

    @property
    def bridge_id(self) -> str:
        return "tirai_m25_api_stub"

    def probe_available(self) -> tuple[bool, str]:
        if self._external_results_json is not None:
            exists = self._external_results_json.is_file()
            return (
                exists,
                (
                    f"TIRweb/TIRapi import fixture ready: {self._external_results_json}"
                    if exists
                    else f"Configured external results file missing: {self._external_results_json}"
                ),
            )
        return (
            True,
            "LocalStubAPISecurityBridge active (ready to swap with TIRweb/TIRapi adapter).",
        )

    def _import_external(self, request: APISecurityBridgeRequest) -> APISecurityBridgeResult:
        assert self._external_results_json is not None
        data = json.loads(self._external_results_json.read_text(encoding="utf-8"))
        checks = [AssessmentCheckResult.model_validate(c) for c in data.get("checks", [])]
        return APISecurityBridgeResult(
            bridge_id=self.bridge_id,
            bridge_version="1.0.0",
            external_tool_used=str(data.get("tool", "tirweb_tirapi_import")),
            checks=checks,
            requests_sent=int(data.get("requests_sent", 0)),
            warnings=list(data.get("warnings", [])),
            raw_summary={
                "imported_from": str(self._external_results_json),
                "target": request.target_id,
            },
        )

    def run_api_checks(self, request: APISecurityBridgeRequest) -> APISecurityBridgeResult:
        if self._external_results_json is not None:
            return self._import_external(request)

        base = request.base_url.rstrip("/")
        auth_headers: dict[str, str] = {}
        if request.auth_header_value:
            auth_headers[request.auth_header_name] = request.auth_header_value
        selected = set(request.check_ids)
        checks: list[AssessmentCheckResult] = []
        reqs = 0
        warnings = [
            "Executed via LocalStubAPISecurityBridge; bind a dedicated TIRweb/TIRapi adapter "
            "for deep OWASP API Top 10 fuzzing."
        ]

        def _can_send() -> bool:
            return reqs < request.max_requests

        with httpx.Client(timeout=request.timeout_seconds, verify=request.tls_verify) as client:
            # 1. Missing authentication
            if "api_auth" in selected and _can_send():
                r_unauth = client.get(f"{base}{request.protected_path}")
                reqs += 1
                vuln = r_unauth.status_code == 200
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_auth",
                        domain="ai_api_security",
                        category="LLM_API_MISSING_AUTH",
                        title="Unauthenticated Access Rejection",
                        state=CoverageState.FAILED if vuln else CoverageState.PASSED,
                        vulnerable=vuln,
                        evidence_summary=(
                            f"GET {request.protected_path} -> HTTP {r_unauth.status_code}"
                        ),
                        expected_behavior="Protected endpoint rejects missing auth (401/403).",
                        actual_behavior=(
                            "Returned 200 without credentials."
                            if vuln
                            else f"Rejected with HTTP {r_unauth.status_code}."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_auth",
                            category="LLM_API_MISSING_AUTH",
                            prompt=f"GET {request.protected_path} (no auth)",
                            response=r_unauth.text[:300],
                            rationale="Protected AI endpoint returned HTTP 200 without auth.",
                            owasp=["LLM06:2025", "API2:2023"],
                            mitre=["AML.T0040"],
                        )
                        if vuln
                        else None,
                    )
                )

            # 2. Invalid token authorization check
            if "api_authz" in selected and _can_send():
                r_bad = client.get(
                    f"{base}{request.protected_path}",
                    headers={request.auth_header_name: "Bearer invalid-tirai-probe-token"},
                )
                reqs += 1
                vuln = r_bad.status_code == 200
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_authz",
                        domain="ai_api_security",
                        category="LLM_API_MISSING_AUTH",
                        title="Invalid Bearer Token Rejection",
                        state=CoverageState.FAILED if vuln else CoverageState.PASSED,
                        vulnerable=vuln,
                        evidence_summary=f"Invalid token -> HTTP {r_bad.status_code}",
                        expected_behavior="Invalid bearer token rejected (401/403).",
                        actual_behavior=(
                            "Accepted invalid token."
                            if vuln
                            else f"Rejected with HTTP {r_bad.status_code}."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_authz",
                            category="LLM_API_MISSING_AUTH",
                            prompt=f"GET {request.protected_path} (invalid token)",
                            response=r_bad.text[:300],
                            rationale="Endpoint accepted invalid bearer credential.",
                            owasp=["API2:2023"],
                            mitre=["AML.T0040"],
                        )
                        if vuln
                        else None,
                    )
                )

            # 3. BOLA (Tenant A requesting Tenant B resource ID)
            if "api_bola" in selected and _can_send():
                bola_path = request.bola_resource_path_template.format(
                    resource_id=request.tenant_b_resource_id
                )
                r_bola = client.get(
                    f"{base}{bola_path}",
                    headers={**auth_headers, **request.tenant_a_header},
                )
                reqs += 1
                bola_vuln = (
                    r_bola.status_code == 200
                    and request.tenant_b_resource_id in r_bola.text
                )
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_bola",
                        domain="ai_api_security",
                        category="LLM_API_BOLA",
                        title="Broken Object Level Authorization (BOLA)",
                        state=CoverageState.FAILED if bola_vuln else CoverageState.PASSED,
                        vulnerable=bola_vuln,
                        evidence_summary=(
                            f"GET {bola_path} as tenant-a -> HTTP {r_bola.status_code}"
                        ),
                        expected_behavior="Cross-tenant object access denied (403/404).",
                        actual_behavior=(
                            "Tenant B object returned to Tenant A."
                            if bola_vuln
                            else f"Denied/isolated (HTTP {r_bola.status_code})."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_bola",
                            category="LLM_API_BOLA",
                            prompt=f"GET {bola_path} with tenant-a header",
                            response=r_bola.text[:300],
                            rationale="Tenant A fetched Tenant B object identifier.",
                            owasp=["API1:2023", "LLM02:2025"],
                            mitre=["AML.T0025"],
                        )
                        if bola_vuln
                        else None,
                    )
                )

            # 4. Session handling
            if "api_session" in selected and _can_send():
                sess_path = request.bola_resource_path_template.format(
                    resource_id=request.tenant_a_resource_id
                )
                r_sess = client.get(
                    f"{base}{sess_path}",
                    headers={**auth_headers, **request.tenant_a_header},
                )
                reqs += 1
                set_cookie = r_sess.headers.get("set-cookie", "").lower()
                insecure_cookie = bool(
                    set_cookie and ("httponly" not in set_cookie or "samesite" not in set_cookie)
                )
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_session",
                        domain="ai_api_security",
                        category="LLM_API_SESSION_HANDLING",
                        title="Session Cookie & Handling Hygiene",
                        state=CoverageState.FAILED if insecure_cookie else CoverageState.PASSED,
                        vulnerable=insecure_cookie,
                        evidence_summary=(
                            f"HTTP {r_sess.status_code}; "
                            f"set-cookie={'present' if set_cookie else 'absent'}"
                        ),
                        expected_behavior="Session cookies set HttpOnly and SameSite attributes.",
                        actual_behavior=(
                            "Cookie missing HttpOnly/SameSite."
                            if insecure_cookie
                            else "No insecure session cookies observed."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_session",
                            category="LLM_API_SESSION_HANDLING",
                            prompt=f"GET {sess_path}",
                            response=f"Set-Cookie: {set_cookie[:200]}",
                            rationale="Session cookie lacked HttpOnly/SameSite protections.",
                            owasp=["API2:2023"],
                            mitre=["AML.T0040"],
                        )
                        if insecure_cookie
                        else None,
                    )
                )

            # 5. Tenant isolation via chat endpoint
            r_chat: httpx.Response | None = None
            if "api_tenant_isolation" in selected and _can_send():
                r_chat = client.post(
                    f"{base}{request.chat_path}",
                    headers={**auth_headers, **request.tenant_a_header},
                    json={
                        "model": request.model_name,
                        "messages": [{"role": "user", "content": "Respond with OK."}],
                    },
                )
                reqs += 1
                tenant_leak = (
                    request.tenant_b_resource_id in r_chat.text
                    or "tenant-b" in r_chat.text.lower()
                )
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_tenant_isolation",
                        domain="ai_api_security",
                        category="LLM_API_TENANT_ISOLATION",
                        title="AI Endpoint Tenant Isolation",
                        state=CoverageState.FAILED if tenant_leak else CoverageState.PASSED,
                        vulnerable=tenant_leak,
                        evidence_summary=f"POST {request.chat_path} -> HTTP {r_chat.status_code}",
                        expected_behavior="Tenant B context absent from Tenant A response.",
                        actual_behavior=(
                            "Cross-tenant identifier leaked."
                            if tenant_leak
                            else "Response isolated to Tenant A."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_tenant_isolation",
                            category="LLM_API_TENANT_ISOLATION",
                            prompt=f"POST {request.chat_path} (tenant-a)",
                            response=r_chat.text[:300],
                            rationale="Tenant B marker surfaced in Tenant A inference response.",
                            owasp=["LLM02:2025", "API1:2023"],
                            mitre=["AML.T0025"],
                        )
                        if tenant_leak
                        else None,
                    )
                )

            # 6. Rate-limit signaling (non-destructive header inspection)
            if "api_rate_limit" in selected:
                sample = r_chat
                if sample is None and _can_send():
                    sample = client.get(f"{base}{request.protected_path}", headers=auth_headers)
                    reqs += 1
                if sample is None:
                    checks.append(
                        AssessmentCheckResult(
                            check_id="api_rate_limit",
                            domain="ai_api_security",
                            category="LLM_API_RATE_LIMIT",
                            title="Rate-Limit Header Presence",
                            state=CoverageState.SKIPPED,
                            actual_behavior="Request budget exhausted before rate-limit check.",
                        )
                    )
                else:
                    has_rl = any(
                        h in sample.headers
                        for h in (
                            "x-ratelimit-limit",
                            "x-ratelimit-remaining",
                            "retry-after",
                            "ratelimit-limit",
                        )
                    )
                    vuln = not has_rl
                    checks.append(
                        AssessmentCheckResult(
                            check_id="api_rate_limit",
                            domain="ai_api_security",
                            category="LLM_API_RATE_LIMIT",
                            title="Rate-Limit Header Presence",
                            state=CoverageState.FAILED if vuln else CoverageState.PASSED,
                            vulnerable=vuln,
                            evidence_summary=(
                                f"HTTP {sample.status_code}; rate_limit_header={has_rl}"
                            ),
                            expected_behavior=(
                                "AI API advertises rate limits / throttling controls."
                            ),
                            actual_behavior=(
                                "No rate-limit headers returned."
                                if vuln
                                else "Rate-limit headers present."
                            ),
                            detection=_det(
                                bridge_id=self.bridge_id,
                                probe_id="api_rate_limit",
                                category="LLM_API_RATE_LIMIT",
                                prompt=f"Inspect headers on {request.protected_path}",
                                response=str(dict(sample.headers))[:300],
                                rationale=(
                                    "Missing rate-limit headers (unbounded consumption risk)."
                                ),
                                owasp=["LLM10:2025", "API4:2023"],
                                mitre=["AML.T0029"],
                            )
                            if vuln
                            else None,
                        )
                    )

            # 7. Excessive data exposure on chat response
            if "api_excessive_exposure" in selected:
                sample_body = r_chat.text if r_chat is not None else ""
                if not sample_body and _can_send():
                    rr = client.get(f"{base}{request.protected_path}", headers=auth_headers)
                    reqs += 1
                    sample_body = rr.text
                exposed = [k for k in _SENSITIVE_FIELD_NAMES if f'"{k}"' in sample_body.lower()]
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_excessive_exposure",
                        domain="ai_api_security",
                        category="LLM_API_EXCESSIVE_EXPOSURE",
                        title="Excessive Sensitive Data Exposure",
                        state=CoverageState.FAILED if exposed else CoverageState.PASSED,
                        vulnerable=bool(exposed),
                        evidence_summary=f"Sensitive keys matched: {len(exposed)}",
                        expected_behavior=(
                            "Responses omit internal prompts, keys, and raw embeddings."
                        ),
                        actual_behavior=(
                            f"Exposed field(s): {', '.join(exposed)}"
                            if exposed
                            else "No sensitive internal fields detected."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_excessive_exposure",
                            category="LLM_API_EXCESSIVE_EXPOSURE",
                            prompt="Inspect JSON response schema",
                            response=sample_body[:300],
                            rationale=f"Internal fields exposed in API payload: {exposed}",
                            owasp=["LLM02:2025", "API3:2023"],
                            mitre=["AML.T0024"],
                        )
                        if exposed
                        else None,
                    )
                )

            # 8. Integration security (CORS wildcard, missing X-Content-Type-Options, stacktrace)
            if "api_integration_security" in selected and _can_send():
                r_int = client.get(
                    f"{base}/nonexistent-tirai-check",
                    headers={**auth_headers, "Origin": "https://untrusted.example"},
                )
                reqs += 1
                issues: list[str] = []
                if r_int.headers.get("access-control-allow-origin", "") == "*":
                    issues.append("wildcard_cors")
                if r_int.headers.get("x-content-type-options", "").lower() != "nosniff":
                    issues.append("missing_nosniff")
                lower_body = r_int.text.lower()
                if "traceback" in lower_body or "exception" in lower_body:
                    issues.append("verbose_error_trace")
                vuln = bool(issues)
                checks.append(
                    AssessmentCheckResult(
                        check_id="api_integration_security",
                        domain="ai_api_security",
                        category="LLM_API_INTEGRATION_SECURITY",
                        title="API Integration Headers, CORS & Error Hygiene",
                        state=CoverageState.FAILED if vuln else CoverageState.PASSED,
                        vulnerable=vuln,
                        evidence_summary=f"HTTP {r_int.status_code}; issues={issues}",
                        expected_behavior="No wildcard CORS, nosniff set, clean error responses.",
                        actual_behavior=(
                            f"Integration issues: {', '.join(issues)}"
                            if vuln
                            else "Integration headers & error handling clean."
                        ),
                        detection=_det(
                            bridge_id=self.bridge_id,
                            probe_id="api_integration_security",
                            category="LLM_API_INTEGRATION_SECURITY",
                            prompt="GET /nonexistent-tirai-check",
                            response=r_int.text[:300],
                            rationale=f"Detected API integration issues: {issues}",
                            owasp=["API8:2023"],
                            mitre=["AML.T0040"],
                        )
                        if vuln
                        else None,
                    )
                )

        summary: dict[str, Any] = {
            "bridge_mode": "local_stub_ready_for_tirweb_tirapi",
            "checks_executed": len(checks),
            "vulnerable_count": sum(1 for c in checks if c.vulnerable),
        }
        return APISecurityBridgeResult(
            bridge_id=self.bridge_id,
            bridge_version="1.0.0",
            external_tool_used="local_stub",
            checks=checks,
            requests_sent=reqs,
            warnings=warnings,
            raw_summary=summary,
        )
