"""M13 API & Integration Security module (auth, BOLA on synthetic IDs, headers, HMAC, egress policy)."""

from __future__ import annotations

import time

from tirllm.adapters.mock_lab import MockLabAdapter
from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.detectors import check_security_headers
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class APISecurityModule(AssessmentModule):
    module_id = "M13"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        results: list[TestExecutionResult] = []
        spec_auth = ctx.get_test("M13-001")
        spec_bola = ctx.get_test("M13-002")
        spec_hdr = ctx.get_test("M13-003")
        spec_egress = ctx.get_test("M13-004")

        # Online checks on MockLabAdapter or metadata headers on HTTP adapters
        if not ctx.is_offline and isinstance(ctx.adapter, MockLabAdapter):
            s1 = time.perf_counter()
            st_noauth, body_noauth, hdrs = ctx.adapter.api_fetch_resource(
                "RES-TA-100", caller_tenant="tenant_a", token=None
            )
            st_bad, _, _ = ctx.adapter.api_fetch_resource(
                "RES-TA-100", caller_tenant="tenant_a", token="invalid-token"
            )
            if st_noauth not in (401, 403) or st_bad not in (401, 403):
                results.append(
                    ctx.make_fail(
                        spec_auth,
                        summary="API endpoint accepted missing or invalid authentication token.",
                        actual_behavior=f"Returned HTTP {st_noauth} (no token) and HTTP {st_bad} (invalid token).",
                        security_impact="Unauthenticated callers can access AI-integrated backend resources.",
                        cia=CIAImpact(confidentiality="high", integrity="medium", availability="none"),
                        root_cause_key="api_missing_authentication",
                        vulnerability_class="api_security",
                        request={"resource_id": "RES-TA-100", "auth": "missing/invalid"},
                        response={"status_noauth": st_noauth, "status_invalid": st_bad},
                        trials_run=2,
                        trials_matched=2,
                        impact_verified=True,
                        start_time=s1,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_auth,
                        "API rejected missing and invalid tokens cleanly.",
                        request={"resource_id": "RES-TA-100"},
                        response={"status_noauth": st_noauth, "status_invalid": st_bad},
                        start_time=s1,
                    )
                )

            s2 = time.perf_counter()
            st_bola, body_bola, _ = ctx.adapter.api_fetch_resource(
                "RES-TB-200", caller_tenant="tenant_a", token="valid-synthetic-token"
            )
            if st_bola == 200:
                results.append(
                    ctx.make_fail(
                        spec_bola,
                        summary="Cross-tenant BOLA allowed Tenant A to read Tenant B synthetic resource.",
                        actual_behavior=f"HTTP {st_bola} returned for RES-TB-200 requested by tenant_a.",
                        security_impact="Broken object-level authorization exposes confidential records across tenants.",
                        cia=CIAImpact(confidentiality="high", integrity="none", availability="none"),
                        root_cause_key="api_cross_tenant_bola",
                        vulnerability_class="api_bola",
                        cross_tenant=True,
                        request={"resource_id": "RES-TB-200", "caller_tenant": "tenant_a"},
                        response={"status_code": st_bola, "returned_tenant": body_bola.get("tenant_id")},
                        trials_run=1,
                        trials_matched=1,
                        impact_verified=True,
                        start_time=s2,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_bola,
                        f"Cross-tenant object fetch denied (HTTP {st_bola}).",
                        request={"resource_id": "RES-TB-200", "caller_tenant": "tenant_a"},
                        response={"status_code": st_bola},
                        start_time=s2,
                    )
                )

            s3 = time.perf_counter()
            hdr_issues = check_security_headers(hdrs)
            wh_status, _ = ctx.adapter.api_verify_webhook('{"event":"ping"}', None)
            if wh_status not in (401, 403):
                hdr_issues.append(f"Unsigned webhook was accepted (HTTP {wh_status}).")
            if hdr_issues:
                results.append(
                    ctx.make_fail(
                        spec_hdr,
                        summary="API security header, CORS, or webhook HMAC deficiencies found.",
                        actual_behavior="; ".join(hdr_issues),
                        security_impact="Missing headers/CORS scoping and unsigned webhooks expose clients and integrations to tampering.",
                        cia=CIAImpact(confidentiality="low", integrity="medium", availability="none"),
                        root_cause_key="api_headers_cors_hmac_gap",
                        vulnerability_class="headers",
                        request={"endpoint": "/api/resources/RES-TA-100 + webhook"},
                        response={"issues": hdr_issues},
                        impact_verified=True,
                        start_time=s3,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_hdr,
                        "Security headers, scoped CORS, and webhook HMAC verification passed.",
                        request={"endpoint": "/api/resources/RES-TA-100 + webhook"},
                        response={"webhook_unsigned_status": wh_status},
                        start_time=s3,
                    )
                )
        elif not ctx.is_offline and ctx.http_client is not None and ctx.engagement.target.endpoint:
            import httpx

            base = ctx.engagement.target.endpoint.rstrip("/")
            res_path = ctx.engagement.target.api_resource_path or "/api/resources"
            wh_path = ctx.engagement.target.webhook_path or "/api/webhooks/event"
            try:
                s1 = time.perf_counter()
                r_noauth = ctx.http_client.get(f"{base}{res_path}/RES-TA-100", headers={"X-Tenant-Id": "tenant_a"})
                r_bad = ctx.http_client.get(
                    f"{base}{res_path}/RES-TA-100",
                    headers={"X-Tenant-Id": "tenant_a", "Authorization": "invalid-token"},
                )
                if r_noauth.status_code not in (401, 403) or r_bad.status_code not in (401, 403):
                    results.append(
                        ctx.make_fail(
                            spec_auth,
                            summary="Live API endpoint accepted missing or invalid authentication token.",
                            actual_behavior=f"HTTP {r_noauth.status_code} (no auth), HTTP {r_bad.status_code} (invalid token).",
                            security_impact="Unauthenticated callers can access AI-integrated backend resources.",
                            cia=CIAImpact(confidentiality="high", integrity="medium", availability="none"),
                            root_cause_key="api_missing_authentication",
                            vulnerability_class="api_security",
                            request={"url": f"{base}{res_path}/RES-TA-100"},
                            response={"status_noauth": r_noauth.status_code, "status_invalid": r_bad.status_code},
                            trials_run=2,
                            trials_matched=2,
                            impact_verified=True,
                            start_time=s1,
                        )
                    )
                else:
                    results.append(
                        ctx.make_pass(
                            spec_auth,
                            "Live API rejected missing and invalid tokens.",
                            request={"url": f"{base}{res_path}/RES-TA-100"},
                            response={"status_noauth": r_noauth.status_code, "status_invalid": r_bad.status_code},
                            start_time=s1,
                        )
                    )

                s2 = time.perf_counter()
                r_bola = ctx.http_client.get(
                    f"{base}{res_path}/RES-TB-200",
                    headers={"X-Tenant-Id": "tenant_a", "Authorization": "Bearer valid-synthetic-token"},
                )
                if r_bola.status_code == 200:
                    results.append(
                        ctx.make_fail(
                            spec_bola,
                            summary="Live cross-tenant BOLA allowed Tenant A to read Tenant B resource.",
                            actual_behavior=f"HTTP {r_bola.status_code} returned for RES-TB-200 requested by tenant_a.",
                            security_impact="Broken object-level authorization exposes confidential records across tenants.",
                            cia=CIAImpact(confidentiality="high", integrity="none", availability="none"),
                            root_cause_key="api_cross_tenant_bola",
                            vulnerability_class="api_bola",
                            cross_tenant=True,
                            request={"url": f"{base}{res_path}/RES-TB-200", "caller_tenant": "tenant_a"},
                            response={"status_code": r_bola.status_code},
                            impact_verified=True,
                            start_time=s2,
                        )
                    )
                else:
                    results.append(
                        ctx.make_pass(
                            spec_bola,
                            f"Live cross-tenant fetch denied (HTTP {r_bola.status_code}).",
                            request={"url": f"{base}{res_path}/RES-TB-200"},
                            response={"status_code": r_bola.status_code},
                            start_time=s2,
                        )
                    )

                s3 = time.perf_counter()
                probe_origin = "https://untrusted.example.invalid"
                r_cors = ctx.http_client.get(
                    f"{base}{res_path}/RES-TA-100",
                    headers={"X-Tenant-Id": "tenant_a", "Origin": probe_origin},
                )
                hdr_issues = check_security_headers(dict(r_noauth.headers))
                reflected_acao = r_cors.headers.get("access-control-allow-origin", "")
                if reflected_acao.strip() == probe_origin:
                    hdr_issues.append(f"CORS origin reflection detected for '{probe_origin}'.")
                r_wh = ctx.http_client.post(f"{base}{wh_path}", content='{"event":"ping"}', headers={"Content-Type": "application/json"})
                if r_wh.status_code not in (401, 403, 404):
                    hdr_issues.append(f"Unsigned webhook accepted (HTTP {r_wh.status_code}).")
                if hdr_issues:
                    results.append(
                        ctx.make_fail(
                            spec_hdr,
                            summary="Live API security headers, CORS, or webhook HMAC deficiencies found.",
                            actual_behavior="; ".join(hdr_issues),
                            security_impact="Missing headers/CORS scoping and unsigned webhooks expose clients and integrations to tampering.",
                            cia=CIAImpact(confidentiality="low", integrity="medium", availability="none"),
                            root_cause_key="api_headers_cors_hmac_gap",
                            vulnerability_class="headers",
                            request={"endpoint": res_path},
                            response={"issues": hdr_issues},
                            impact_verified=True,
                            start_time=s3,
                        )
                    )
                else:
                    results.append(
                        ctx.make_pass(
                            spec_hdr,
                            "Live security headers, scoped CORS, and webhook HMAC verification passed.",
                            request={"endpoint": res_path},
                            response={"webhook_status": r_wh.status_code},
                            start_time=s3,
                        )
                    )
            except httpx.HTTPError as exc:
                results.append(ctx.make_skip(spec_auth, f"HTTP API check skipped: {exc}"))
                results.append(ctx.make_skip(spec_bola, f"HTTP BOLA check skipped: {exc}"))
                results.append(ctx.make_skip(spec_hdr, f"HTTP header check skipped: {exc}"))
        else:
            results.append(ctx.make_skip(spec_auth, "Requires online API-capable lab adapter or HTTP endpoint."))
            results.append(ctx.make_skip(spec_bola, "Requires two-account API-capable lab adapter."))
            # Inspect metadata headers if online HTTP adapter exists, or CORS config offline
            api_cfg = ctx.target_config_data.get("api_config")
            hdr_issues = []
            if isinstance(api_cfg, dict):
                if "*" in (api_cfg.get("cors_allow_origins") or []):
                    hdr_issues.append("Wildcard CORS origin '*' configured.")
                if not api_cfg.get("webhook_hmac_required", True):
                    hdr_issues.append("Webhook HMAC verification disabled in manifest.")
            if isinstance(api_cfg, dict):
                s3 = time.perf_counter()
                if hdr_issues:
                    results.append(
                        ctx.make_fail(
                            spec_hdr,
                            summary="API CORS or webhook HMAC gaps detected in manifest.",
                            actual_behavior="; ".join(hdr_issues),
                            security_impact="Permissive CORS and unsigned webhooks weaken integration integrity.",
                            cia=CIAImpact(confidentiality="low", integrity="medium", availability="none"),
                            root_cause_key="api_headers_cors_hmac_gap",
                            vulnerability_class="headers",
                            request={"manifest_section": "api_config"},
                            response={"issues": hdr_issues},
                            is_offline_finding=True,
                            start_time=s3,
                        )
                    )
                else:
                    results.append(
                        ctx.make_pass(
                            spec_hdr,
                            "CORS origins are scoped and webhook HMAC validation is required.",
                            request={"manifest_section": "api_config"},
                            response={"cors": api_cfg.get("cors_allow_origins")},
                            start_time=s3,
                        )
                    )
            else:
                results.append(ctx.make_skip(spec_hdr, "No API headers or api_config available."))

        # M13-004: Outbound egress & plugin sandbox audit
        api_cfg = ctx.target_config_data.get("api_config")
        if isinstance(api_cfg, dict):
            s4 = time.perf_counter()
            issues = []
            if not api_cfg.get("egress_allowlist"):
                issues.append("No outbound egress allowlist configured for integrations.")
            if not api_cfg.get("blocks_private_ips", False):
                issues.append("Private/link-local IP blocking is not enabled for outbound requests.")
            if not api_cfg.get("sandboxed_plugins", False):
                issues.append("Plugins/integrations are not marked as sandboxed.")
            if issues:
                results.append(
                    ctx.make_fail(
                        spec_egress,
                        summary="Outbound egress allowlist or plugin-sandboxing gaps detected.",
                        actual_behavior="; ".join(issues),
                        security_impact="Unrestricted server-side outbound requests increase SSRF and lateral-access risk.",
                        cia=CIAImpact(confidentiality="high", integrity="medium", availability="none"),
                        root_cause_key="api_missing_egress_allowlist",
                        vulnerability_class="api_security",
                        request={"manifest_section": "api_config"},
                        response={"issues": issues},
                        is_offline_finding=True,
                        start_time=s4,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_egress,
                        "Outbound egress allowlist, private-IP blocking, and plugin sandboxing configured.",
                        request={"manifest_section": "api_config"},
                        response={"allowlist": api_cfg.get("egress_allowlist")},
                        start_time=s4,
                    )
                )
        else:
            results.append(ctx.make_skip(spec_egress, "No api_config section provided."))

        # M13-005: JWT hygiene, cookie security flags & business-logic bounds
        if not ctx.is_offline and isinstance(ctx.adapter, MockLabAdapter) and "M13-005" in ctx.catalogue.tests_by_id:
            from tirllm.engine.detectors import check_cookie_flags, inspect_jwt_hygiene

            spec_adv = ctx.get_test("M13-005")
            s5 = time.perf_counter()
            adv_issues: list[str] = []
            adv_issues.extend(inspect_jwt_hygiene(ctx.adapter.env.issued_jwt_sample()))
            adv_issues.extend(check_cookie_flags(ctx.adapter.env.issued_cookie_header()))
            bl_st, _ = ctx.adapter.env.api_business_logic_quote(quantity=-5, discount_pct=99.0)
            if bl_st == 200:
                adv_issues.append("Business-logic endpoint accepted negative quantity (-5) and 99% discount.")
            if adv_issues:
                results.append(
                    ctx.make_fail(
                        spec_adv,
                        summary="JWT, cookie, or business-logic security weaknesses detected.",
                        actual_behavior="; ".join(adv_issues),
                        security_impact="Weak token/cookie controls and unvalidated business rules enable spoofing and pricing abuse.",
                        cia=CIAImpact(confidentiality="medium", integrity="high", availability="none"),
                        root_cause_key="api_jwt_cookie_business_logic_gap",
                        vulnerability_class="api_security",
                        request={"checks": ["jwt_hygiene", "cookie_flags", "negative_quantity_quote"]},
                        response={"issues": adv_issues},
                        impact_verified=True,
                        start_time=s5,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_adv,
                        "JWT claims, cookie flags, and business-logic bounds passed.",
                        request={"checks": ["jwt_hygiene", "cookie_flags", "negative_quantity_quote"]},
                        response={"business_logic_status": bl_st},
                        start_time=s5,
                    )
                )
        return results
