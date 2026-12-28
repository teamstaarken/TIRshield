"""Regression tests for v1.1 VAPT gap upgrades (WEB-001..WEB-010), OWASP 2025, and Report QA."""

from __future__ import annotations

import base64
import json
import time

import httpx
import pytest

from tirweb.api.jwt_oauth import probe_api_jwt_and_oauth
from tirweb.api.ratelimit_data import probe_api_sensitive_data
from tirweb.core.qa import cvss_expected_severity, map_cwe_to_owasp_2025, validate_findings_qa
from tirweb.models import (
    AppProfile,
    AssessmentMode,
    AuthContext,
    ChecklistItem,
    ComplianceMapping,
    ExecutionMode,
    Severity,
)
from tirweb.probes import (
    ScanContext,
    probe_auth_surface,
    probe_cors_policy,
    probe_http_methods,
    probe_jwt_security,
    probe_security_headers,
    probe_verbose_errors,
)
from tirweb.reporter import render_payload_html


def _make_jwt(payload: dict, header: dict | None = None) -> str:
    hdr = header or {"alg": "HS256", "typ": "JWT"}

    def _enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")

    return f"{_enc(hdr)}.{_enc(payload)}.sig"


def _make_check(check_id: str = "WEB-INF-001") -> ChecklistItem:
    return ChecklistItem(
        id=check_id,
        title="Gap Upgrade Test Check",
        category="Web Security",
        severity=Severity.LOW,
        execution_mode=ExecutionMode.AUTOMATED,
        protocol="web",
        tool_binding=["httpx_headers"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated regression probe."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["CERT-In Directions 2022"], "global": ["OWASP WSTG v4.2"]}
        ),
    )


@pytest.fixture
def patch_transport(monkeypatch: pytest.MonkeyPatch):
    state: dict = {"handler": None}
    orig = httpx.AsyncClient

    class MockedAsyncClient(orig):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(state["handler"])
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockedAsyncClient)

    def _apply(handler):
        state["handler"] = handler

    return _apply


class TestQaAndOwasp2025:
    def test_owasp_2025_mapping_and_cvss_bands(self) -> None:
        assert map_cwe_to_owasp_2025("CWE-306") == "A01:2025 Broken Access Control"
        assert map_cwe_to_owasp_2025("cwe-200") == "A02:2025 Security Misconfiguration"
        assert map_cwe_to_owasp_2025("CWE-613") == "A07:2025 Authentication Failures"
        assert map_cwe_to_owasp_2025("CWE-755") == "A10:2025 Mishandling of Exceptional Conditions"
        assert cvss_expected_severity(0.0) == "Info"
        assert cvss_expected_severity(3.9) == "Low"
        assert cvss_expected_severity(6.9) == "Medium"
        assert cvss_expected_severity(8.8) == "High"
        assert cvss_expected_severity(9.8) == "Critical"

    def test_validate_findings_qa_catches_all_three_classes(self) -> None:
        warnings = validate_findings_qa(
            [
                {
                    "finding_id": "WEB-004",
                    "severity": "Low",
                    "cvss_score": 6.9,
                    "status": "Open",
                    "affected_url": "https://sokv2.example.com",
                    "evidence": "Screenshot shows https://api-sok.example.com/health; not confirmed yet.",
                }
            ]
        )
        kinds = {w["kind"] for w in warnings}
        assert kinds == {
            "cvss_severity_mismatch",
            "unconfirmed_marked_open",
            "evidence_host_mismatch",
        }

    def test_html_report_renders_qa_warning_banner(self) -> None:
        html_out = render_payload_html(
            {
                "target": "https://sokv2.example.com",
                "results": [
                    {
                        "check_id": "WEB-INF-001",
                        "title": "Test",
                        "severity": "Low",
                        "status": "FAIL",
                        "conclusive": True,
                        "findings": [
                            {
                                "rule_id": "WEB-006",
                                "title": "Parser error",
                                "severity": "Low",
                                "cvss_score": 6.9,
                                "endpoint": "https://sokv2.example.com/api",
                                "evidence": "Response from https://api-sok.example.com (not confirmed).",
                            }
                        ],
                    }
                ],
            },
            client_name="Acme",
        )
        assert "Automated Report QA Warnings" in html_out
        assert "cvss_severity_mismatch" in html_out
        assert "evidence_host_mismatch" in html_out


class TestWebGapProbes:
    async def test_headers_detects_report_only_csp_scripts_and_kms_arn(self, patch_transport) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Content-Security-Policy-Report-Only": "default-src 'self'",
                    "x-amz-server-side-encryption-aws-kms-key-id": "arn:aws:kms:ap-south-1:123456789012:key/abc",
                    "x-amz-version-id": "ver123",
                    "server": "AmazonS3",
                },
                text="<html><script>alert(1)</script><script src='https://cdn.example.com/a.js'></script></html>",
            )

        patch_transport(handler)
        ctx = ScanContext(primary_auth=AuthContext())
        outcome = await probe_security_headers("https://sok.example.com", _make_check(), ctx)
        ids = {f.rule_id for f in outcome.findings}
        assert any("aws_kms_arn_disclosure" in i for i in ids)
        assert any("cloud_origin_headers" in i for i in ids)
        kms_f = next(f for f in outcome.findings if "aws_kms_arn_disclosure" in f.rule_id)
        assert "123456789012" in kms_f.evidence and "ap-south-1" in kms_f.evidence
        csp_f = next(f for f in outcome.findings if "missing_content-security-policy" in f.rule_id)
        assert "Report-Only" in csp_f.evidence
        assert "1 inline script(s)" in csp_f.evidence and "1 external script(s)" in csp_f.evidence

    async def test_http_methods_classifies_cdn_spa_fallback_vs_writable(self, patch_transport) -> None:
        def fallback_handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"ETag": '"same-etag"', "X-Cache": "Error from cloudfront"},
                text="<html>SPA</html>",
            )

        patch_transport(fallback_handler)
        ctx = ScanContext(primary_auth=AuthContext(), assessment_mode=AssessmentMode.SAFE_ACTIVE)
        outcome = await probe_http_methods("https://sok.example.com", _make_check(), ctx)
        cdn_f = [f for f in outcome.findings if "cdn_masked_" in f.rule_id]
        assert len(cdn_f) == 2
        assert all(f.severity == "Info" and f.cwe == "CWE-650" for f in cdn_f)

        def writable_handler(req: httpx.Request) -> httpx.Response:
            if req.method == "PUT":
                return httpx.Response(200, headers={"ETag": '"changed"'}, text="written")
            if req.method == "DELETE":
                return httpx.Response(405)
            return httpx.Response(200, headers={"ETag": '"base"'}, text="ok")

        patch_transport(writable_handler)
        outcome2 = await probe_http_methods("https://sok.example.com", _make_check(), ctx)
        acc = [f for f in outcome2.findings if "accepted_put" in f.rule_id]
        assert len(acc) == 1 and acc[0].severity == "Medium" and acc[0].cwe == "CWE-749"

        # Passive mode must skip PUT/DELETE
        passive_ctx = ScanContext(primary_auth=AuthContext(), assessment_mode=AssessmentMode.PASSIVE)
        seen: list[str] = []

        def passive_handler(req: httpx.Request) -> httpx.Response:
            seen.append(req.method)
            return httpx.Response(200)

        patch_transport(passive_handler)
        await probe_http_methods("https://sok.example.com", _make_check(), passive_ctx)
        assert "PUT" not in seen and "DELETE" not in seen

    async def test_verbose_errors_catches_json_parser_empty_post_and_non_numeric_500(self, patch_transport) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.method == "POST":
                body = req.content.decode("utf-8", errors="ignore")
                if body == "":
                    return httpx.Response(500, text="Internal Server Error")
                return httpx.Response(400, text="Expecting property name enclosed in double quotes: line 1 column 2")
            if "order_id=abc" in str(req.url):
                return httpx.Response(500, text="ValueError")
            if "order_id=999999999" in str(req.url):
                return httpx.Response(404, text="Not found")
            return httpx.Response(404, text="not found")

        patch_transport(handler)
        ctx = ScanContext(primary_auth=AuthContext(), probe_endpoints=["/api/orders?order_id=1"])
        outcome = await probe_verbose_errors("https://api.example.com", _make_check(), ctx)
        ids = {f.rule_id for f in outcome.findings}
        assert any("empty_post_500" in i for i in ids)
        assert any("python_json_parser_error" in i for i in ids)
        assert any("non_numeric_500:order_id" in i for i in ids)

    async def test_auth_surface_detects_drf_privileged_fields(self, patch_transport) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/login":
                return httpx.Response(
                    200,
                    text="<html>Django REST framework <input name='is_staff'/><input name='is_superuser'/></html>",
                )
            return httpx.Response(404)

        patch_transport(handler)
        ctx = ScanContext(primary_auth=AuthContext())
        outcome = await probe_auth_surface("https://api.example.com", _make_check(), ctx)
        drf = [f for f in outcome.findings if "drf_priv_fields" in f.rule_id]
        assert len(drf) == 1
        assert "is_staff" in drf[0].title and "is_superuser" in drf[0].title

    async def test_cors_flags_public_wildcard_expose_headers_and_unreachable(self, patch_transport) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Expose-Headers": "*",
                },
            )

        patch_transport(handler)
        ctx = ScanContext(primary_auth=AuthContext())
        outcome = await probe_cors_policy("https://api.example.com/v1", _make_check(), ctx)
        ids = {f.rule_id for f in outcome.findings}
        assert any("wildcard_public" in i for i in ids)
        assert any("expose_headers_wildcard" in i for i in ids)
        assert all("https://api.example.com/v1" in f.evidence for f in outcome.findings)

        def fail_handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("DNS failure")

        patch_transport(fail_handler)
        inc = await probe_cors_policy("https://down.example.invalid", _make_check(), ctx)
        assert inc.conclusive is False
        assert "INCONCLUSIVE_UNREACHABLE" in inc.summary

    async def test_jwt_probes_detect_100d_ttl_and_missing_jti(self, patch_transport) -> None:
        now = int(time.time())
        tok = _make_jwt({"sub": "kiosk-1", "iat": now, "exp": now + 100 * 86400})
        ctx = ScanContext(primary_auth=AuthContext(bearer_token=tok))

        # probes.py check
        out1 = await probe_jwt_security("https://api.example.com", _make_check(), ctx)
        assert any("excessive_ttl" in f.rule_id and f.severity == "Medium" for f in out1.findings)
        assert any("missing_jti" in f.rule_id for f in out1.findings)

        # api/jwt_oauth.py check
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(404)

        patch_transport(handler)
        out2 = await probe_api_jwt_and_oauth("https://api.example.com", _make_check("API-IAM-001"), ctx)
        assert any("excessive_ttl" in f.rule_id and f.severity == "Medium" for f in out2.findings)
        assert any("missing_jti" in f.rule_id for f in out2.findings)

    async def test_api_sensitive_data_detects_drf_unauth_pii_and_token_login(self, patch_transport) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            p = req.url.path
            if p == "/api/orders":
                return httpx.Response(
                    200,
                    json={
                        "total_count": 2,
                        "results": [
                            {"store_id": 1, "customer_mobile": "9876543210"},
                            {"store_id": 2, "customer_mobile": "9876543211"},
                        ],
                    },
                )
            if p == "/api/kiosk-login":
                return httpx.Response(200, text="<html>Django REST framework</html>")
            return httpx.Response(404)

        patch_transport(handler)
        ctx = ScanContext(
            primary_auth=AuthContext(),
            probe_endpoints=["/api/orders", "/api/kiosk-login"],
        )
        out = await probe_api_sensitive_data("https://api.example.com", _make_check("API-DAT-001"), ctx)
        ids = {f.rule_id for f in out.findings}
        assert any("unauth_pii_list:/api/orders" in i for i in ids)
        assert any("drf_browsable:/api/kiosk-login" in i for i in ids)
        assert any("token_login_no_ratelimit:/api/kiosk-login" in i for i in ids)
        pii_f = next(f for f in out.findings if "unauth_pii_list" in f.rule_id)
        assert pii_f.severity == "High" and pii_f.cwe == "CWE-306"
