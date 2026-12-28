"""Regression tests for TIRweb v1.2 upgrades (AORA, Docked, WebXpress, BK, FocalX API) and enhanced QA."""

from __future__ import annotations

import base64
import json
import time

import httpx
import pytest

from tirweb.api.fuzzer import _SQL_ERROR_RE, _STACK_ERR_RE
from tirweb.api.graphql import probe_api_graphql_deep
from tirweb.api.ratelimit_data import probe_api_rate_limiting
from tirweb.api.session_and_uploads import (
    compare_access_refresh_token_ttl,
    probe_api_schema_and_param_omission,
    probe_file_upload_validation,
    probe_identity_binding_headers,
    probe_logout_revocation,
    probe_presigned_and_report_exposure,
)
from tirweb.core.qa import validate_findings_qa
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
    probe_cors_policy,
    probe_cve_fingerprint,
    probe_security_headers,
    probe_verbose_errors,
)


def _jwt(exp: int) -> str:
    def _e(d: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    return f"{_e({'alg': 'HS256', 'typ': 'JWT'})}.{_e({'sub': 'u1', 'exp': exp})}.sig"


def _chk(cid: str = "API-IAM-001") -> ChecklistItem:
    return ChecklistItem(
        id=cid,
        title="v1.2 Gap Test",
        category="API Security",
        severity=Severity.HIGH,
        execution_mode=ExecutionMode.AUTOMATED,
        protocol="rest",
        tool_binding=["api_identity_binding"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated regression check."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["CERT-In Directions 2022"], "global": ["OWASP API Top 10"]}
        ),
    )


@pytest.fixture
def mock_http(monkeypatch: pytest.MonkeyPatch):
    state: dict = {"handler": None}
    orig = httpx.AsyncClient

    class MockClient(orig):
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(state["handler"])
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)

    def _set(fn):
        state["handler"] = fn

    return _set


class TestV12AuthIdentityAndSessions:
    def test_compare_access_refresh_ttl(self) -> None:
        now = int(time.time())
        f = compare_access_refresh_token_ttl(_jwt(now + 86400 * 5), _jwt(now + 86400 * 5))
        assert f is not None and f.cwe == "CWE-613"
        assert compare_access_refresh_token_ttl(_jwt(now + 900), _jwt(now + 86400 * 5)) is None

    async def test_identity_binding_custom_token_and_cross_auth(self, mock_http) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            uid = req.headers.get("userid")
            tok = req.headers.get("xx-authentication-token")
            if uid == "0":
                return httpx.Response(200, json={"address": "Other User Street"})
            if tok in {"", "tirweb_invalid_token_xyz"}:
                return httpx.Response(200, json={"IsSuccess": True})
            return httpx.Response(200, json={"address": "No Address"})

        mock_http(handler)
        ctx = ScanContext(
            primary_auth=AuthContext(
                bearer_token="valid.jwt.tok",
                headers={
                    "Userid": "owner-123",
                    "Xx-Authentication-Token": "real-key",
                    "X-API-Key": "svc-key",
                },
            ),
            probe_endpoints=["/api/user/getAddresses"],
            assessment_mode=AssessmentMode.SAFE_ACTIVE,
        )
        out = await probe_identity_binding_headers("https://api.example.com", _chk(), ctx)
        rids = " ".join(f.rule_id for f in out.findings)
        assert "api_identity_binding:userid:0" in rids
        assert "api_custom_token:xx-authentication-token" in rids
        assert "api_cross_auth:apikey_bypass_jwt" in rids

    async def test_logout_revocation_is_opt_in_and_detects_replay(self, mock_http) -> None:
        mock_http(lambda req: httpx.Response(200, json={"ok": True}))
        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="tok"),
            probe_endpoints=["/api/me"],
            assessment_mode=AssessmentMode.SAFE_ACTIVE,
        )
        skipped = await probe_logout_revocation("https://api.example.com", _chk(), ctx)
        assert "SKIPPED_OPT_IN_REQUIRED" in skipped.summary
        flagged = await probe_logout_revocation("https://api.example.com", _chk(), ctx, logout_url="/api/logout")
        assert any("token_not_revoked" in f.rule_id for f in flagged.findings)

    async def test_presigned_zero_uuid_unauth_pdf_and_opt_in_upload(self, mock_http) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if "signedurls" in req.url.path:
                return httpx.Response(200, json={"generated_url": "https://bucket.s3.amazonaws.com/x"})
            if req.url.path.endswith(".pdf"):
                return httpx.Response(200, headers={"content-type": "application/pdf"}, content=b"%PDF-1.4\n")
            if req.url.path == "/upload":
                return httpx.Response(200, json={"uploaded": True})
            return httpx.Response(404)

        mock_http(handler)
        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="tok"),
            probe_endpoints=["/api/v2/inspections/11111111-1111-4111-8111-111111111111/signedurls/", "/reports/case.pdf"],
            assessment_mode=AssessmentMode.SAFE_ACTIVE,
        )
        out = await probe_presigned_and_report_exposure("https://api.example.com", _chk(), ctx)
        rids = " ".join(f.rule_id for f in out.findings)
        assert "api_presign_idor" in rids
        assert "api_unauth_pdf" in rids

        up_skip = await probe_file_upload_validation("https://api.example.com", _chk(), ctx)
        assert "SKIPPED_OPT_IN_REQUIRED" in up_skip.summary
        up_flag = await probe_file_upload_validation("https://api.example.com", _chk(), ctx, upload_url="/upload")
        assert any("disallowed_ext_accepted" in f.rule_id for f in up_flag.findings)

    async def test_param_omission_detects_fleet_enumeration(self, mock_http) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if "vehicleNo=" in str(req.url):
                return httpx.Response(200, json={"items": [{"v": "A"}]})
            return httpx.Response(200, json={"items": [{"v": "A"}, {"v": "B"}, {"v": "C"}]})

        mock_http(handler)
        ctx = ScanContext(
            primary_auth=AuthContext(),
            probe_endpoints=["/api/v1/vehicles/position?vehicleNo=MH01&page=1"],
            assessment_mode=AssessmentMode.SAFE_ACTIVE,
        )
        out = await probe_api_schema_and_param_omission("https://api.example.com", _chk(), ctx)
        assert any("api_param_omission:vehicleNo" in f.rule_id for f in out.findings)


class TestV12HeadersGraphqlErrorsAndQa:
    async def test_codebuild_xxss_nginx124_and_cors_acrm(self, mock_http) -> None:
        seen_acrm: list[str] = []

        def handler(req: httpx.Request) -> httpx.Response:
            if req.method == "OPTIONS":
                seen_acrm.append(req.headers.get("access-control-request-method", ""))
            return httpx.Response(
                200,
                headers={
                    "Server": "nginx/1.24.0 (Ubuntu)",
                    "X-Amz-Meta-Codebuild-Buildarn": "arn:aws:codebuild:ap-south-1:123456789012:build/bk-prod:abc",
                    "X-XSS-Protection": "1; mode=block",
                    "Access-Control-Allow-Origin": req.headers.get("origin", ""),
                },
            )

        mock_http(handler)
        ctx = ScanContext(primary_auth=AuthContext())
        hdrs = await probe_security_headers("https://web.example.com", _chk("WEB-INF-001"), ctx)
        rids = " ".join(f.rule_id for f in hdrs.findings)
        assert "aws_codebuild_metadata" in rids
        assert "deprecated_x_xss_protection" in rids
        cb_f = next(f for f in hdrs.findings if "aws_codebuild_metadata" in f.rule_id)
        assert "123456789012" in cb_f.evidence and "ap-south-1" in cb_f.evidence

        cve = await probe_cve_fingerprint("https://web.example.com", _chk("WEB-INF-003"), ctx)
        assert any("REVIEW-NGINX-1.20-1.24" in f.rule_id for f in cve.findings)

        cors = await probe_cors_policy("https://web.example.com", _chk("WEB-INF-002"), ctx)
        assert seen_acrm == ["POST"]
        assert any("origin_reflection" in f.rule_id for f in cors.findings)

    async def test_graphql_panic_recovery_fields_role_mutation_and_cek(self, mock_http) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            if not req.content:
                return httpx.Response(404)
            body = json.loads(req.content.decode("utf-8"))
            q = body.get("query", "")
            if "TirwebIntrospection" in q:
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "__schema": {
                                "types": [
                                    {"name": "User", "fields": [{"name": "resetPasswordCode", "args": []}]},
                                    {"name": "Mutation", "fields": [{"name": "updateUser", "args": [{"name": "input"}]}]},
                                ]
                            }
                        }
                    },
                )
            if "___tirweb_invalid_id___" in q:
                return httpx.Response(500, text="Internal Server Error - a panic was trapped. A stack trace was logged.")
            return httpx.Response(200, json={"data": {}})

        mock_http(handler)
        ctx = ScanContext(primary_auth=AuthContext(), assessment_mode=AssessmentMode.SAFE_ACTIVE)
        out = await probe_api_graphql_deep("https://api.example.com", _chk("API-GQL-001"), ctx)
        rids = " ".join(f.rule_id for f in out.findings)
        assert "recovery_secret_fields" in rids
        assert "role_mutation_surface" in rids
        assert "server_panic" in rids
        assert _SQL_ERROR_RE.search("column_encryption_key_name = 'CEK_Live'")
        assert _STACK_ERR_RE.search("a panic was trapped")

        mock_http(lambda req: httpx.Response(500, text="Operand type clash column_encryption_key_database_name = 'DB'"))
        ve = await probe_verbose_errors("https://api.example.com", _chk("WEB-INF-001"), ctx)
        assert any("sql_server_always_encrypted" in f.rule_id for f in ve.findings)

    async def test_login_post_rate_limit_check(self, mock_http) -> None:
        mock_http(lambda req: httpx.Response(401, json={"error": "bad creds"}))
        ctx = ScanContext(
            primary_auth=AuthContext(),
            probe_endpoints=["/login"],
            assessment_mode=AssessmentMode.SAFE_ACTIVE,
        )
        out = await probe_api_rate_limiting("https://api.example.com", _chk("API-RAT-001"), ctx)
        assert any("login_no_throttling:/login" in f.rule_id for f in out.findings)

    def test_qa_validator_catches_duplicates_blank_url_placeholders_mismatch_and_prose_cvss(self) -> None:
        warnings = validate_findings_qa(
            [
                {
                    "finding_id": "WEB-01",
                    "title": "GraphQL Server-Side Panic Triggered by Malformed Input",
                    "severity": "High (CVSS v3.1: 6.5)",
                    "affected_url": "",
                    "description": "CaseLog PDF generated for another user and downloaded unauthenticated.",
                },
                {
                    "finding_id": "WEB-01",
                    "title": "Missing headers",
                    "severity": "[Critical / High / Medium / Low / Informational] (CVSS v4.0: [score])",
                    "affected_url": "https://example.com",
                    "description": "[What the issue is — 2 to 4 sentences.]",
                },
            ]
        )
        kinds = {w["kind"] for w in warnings}
        assert {
            "duplicate_finding_id",
            "missing_affected_url",
            "title_description_mismatch",
            "unfilled_placeholder",
            "cvss_severity_mismatch",
        }.issubset(kinds)
