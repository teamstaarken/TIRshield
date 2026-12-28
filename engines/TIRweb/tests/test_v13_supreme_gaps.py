"""Regression tests for Supreme Group web/API gap upgrades (v1.3)."""

from __future__ import annotations

import base64
import json

import httpx
import pytest

from tirweb.api.session_and_uploads import (
    inspect_json_response_hygiene,
    inspect_unsigned_base64_url_params,
    probe_form_auth_and_pii_hygiene,
    probe_get_logout_csrf,
    probe_otp_rate_limiting,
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
    probe_auth_surface,
    probe_client_assets_and_sri,
    probe_cve_fingerprint,
    probe_directory_and_default_pages,
    probe_security_headers,
    probe_tls_and_https,
)


def _chk(cid: str = "WEB-INF-001") -> ChecklistItem:
    return ChecklistItem(
        id=cid,
        title="Supreme Gap Test",
        category="Web Security",
        severity=Severity.MEDIUM,
        execution_mode=ExecutionMode.AUTOMATED,
        protocol="web",
        tool_binding=["httpx_headers"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated regression check."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["CERT-In Directions 2022"], "global": ["OWASP Top 10:2025"]}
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


class TestSupremeWebUpgrades:
    async def test_logs_backups_and_git_301_indicator(self, mock_http) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            p = req.url.path
            if p == "/log/log.txt":
                return httpx.Response(200, text="2026-01-01 user@example.com login")
            if p == "/website.zip":
                return httpx.Response(200, content=b"PK\x03\x04fake")
            if p == "/old.html":
                return httpx.Response(200, text="<html>legacy</html>")
            if p == "/.git/":
                return httpx.Response(301, headers={"Location": "/.git/index"})
            return httpx.Response(404)

        mock_http(handler)
        out = await probe_directory_and_default_pages("https://example.com", _chk(), ScanContext(primary_auth=AuthContext()))
        rids = " ".join(f.rule_id for f in out.findings)
        assert "/log/log.txt" in rids
        assert "/website.zip" in rids
        assert "/old.html" in rids
        assert "git_dir_indicator" in rids

    async def test_banners_eol_php80_iis_jquery_and_hsts_30d(self, mock_http, monkeypatch: pytest.MonkeyPatch) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={
                    "Server": "Microsoft-IIS/10.0 Eint3",
                    "X-Powered-By": "PHP/8.0.30",
                    "X-Powered-By-Plesk": "PleskWin",
                    "X-Server": "AfterlogicDAVServer",
                    "Strict-Transport-Security": "max-age=2592000; includeSubDomains",
                },
                text='<html><script src="https://cdn.example.com/jquery-3.6.0.min.js"></script></html>',
            )

        mock_http(handler)
        ctx = ScanContext(primary_auth=AuthContext())
        hdrs = await probe_security_headers("https://mail.example.com", _chk(), ctx)
        hrids = " ".join(f.rule_id for f in hdrs.findings)
        assert "leak_x-powered-by-plesk" in hrids
        assert "leak_x-server" in hrids

        cves = await probe_cve_fingerprint("https://mail.example.com", _chk("WEB-INF-003"), ctx)
        crids = " ".join(f.rule_id for f in cves.findings)
        assert "EOL-PHP-8.0" in crids
        assert "REVIEW-IIS-10.0" in crids
        assert "REVIEW-MAIL-DAV-BANNER" in crids

        assets = await probe_client_assets_and_sri("https://mail.example.com", _chk(), ctx)
        assert any("outdated_jquery:3_6" in f.rule_id for f in assets.findings)

        # Mock TLS socket handshake for offline HSTS check
        class _FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def version(self):
                return "TLSv1.3"

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        class _FakeSslCtx:
            check_hostname = True
            verify_mode = 0

            def wrap_socket(self, sock, server_hostname=None):
                return _FakeSock()

        monkeypatch.setattr("tirweb.probes.socket.create_connection", lambda *a, **kw: _FakeSock())
        monkeypatch.setattr("tirweb.probes.ssl.create_default_context", lambda *a, **kw: _FakeSslCtx())
        monkeypatch.setattr("tirweb.probes._test_weak_cipher_acceptance", lambda *a, **kw: None)

        tls = await probe_tls_and_https("https://mail.example.com", _chk("WEB-CRY-001"), ctx)
        weak = [f for f in tls.findings if "weak_hsts" in f.rule_id]
        assert len(weak) == 1 and "preload" in weak[0].evidence

    async def test_auth_surface_emits_unique_rule_ids_per_path(self, mock_http) -> None:
        mock_http(lambda req: httpx.Response(200, text='<form><input type="password"/></form>'))
        out = await probe_auth_surface("http://legacy.example.com", _chk("WEB-IAM-004"), ScanContext(primary_auth=AuthContext()))
        rids = [f.rule_id for f in out.findings]
        assert len(rids) == len(set(rids)), f"Duplicate rule_ids found: {rids}"

    def test_base64_url_params_and_json_csrf_int32_hygiene(self) -> None:
        blob = base64.b64encode(b"PO=45001&SAPID=MMCM01&Mobile=9000000001&Mail=a@example.com").decode()
        u_findings = inspect_unsigned_base64_url_params(f"https://po.example.com/Login?{blob}")
        assert len(u_findings) == 1 and u_findings[0].cwe == "CWE-598"

        j_findings = inspect_json_response_hygiene(
            json.dumps({"rows": [2147483647, 2147483647], "token_name": "csrf", "token_value": "abc"}),
            "https://mail.example.com/suadmin/Dashboard/graph",
        )
        jrids = " ".join(f.rule_id for f in j_findings)
        assert "csrf_token_in_body" in jrids
        assert "int32_saturation" in jrids

    async def test_get_logout_csrf_form_idor_pan_and_otp_throttling(self, mock_http) -> None:
        def handler(req: httpx.Request) -> httpx.Response:
            p = req.url.path
            if "logout" in p.lower():
                return httpx.Response(302, headers={"Location": "/login"})
            if "ResetPassword" in p:
                return httpx.Response(200, text='<form><input name="UserId"/></form>')
            if "complaint" in p:
                return httpx.Response(200, text='<form><input name="pan_number"/><input name="aadhaar"/></form>')
            if "verify-otp" in p:
                return httpx.Response(401, json={"ok": False})
            return httpx.Response(404)

        mock_http(handler)
        ctx = ScanContext(
            primary_auth=AuthContext(),
            probe_endpoints=["/Account/Logout", "/Account/ResetPassword", "/complaint.php", "/api/verify-otp"],
            assessment_mode=AssessmentMode.SAFE_ACTIVE,
        )
        lo = await probe_get_logout_csrf("https://app.example.com", _chk(), ctx)
        assert any("api_csrf_logout:get" in f.rule_id for f in lo.findings)

        fm = await probe_form_auth_and_pii_hygiene("https://app.example.com", _chk(), ctx)
        frids = " ".join(f.rule_id for f in fm.findings)
        assert "userid_param" in frids
        assert "pan_aadhaar" in frids

        otp = await probe_otp_rate_limiting("https://app.example.com", _chk(), ctx)
        assert any("api_otp_ratelimit:missing" in f.rule_id for f in otp.findings)

    def test_qa_detects_mixed_owasp_editions_and_repeated_url(self) -> None:
        rows = [
            {
                "finding_id": f"F-{i}",
                "title": f"Finding {i}",
                "severity": "Low",
                "affected_url": "https://netmail.example.com/suadmin/login",
                "compliance_refs": ["A05:2021" if i == 0 else "A02:2025"],
            }
            for i in range(5)
        ]
        kinds = {w["kind"] for w in validate_findings_qa(rows)}
        assert {"mixed_owasp_editions", "repeated_identical_url"}.issubset(kinds)
