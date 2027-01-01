"""Tests for TIRweb HTTP methods matrix, versioned Server header severity, CSP script hosts, AIza redaction, and Userid:0 IDOR fallback."""

from __future__ import annotations

import httpx
import pytest

from tirweb.models import AppProfile, AuthContext, ChecklistItem, ComplianceMapping, ExecutionMode, Severity
from tirweb.probes import (
    ScanContext,
    probe_differential_idor,
    probe_http_methods,
    probe_security_headers,
    probe_source_comments_and_file_metadata,
)


def _chk(cid: str, title: str) -> ChecklistItem:
    return ChecklistItem(
        id=cid,
        title=title,
        category="Web Security",
        severity=Severity.MEDIUM,
        execution_mode=ExecutionMode.AUTOMATED,
        protocol="web",
        tool_binding=["httpx_headers"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated check."],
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


async def test_http_methods_probe_returns_readable_matrix(mock_http) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "OPTIONS":
            return httpx.Response(200, headers={"Allow": "GET, HEAD, OPTIONS"})
        if req.method == "TRACE":
            return httpx.Response(405)
        return httpx.Response(200, text="ok")

    mock_http(handler)
    out = await probe_http_methods("https://example.com", _chk("WEB-CNF-006", "Test HTTP Methods"), ScanContext(primary_auth=AuthContext()))
    assert "GET: 200" in out.summary
    assert "OPTIONS: 200" in out.summary
    assert "TRACE: 405" in out.summary
    assert "Allow header: GET, HEAD, OPTIONS" in out.summary


async def test_headers_versioned_server_codebuild_and_csp_hosts(mock_http) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "cdn.example.net":
            return httpx.Response(200, headers={"Server": "AmazonS3"})
        return httpx.Response(
            200,
            headers={
                "Server": "nginx/1.18.0 (Ubuntu)",
                "x-amz-meta-codebuild-buildarn": "arn:aws:codebuild:us-east-1:111122223333:build/demo",
            },
            text='<script src="https://cdn.example.org/sdk.js"></script><script src="https://analytics.example.net/a.js"></script>',
        )

    mock_http(handler)
    ctx = ScanContext(primary_auth=AuthContext())
    out = await probe_security_headers("https://app.example.com", _chk("WEB-INF-001", "Headers"), ctx)
    by_rule = {f.rule_id.split(":")[-1]: f for f in out.findings}
    assert by_rule["leak_server"].severity == "Medium"
    assert "x-amz-meta-codebuild-buildarn: arn:aws:codebuild" in by_rule["aws_codebuild_metadata"].evidence
    assert "cdn.example.org" in by_rule["missing_content-security-policy"].evidence

    out_s3 = await probe_security_headers("https://cdn.example.net", _chk("WEB-INF-001", "Headers"), ctx)
    s3_srv = next(f for f in out_s3.findings if f.rule_id.endswith("leak_server"))
    assert s3_srv.severity == "Low"


async def test_google_client_key_redacted_in_html_and_js(mock_http) -> None:
    fake_key = "AIza" + "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(".js"):
            return httpx.Response(200, text=f'const url="https://maps.googleapis.com/maps/api/js?key={fake_key}";')
        return httpx.Response(
            200,
            text=f'<html><script src="https://maps.googleapis.com/maps/api/js?key={fake_key}"></script><script src="/app.js"></script></html>',
        )

    mock_http(handler)
    out = await probe_source_comments_and_file_metadata("https://app.example.com", _chk("WEB-INF-005", "Comments"), ScanContext(primary_auth=AuthContext()))
    assert len(out.findings) == 2
    for f in out.findings:
        assert fake_key not in f.evidence
        assert f.severity == "Low"
        assert "Public Client API Key" in f.title
        assert "AIza****" in f.evidence


async def test_userid_zero_bola_fallback_with_primary_auth(mock_http) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        uid = req.headers.get("userid")
        if uid in {"12345", "0"}:
            return httpx.Response(200, json={"status": "ok", "items": [1, 2, 3]})
        return httpx.Response(401, json={"error": "unauthorized"})

    mock_http(handler)
    ctx = ScanContext(primary_auth=AuthContext(headers={"Userid": "12345"}))
    out = await probe_differential_idor("https://api.example.com/v1/orders", _chk("API-IAM-004", "BOLA"), ctx)
    assert any("Userid: 0" in f.title or "userid: 0" in f.evidence.lower() for f in out.findings)
