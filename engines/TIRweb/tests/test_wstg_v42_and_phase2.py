"""Tests for Phase 1 (WSTG v4.2 wiring, new native probes, redacted HTTP evidence) and Phase 2 (code routes, posture score, traceability matrix)."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from tirweb.code_routes import extract_routes_from_source
from tirweb.dispatcher import ToolDispatcher
from tirweb.models import AppProfile, AuthContext, AssessmentMode, ChecklistItem, ComplianceMapping, ExecutionMode, Severity, TIRWebChecklist
from tirweb.posture import (
    build_wstg_traceability_matrix,
    compute_security_posture_score,
    detect_optional_sidecars,
)
from tirweb.probes import ScanContext
from tirweb.wstg_probes import (
    probe_wstg_crlf_probe,
    probe_wstg_dom_client,
    probe_wstg_host_header,
    probe_wstg_reflected_canary,
    probe_wstg_subdomain_takeover,
    probe_wstg_username_enum,
)


def _chk(cid: str, title: str) -> ChecklistItem:
    return ChecklistItem(
        id=cid,
        title=title,
        category="WSTG",
        severity=Severity.MEDIUM,
        execution_mode=ExecutionMode.HYBRID,
        protocol="web",
        tool_binding=["manual_proxy"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated WSTG check."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["CERT-In Directions 2022"], "global": ["OWASP WSTG v4.2: WSTG-CLNT-01"]}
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


def test_wstg_v42_full_yaml_valid_and_majority_wired() -> None:
    cl = TIRWebChecklist.from_yaml(Path("rules/tirweb_wstg_v42_full.yaml"))
    dispatcher = ToolDispatcher()
    all_checks = [c for m in cl.modules for c in m.checks]
    assert len(all_checks) == 99

    native_wired = 0
    for c in all_checks:
        for b in c.tool_binding:
            if b in {"manual_proxy", "manual_review"} or b.startswith("nuclei_"):
                continue
            assert b in dispatcher.registry, f"Binding {b} in {c.id} missing from dispatcher.registry!"
        if any(b.startswith(("httpx_", "api_", "wstg_")) for b in c.tool_binding):
            native_wired += 1
    assert native_wired >= 70


async def test_wstg_dom_client_flags_sinks_and_redacts_http(mock_http) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(".js"):
            return httpx.Response(
                200,
                headers={"content-type": "application/javascript"},
                text='el.innerHTML = user; localStorage.setItem("auth_token", t); window.addEventListener("message", e => doThing(e.data));',
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text='<html><script src="/bundle.js"></script></html>',
        )

    mock_http(handler)
    ctx = ScanContext(primary_auth=AuthContext(bearer_token="secret-jwt-value"))
    out = await probe_wstg_dom_client("https://app.example.com", _chk("WEB-INJ-018", "[WSTG-CLNT-01] DOM XSS"), ctx)
    assert len(out.findings) == 3
    for f in out.findings:
        assert f.request_evidence and "secret-jwt-value" not in f.request_evidence
        assert f.response_evidence and "HTTP/1.1 200" in f.response_evidence


async def test_wstg_safe_active_probes_gated_in_passive_mode(mock_http) -> None:
    called = []

    def handler(req: httpx.Request) -> httpx.Response:
        called.append(str(req.url))
        if req.headers.get("x-forwarded-host"):
            return httpx.Response(302, headers={"Location": f"https://{req.headers['x-forwarded-host']}/next"})
        if "next=tirwebhdr9c2b" in str(req.url):
            return httpx.Response(200, headers={"X-Echo": "tirwebhdr9c2b"}, text="ok")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<div>tirwebchk7f3a</div>")

    mock_http(handler)
    passive = ScanContext(primary_auth=AuthContext(), assessment_mode=AssessmentMode.PASSIVE)
    assert (await probe_wstg_host_header("https://app.example.com", _chk("WEB-INJ-016", "Host"), passive)).summary.startswith("SKIPPED_PASSIVE_MODE")
    assert (await probe_wstg_reflected_canary("https://app.example.com", _chk("WEB-INJ-001", "XSS"), passive)).summary.startswith("SKIPPED_PASSIVE_MODE")
    assert (await probe_wstg_crlf_probe("https://app.example.com", _chk("WEB-INJ-015", "CRLF"), passive)).summary.startswith("SKIPPED_PASSIVE_MODE")
    assert called == []

    active = ScanContext(primary_auth=AuthContext(), assessment_mode=AssessmentMode.SAFE_ACTIVE)
    h_out = await probe_wstg_host_header("https://app.example.com", _chk("WEB-INJ-016", "Host"), active)
    assert len(h_out.findings) == 1 and "Location" in h_out.findings[0].evidence
    r_out = await probe_wstg_reflected_canary("https://app.example.com", _chk("WEB-INJ-001", "XSS"), active)
    assert len(r_out.findings) == 1 and r_out.findings[0].request_evidence
    c_out = await probe_wstg_crlf_probe("https://app.example.com", _chk("WEB-INJ-015", "CRLF"), active)
    assert len(c_out.findings) == 1 and "x-echo" in c_out.findings[0].title.lower()


async def test_wstg_takeover_and_username_enum_forms(mock_http) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/register":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                text='<form><input name="u"><input type="password" name="p"></form>',
            )
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            text='NoSuchBucket <img src="https://demo.s3.amazonaws.com/logo.png">',
        )

    mock_http(handler)
    ctx = ScanContext(primary_auth=AuthContext())
    tk = await probe_wstg_subdomain_takeover("https://cdn.example.com", _chk("WEB-INF-020", "Takeover"), ctx)
    assert any("S3" in f.title for f in tk.findings)
    assert any("Cloud Storage" in f.title for f in tk.findings)

    un = await probe_wstg_username_enum("https://app.example.com", _chk("WEB-IAM-004", "Enum"), ctx)
    assert any("autocomplete" in f.title for f in un.findings)
    assert any("minlength" in f.title for f in un.findings)


def test_phase2_code_routes_posture_score_and_matrix(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "@app.get('/api/users')\ndef users(user=Depends(get_user)): return []\n"
        "@app.post('/api/admin/reset')\ndef reset(): return {}\n",
        encoding="utf-8",
    )
    (tmp_path / "server.js").write_text(
        "router.delete('/v1/orders/:id', (req, res) => res.send('ok'));\n",
        encoding="utf-8",
    )
    routes = extract_routes_from_source(tmp_path)
    assert set(routes["frameworks"]) == {"fastapi", "express"}
    assert len(routes["routes"]) == 3
    unauth_paths = {r["path"] for r in routes["unauthenticated_candidates"]}
    assert "/api/admin/reset" in unauth_paths and "/api/users" not in unauth_paths

    # Score never fakes 100 on unreachable targets
    assert compute_security_posture_score([], reachable=False)["score"] is None
    res = [
        {"title": "[WSTG-CONF-12] CSP", "status": "FAIL", "findings": [{"severity": "Medium", "confidence": "CONFIRMED"}]},
        {"title": "[WSTG-CONF-06] Methods", "status": "NO_ISSUES_FOUND", "bindings_executed": 1, "findings": []},
    ]
    sc = compute_security_posture_score(res, reachable=True)
    assert sc["score"] == 96.0 and sc["grade"] == "A"
    mat = build_wstg_traceability_matrix(res)
    assert mat["total_mapped_ids"] == 2
    assert mat["categories"][0]["category"] == "4.2 Configuration & Deployment"
    assert "owasp_zap" in detect_optional_sidecars()
