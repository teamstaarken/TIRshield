import base64
import csv
import json
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from tirweb.api import (
    probe_api_bfla_matrix,
    probe_api_bola_matrix,
    probe_api_bopla,
    probe_api_graphql_deep,
    probe_api_input_fuzzing,
    probe_api_jwt_and_oauth,
    probe_api_rate_limiting,
    probe_api_sensitive_data,
    probe_api_spec_validation,
)
from tirweb.cli import app
from tirweb.core.identities import IdentityPool
from tirweb.core.redaction import redact_headers, redact_text, redact_url
from tirweb.exporters import export_csv, export_sarif, should_fail_gate
from tirweb.models import (
    ApiEndpoint,
    ApiInventory,
    ApiParameter,
    AppProfile,
    AssessmentMode,
    AuthContext,
    ChecklistItem,
    ComplianceMapping,
    ExecutionMode,
    Severity,
    TIRWebChecklist,
)
from tirweb.probes import ScanContext

runner = CliRunner()


def _make_jwt(header: dict, payload: dict, sig: str = "sig123") -> str:
    def _enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")

    return f"{_enc(header)}.{_enc(payload)}.{sig}"


@pytest.fixture
def api_check() -> ChecklistItem:
    return ChecklistItem(
        id="API-IAM-001",
        title="API Assessment Fixture",
        category="API Security",
        severity=Severity.CRITICAL,
        execution_mode=ExecutionMode.HYBRID,
        protocol="rest",
        tool_binding=["api_bola_matrix"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated API assessment check."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["DPDP Rules 2025 - Rule 6(1)(b)"], "global": ["OWASP API Top 10: API1:2023"]}
        ),
    )


@pytest.fixture
def patch_probes_transport(monkeypatch: pytest.MonkeyPatch):
    def _apply(handler):
        transport = httpx.MockTransport(handler)
        orig = httpx.AsyncClient

        class MockedAsyncClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockedAsyncClient)

    return _apply


class TestRedactionAndIdentities:
    def test_redaction_masks_tokens_urls_and_json_secrets(self) -> None:
        hdrs = redact_headers({"Authorization": "Bearer eyJhbGciOi.payload.sig", "X-Other": "ok"})
        assert "REDACTED" in hdrs["Authorization"]
        assert hdrs["X-Other"] == "ok"

        safe_url = redact_url("https://api.example.in/cb?token=secret123&page=2")
        assert "secret123" not in safe_url
        assert "page=2" in safe_url

        masked_txt = redact_text('{"password":"MySecretPassword","ok":true}')
        assert "MySecretPassword" not in masked_txt

    def test_identity_pool_loads_roles_yaml(self, tmp_path: Path) -> None:
        id_file = tmp_path / "identities.yaml"
        id_file.write_text(
            yaml.safe_dump(
                {
                    "roles": {
                        "alice": {"role": "user", "bearer_token": "tok_a", "owned_ids": ["101"]},
                        "bob": {"role": "user", "bearer_token": "tok_b", "owned_ids": ["202"]},
                        "admin": {"role": "admin", "bearer_token": "tok_adm"},
                    }
                }
            ),
            encoding="utf-8",
        )
        pool = IdentityPool.from_file(id_file)
        assert len(pool.authenticated_identities()) == 3
        ordered = pool.ensure_anonymous()
        assert ordered[0].role == "anonymous"
        assert ordered[-1].role == "admin"


class TestApiAuthzAndBopla:
    async def test_bola_detects_cross_user_owned_id_access(
        self, api_check: ChecklistItem, patch_probes_transport
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.startswith("/api/v1/orders/"):
                return httpx.Response(200, json={"order_id": request.url.path.rsplit("/", 1)[-1], "total": 450})
            return httpx.Response(404)

        patch_probes_transport(handler)
        pool = IdentityPool.from_auth_contexts(
            AuthContext(bearer_token="tok_admin"),
            AuthContext(bearer_token="tok_user"),
        )
        pool.identities[1].owned_ids = ["202"]
        pool.identities[2].owned_ids = ["101"]

        inv = ApiInventory(
            target="https://api.example.in",
            endpoints=[
                ApiEndpoint(
                    path="/api/v1/orders/{orderId}",
                    method="GET",
                    parameters=[ApiParameter(name="orderId", location="path", required=True)],
                )
            ],
        )
        ctx = ScanContext(primary_auth=AuthContext(bearer_token="tok_admin"), identity_pool=pool, api_inventory=inv)
        outcome = await probe_api_bola_matrix("https://api.example.in", api_check, ctx)

        assert outcome.conclusive is True
        rule_ids = {f.rule_id for f in outcome.findings}
        assert any("owned_id_cross" in rid for rid in rule_ids)
        assert all("tok_user" not in (f.request_evidence or "") for f in outcome.findings)

    async def test_bfla_detects_low_priv_access_to_admin_route(
        self, api_check: ChecklistItem, patch_probes_transport
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/admin/users":
                return httpx.Response(200, json={"users": ["u1", "u2"]})
            return httpx.Response(404)

        patch_probes_transport(handler)
        pool = IdentityPool.from_auth_contexts(
            AuthContext(bearer_token="admin_tok"),
            AuthContext(bearer_token="user_tok"),
        )
        inv = ApiInventory(
            target="https://api.example.in",
            endpoints=[ApiEndpoint(path="/api/admin/users", method="GET", auth_required=True)],
        )
        ctx = ScanContext(primary_auth=AuthContext(bearer_token="admin_tok"), identity_pool=pool, api_inventory=inv)
        outcome = await probe_api_bfla_matrix("https://api.example.in", api_check, ctx)

        assert len(outcome.findings) == 2  # anonymous and secondary_user
        assert any(f.confidence == "CONFIRMED" for f in outcome.findings)

    async def test_bopla_detects_sensitive_fields_and_mass_assignment(
        self, api_check: ChecklistItem, patch_probes_transport
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET" and request.url.path == "/api/profile":
                return httpx.Response(200, json={"id": 1, "email": "a@b.in", "passwordHash": "abc", "internalFlag": True})
            if request.method == "PUT" and request.url.path == "/api/profile":
                body = json.loads(request.content.decode())
                return httpx.Response(200, json=body)
            return httpx.Response(404)

        patch_probes_transport(handler)
        inv = ApiInventory(
            target="https://api.example.in",
            endpoints=[
                ApiEndpoint(path="/api/profile", method="GET", response_fields=["id", "email"]),
                ApiEndpoint(path="/api/profile", method="PUT", request_body_fields={"email": "string"}),
            ],
        )
        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="tok"),
            assessment_mode=AssessmentMode.COMPREHENSIVE,
            api_inventory=inv,
        )
        outcome = await probe_api_bopla("https://api.example.in", api_check, ctx)

        rule_ids = " ".join(f.rule_id for f in outcome.findings)
        assert "sensitive_props" in rule_ids
        assert "undocumented_props" in rule_ids
        assert "mass_assignment" in rule_ids


class TestJwtOAuthGraphqlRateLimitAndFuzz:
    async def test_jwt_active_alg_none_and_oidc_checks(
        self, api_check: ChecklistItem, patch_probes_transport
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.well-known/openid-configuration":
                return httpx.Response(
                    200,
                    json={
                        "issuer": "http://auth.example.in",
                        "authorization_endpoint": "https://api.example.in/oauth/authorize",
                        "response_types_supported": ["token", "code"],
                        "code_challenge_methods_supported": ["plain"],
                    },
                )
            if request.url.path == "/oauth/authorize":
                redir = request.url.params.get("redirect_uri", "")
                return httpx.Response(302, headers={"Location": f"{redir}?code=123"})
            if request.url.path == "/api/me":
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(404)

        patch_probes_transport(handler)
        tok = _make_jwt({"alg": "RS256", "kid": "../../etc/passwd"}, {"sub": "1"})
        ctx = ScanContext(primary_auth=AuthContext(bearer_token=tok), probe_endpoints=["/api/me"])
        outcome = await probe_api_jwt_and_oauth("https://api.example.in", api_check, ctx)

        rule_ids = " ".join(f.rule_id for f in outcome.findings)
        assert "kid_traversal" in rule_ids
        assert "alg_none_accepted" in rule_ids
        assert "stripped_sig_accepted" in rule_ids
        assert "tampered_payload_accepted" in rule_ids
        assert "oidc_http_issuer" in rule_ids
        assert "implicit_flow_enabled" in rule_ids
        assert "missing_pkce_s256" in rule_ids
        assert "open_redirect_uri" in rule_ids

    async def test_graphql_deep_detects_depth_aliases_ui_and_suggestions(
        self, api_check: ChecklistItem, patch_probes_transport
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/graphql":
                if request.method == "GET":
                    return httpx.Response(200, text="<html><title>GraphiQL</title></html>")
                payload = json.loads(request.content.decode())
                q = payload.get("query", "")
                if "TirwebIntrospection" in q:
                    return httpx.Response(
                        200,
                        json={
                            "data": {
                                "__schema": {
                                    "queryType": {"name": "Query"},
                                    "types": [{"name": "User", "fields": [{"name": "passwordHash", "args": []}]}],
                                }
                            }
                        },
                    )
                if "TirwebDepthCheck" in q:
                    return httpx.Response(200, json={"data": {"__schema": {}}})
                if "TirwebAliasBurst" in q:
                    return httpx.Response(200, json={"data": {f"a{i}": "Query" for i in range(25)}})
                if "__tirweb_nonexistent_field_xyz" in q:
                    return httpx.Response(400, json={"errors": [{"message": "Did you mean 'user'?"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})
            return httpx.Response(404)

        patch_probes_transport(handler)
        ctx = ScanContext(primary_auth=AuthContext(bearer_token="tok"))
        outcome = await probe_api_graphql_deep("https://api.example.in", api_check, ctx)

        rids = " ".join(f.rule_id for f in outcome.findings)
        assert "introspection" in rids
        assert "sensitive_fields" in rids
        assert "ui_exposed" in rids
        assert "no_depth_limit" in rids
        assert "alias_amplification" in rids
        assert "field_suggestions" in rids
        assert "unauth_query" in rids

    async def test_rate_limit_sensitive_data_and_fuzzing(
        self, api_check: ChecklistItem, patch_probes_transport
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/search":
                q = request.url.params.get("q", "")
                if "'" in q:
                    return httpx.Response(500, text="sqlite3.OperationalError: near syntax")
                return httpx.Response(200, json={"pan": "ABCDE1234F", "results": []})
            return httpx.Response(200, json={"ok": True})

        patch_probes_transport(handler)
        inv = ApiInventory(
            target="https://api.example.in",
            endpoints=[
                ApiEndpoint(
                    path="/api/search",
                    method="GET",
                    parameters=[ApiParameter(name="q", location="query")],
                )
            ],
        )
        ctx = ScanContext(
            primary_auth=AuthContext(),
            probe_endpoints=["/api/search"],
            api_inventory=inv,
        )

        rl_out = await probe_api_rate_limiting("https://api.example.in", api_check, ctx)
        assert any("api_rate_limit:missing" in f.rule_id for f in rl_out.findings)

        pii_out = await probe_api_sensitive_data("https://api.example.in", api_check, ctx)
        assert any("indian_pan_identifier" in f.rule_id for f in pii_out.findings)
        assert all("ABCDE1234F" not in f.evidence for f in pii_out.findings)

        fuzz_out = await probe_api_input_fuzzing("https://api.example.in", api_check, ctx)
        assert any("sqli" in f.rule_id for f in fuzz_out.findings)

        spec_out = await probe_api_spec_validation("https://api.example.in", api_check, ctx)
        assert spec_out.conclusive is True


class TestExportersApiRulesetAndCiGate:
    def test_api_checklist_validates_and_exporters_work(self, tmp_path: Path) -> None:
        checklist = TIRWebChecklist.from_yaml(Path("rules/tirweb_api_v1.yaml"))
        assert len(checklist.modules[0].checks) == 14

        payload = {
            "target": "https://api.example.in",
            "results": [
                {
                    "check_id": "API-IAM-001",
                    "module_id": "TIR-API",
                    "status": "FAIL",
                    "severity": "Critical",
                    "findings": [
                        {
                            "rule_id": "API-IAM-001:api_bola_matrix:/orders/1",
                            "title": "BOLA on /orders/1",
                            "severity": "Critical",
                            "confidence": "CONFIRMED",
                            "finding_type": "VULNERABILITY",
                            "endpoint": "/orders/1",
                            "method": "GET",
                            "role": "user",
                            "cwe": "CWE-639",
                            "owasp_api": "API1:2023",
                            "evidence": "Cross-user access observed",
                            "remediation": "Check ownership",
                        }
                    ],
                }
            ],
        }
        sarif_path = export_sarif(payload, tmp_path / "out.sarif")
        sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
        assert sarif_data["version"] == "2.1.0"
        assert sarif_data["runs"][0]["results"][0]["level"] == "error"

        csv_path = export_csv(payload, tmp_path / "out.csv")
        with csv_path.open("r", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == 1
        assert rows[0]["cwe"] == "CWE-639"

        assert should_fail_gate(payload["results"], "high") is True
        assert should_fail_gate(payload["results"], "none") is False

    def test_cli_scan_fail_on_gate_and_sarif_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/orders":
                return httpx.Response(200, json={"pan": "ABCDE1234F"})
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)
        monkeypatch.setattr(
            "tirweb.orchestrator.httpx.AsyncClient",
            lambda *a, **kw: orig(transport=transport, **{k: v for k, v in kw.items() if k != "transport"}),
        )

        sarif_file = tmp_path / "gate.sarif"
        res = runner.invoke(
            app,
            [
                "scan",
                "--target",
                "http://api.example.in",
                "--checklist",
                "rules/tirweb_api_v1.yaml",
                "--client",
                "CI Gate Test",
                "--endpoint",
                "/api/orders",
                "--automated-only",
                "--skip-preflight",
                "--sarif-out",
                str(sarif_file),
                "--fail-on",
                "high",
                "--out",
                str(tmp_path / "report.html"),
            ],
        )
        assert res.exit_code == 1
        assert sarif_file.exists()
