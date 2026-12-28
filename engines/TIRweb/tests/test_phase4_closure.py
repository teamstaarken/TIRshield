import asyncio
import base64
import hashlib
import struct
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tirweb.api import probe_api_graphql_deep, probe_api_input_fuzzing
from tirweb.cli import app
from tirweb.core.identities import IdentityProfile, acquire_identity_token
from tirweb.engines.workflow import WorkflowDefinition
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
)
from tirweb.platform import (
    TIRwebDatabase,
    TirwebPlatformServer,
    execute_manual_assist,
    run_due_schedules,
)
from tirweb.probes import ScanContext
from tirweb.protocols.websocket import probe_websocket_security
from tirweb.reporter import render_payload_html

runner = CliRunner()
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@pytest.fixture
def check_item() -> ChecklistItem:
    return ChecklistItem(
        id="API-INJ-001",
        title="Phase 4 Check Fixture",
        category="API Security",
        severity=Severity.HIGH,
        execution_mode=ExecutionMode.HYBRID,
        protocol="rest",
        tool_binding=["api_fuzz_input"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated check."],
        compliance=ComplianceMapping.model_validate(
            {
                "india": ["CERT-In CISG-2024-01"],
                "global": ["OWASP API Top 10: API8:2023"],
                "owasp_api": ["API8:2023"],
            }
        ),
    )


def _ws_server_frame(text: str) -> bytes:
    payload = text.encode("utf-8")
    if len(payload) < 126:
        return bytes([0x81, len(payload)]) + payload
    return bytes([0x81, 126]) + struct.pack("!H", len(payload)) + payload


async def _read_ws_client_frame(reader: asyncio.StreamReader) -> tuple[int, bytes] | None:
    try:
        hdr = await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
        opcode = hdr[0] & 0x0F
        length = hdr[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", await reader.readexactly(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", await reader.readexactly(8))[0]
        mask = await reader.readexactly(4)
        masked = await reader.readexactly(length)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(masked))
        return opcode, data
    except (asyncio.IncompleteReadError, TimeoutError, OSError):
        return None


class TestPhase4Enhancements:
    def test_all_seven_sector_workflow_templates_validate(self) -> None:
        templates = sorted(Path("rules/workflows").glob("*.yaml"))
        assert len(templates) == 7
        for tpl in templates:
            wf = WorkflowDefinition.from_file(tpl)
            assert wf.steps

    def test_extended_html_report_renders_evidence_inventory_and_global_matrix(self) -> None:
        payload = {
            "tool": "TIRweb",
            "schema_version": "1.0.0",
            "target": "https://api.example.in",
            "profile": "bfsi_fintech",
            "assessment_mode": "safe_active",
            "engagement": {
                "engagement_id": "ENG-2026-42",
                "environment": "staging",
                "authorization_confirmed": True,
            },
            "api_inventory": {
                "endpoints": [
                    {
                        "protocol": "rest",
                        "method": "GET",
                        "path": "/api/v1/orders",
                        "version": "v1",
                        "auth_required": True,
                        "sources": ["openapi:spec.yaml"],
                    }
                ]
            },
            "results": [
                {
                    "check_id": "API-IAM-001",
                    "module_id": "TIR-API",
                    "title": "BOLA Matrix",
                    "severity": "Critical",
                    "execution_mode": "hybrid",
                    "status": "FAIL",
                    "conclusive": True,
                    "coverage_label": "1 of 2 bindings",
                    "tools_invoked": ["api_bola_matrix"],
                    "output_summary": "Flagged BOLA",
                    "india_compliance": ["DPDP Rules 2025 - Rule 6(1)(b)"],
                    "global_compliance": ["OWASP API Top 10: API1:2023 BOLA", "OWASP ASVS: V4.2.1"],
                    "findings": [
                        {
                            "rule_id": "API-IAM-001:api_bola_matrix:/api/v1/orders/1",
                            "title": "BOLA on /api/v1/orders/1",
                            "severity": "Critical",
                            "confidence": "CONFIRMED",
                            "finding_type": "VULNERABILITY",
                            "endpoint": "/api/v1/orders/1",
                            "method": "GET",
                            "role": "user",
                            "owasp_api": "API1:2023",
                            "evidence": "Cross-user access observed",
                            "request_evidence": "GET https://api.example.in/api/v1/orders/1\nauthorization: Bearer tok_...***REDACTED***",
                            "response_evidence": "HTTP 200\n{\"id\": 1}",
                            "reproduction": "curl -i -X GET 'https://api.example.in/api/v1/orders/1'",
                            "remediation": "Enforce ownership checks",
                        }
                    ],
                }
            ],
        }
        html = render_payload_html(payload, client_name="Acme Bank")
        assert "ENG-2026-42" in html
        assert "Consolidated API &amp; Protocol Inventory" in html
        assert "Global Security Standards Matrix" in html
        assert "Request (Masked):" in html
        assert "curl -i -X GET" in html

    async def test_identity_token_acquisition_and_refresh(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/auth/login":
                return httpx.Response(200, json={"access_token": "fresh_jwt_123"})
            if request.url.path == "/auth/refresh":
                return httpx.Response(200, json={"access_token": "rotated_jwt_456"})
            return httpx.Response(404)

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            prof_login = IdentityProfile(
                name="alice", role="user", login_url="/auth/login", username="alice", password="pw"
            )
            assert await acquire_identity_token(prof_login, client, "https://api.example.in") is True
            assert prof_login.auth.bearer_token == "fresh_jwt_123"

            prof_ref = IdentityProfile(
                name="bob", role="user", refresh_url="/auth/refresh", refresh_token="ref_tok"
            )
            assert await acquire_identity_token(prof_ref, client, "https://api.example.in") is True
            assert prof_ref.auth.bearer_token == "rotated_jwt_456"

    async def test_fuzzer_crlf_and_content_type_confusion_and_graphql_op_authz(
        self, check_item: ChecklistItem, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/items":
                if request.method == "GET" and "%0d%0a" in str(request.url).lower():
                    return httpx.Response(200, headers={"X-Tirweb-Inject": "1"}, text="ok")
                if request.method == "POST" and request.headers.get("content-type") == "text/plain":
                    return httpx.Response(200, json={"ok": True})
                return httpx.Response(400)
            if request.url.path == "/graphql":
                payload = request.content.decode()
                if "TirwebIntrospection" in payload:
                    return httpx.Response(
                        200,
                        json={
                            "data": {
                                "__schema": {
                                    "queryType": {"name": "Query"},
                                    "types": [
                                        {
                                            "name": "Query",
                                            "fields": [{"name": "adminUsers", "args": []}],
                                        }
                                    ],
                                }
                            }
                        },
                    )
                if "adminUsers" in payload:
                    return httpx.Response(200, json={"data": {"adminUsers": {"__typename": "User"}}})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})
            return httpx.Response(404)

        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = httpx.MockTransport(handler)
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)
        inv = ApiInventory(
            target="https://api.example.in",
            endpoints=[
                ApiEndpoint(path="/api/items", method="GET", parameters=[ApiParameter(name="q", location="query")]),
                ApiEndpoint(path="/api/items", method="POST", request_body_fields={"name": "string"}),
            ],
        )
        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="tok"),
            assessment_mode=AssessmentMode.COMPREHENSIVE,
            api_inventory=inv,
        )
        fuzz_out = await probe_api_input_fuzzing("https://api.example.in", check_item, ctx)
        fuzz_rids = " ".join(f.rule_id for f in fuzz_out.findings)
        assert "crlf" in fuzz_rids
        assert "content_type" in fuzz_rids

        gql_out = await probe_api_graphql_deep("https://api.example.in", check_item, ctx)
        assert any("unauth_operation:adminUsers" in f.rule_id for f in gql_out.findings)

    async def test_websocket_comprehensive_burst_and_oversize_check(
        self, check_item: ChecklistItem
    ) -> None:
        async def ws_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                hdrs = {}
                for line in raw_req.decode("utf-8", errors="replace").split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                ws_key = hdrs.get("sec-websocket-key", "")
                accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
                writer.write(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                        f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()
                while True:
                    frame = await _read_ws_client_frame(reader)
                    if not frame or frame[0] == 0x8:
                        break
                    writer.write(_ws_server_frame("ack"))
                    await writer.drain()
            except (OSError, TimeoutError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        srv = await asyncio.start_server(ws_handler, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        ctx = ScanContext(
            primary_auth=AuthContext(),
            assessment_mode=AssessmentMode.COMPREHENSIVE,
            probe_endpoints=["/ws"],
        )
        async with srv:
            out = await probe_websocket_security(f"http://127.0.0.1:{port}", check_item, ctx)
        assert any("no_msg_limits" in f.rule_id for f in out.findings)

    async def test_manual_assist_user_cli_and_scheduler_webhook(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        webhook_received: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/webhook":
                import json

                webhook_received.append(json.loads(request.content.decode()))
                return httpx.Response(200)
            if request.url.path == "/api/test":
                return httpx.Response(200, json={"pan": "ABCDE1234F"})
            return httpx.Response(404)

        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = httpx.MockTransport(handler)
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)
        monkeypatch.setattr("tirweb.platform.scheduler.httpx.AsyncClient", MockClient)

        res_manual = await execute_manual_assist(
            target="https://api.example.in",
            endpoint="/api/test",
            method="GET",
            auth_ctx=AuthContext(bearer_token="secret_tok_999"),
        )
        assert res_manual["status_code"] == 200
        assert "secret_tok_999" not in res_manual["request_evidence"]
        assert res_manual["signals"]

        # Test user CLI & /api/manual-test endpoint
        db_path = tmp_path / "p4.db"
        cli_user = runner.invoke(
            app,
            ["user", "--db", str(db_path), "--add", "alice", "--role", "analyst", "--token", "tok_alice"],
        )
        assert cli_user.exit_code == 0

        db = TIRwebDatabase(db_path)
        try:
            srv = TirwebPlatformServer(db, host="127.0.0.1", port=0)
            st, _, _ = await srv.dispatch_request(
                "POST",
                "/api/manual-test",
                {"authorization": "Bearer tok_alice"},
                b'{"target":"https://api.example.in","endpoint":"/api/test","method":"GET"}',
            )
            assert st == 200

            db.upsert_schedule(
                name="prod_hook_test",
                target="https://prod.example.in",
                checklist="rules/tirweb_api_v1.yaml",
                environment="production",
                confirm_authorized=False,
                notify_webhook="https://hooks.example.in/webhook",
            )
            await run_due_schedules(db)
            assert len(webhook_received) == 1
            assert webhook_received[0]["status"] == "BLOCKED_PROD_GUARD"
        finally:
            db.close()
