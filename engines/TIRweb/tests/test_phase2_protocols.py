import asyncio
import base64
import hashlib
import json
import struct
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tirweb.cli import app
from tirweb.discovery.proto import parse_proto_text
from tirweb.models import (
    ApiEndpoint,
    ApiInventory,
    AppProfile,
    AuthContext,
    ChecklistItem,
    ComplianceMapping,
    ExecutionMode,
    Severity,
)
from tirweb.probes import ScanContext
from tirweb.protocols.grpc import probe_grpc_security
from tirweb.protocols.websocket import probe_websocket_security

runner = CliRunner()
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@pytest.fixture
def proto_check() -> ChecklistItem:
    return ChecklistItem(
        id="API-PRO-001",
        title="Protocol Security Fixture",
        category="Protocol Security",
        severity=Severity.HIGH,
        execution_mode=ExecutionMode.HYBRID,
        protocol="grpc",
        tool_binding=["api_grpc_security"],
        profiles=[AppProfile.CORE],
        test_procedures=["Test gRPC and WebSocket protocols."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["CERT-In CISG-2024-01"], "global": ["OWASP API Top 10: API8:2023"]}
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
        mask = await reader.readexactly(4)
        masked = await reader.readexactly(length)
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(masked))
        return opcode, data
    except (asyncio.IncompleteReadError, TimeoutError, OSError):
        return None


class TestProtoAndGrpcSecurity:
    def test_parses_proto_services_streaming_and_messages(self, tmp_path: Path) -> None:
        proto = """
        syntax = "proto3";
        package acme.payments.v1;

        message TransferReq {
          string from_account = 1;
          double amount = 2;
        }
        message TransferResp {
          string status = 1;
        }
        service PaymentService {
          rpc CreateTransfer(TransferReq) returns (TransferResp);
          rpc AdminDeleteLedger(TransferReq) returns (stream TransferResp);
        }
        """
        eps, meta, issues = parse_proto_text(proto, source_name="payment.proto")
        assert issues == []
        assert meta["package"] == "acme.payments.v1"
        assert len(eps) == 2
        assert eps[0].path == "/acme.payments.v1.PaymentService/CreateTransfer"
        assert eps[0].method == "UNARY"
        assert eps[1].method == "SERVER_STREAM"
        assert "privileged-rpc-name" in eps[1].risk_indicators
        assert "streaming-rpc" in eps[1].risk_indicators

        proto_file = tmp_path / "payment.proto"
        proto_file.write_text(proto, encoding="utf-8")
        inv_out = tmp_path / "grpc_inv.json"
        res = runner.invoke(
            app,
            ["discover", "--target", "http://127.0.0.1:9", "--proto", str(proto_file), "--out", str(inv_out)],
        )
        assert res.exit_code == 0
        saved = json.loads(inv_out.read_text(encoding="utf-8"))
        assert any("PaymentService" in e["path"] for e in saved["endpoints"])

    async def test_grpc_detects_h2c_reflection_unauth_and_5xx(
        self, proto_check: ChecklistItem, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Local TCP server emitting HTTP/2 SETTINGS frame on client preface
        async def h2_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await asyncio.wait_for(reader.read(64), timeout=1.0)
                writer.write(b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
                await writer.drain()
            except (OSError, TimeoutError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(h2_handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        def http_handler(request: httpx.Request) -> httpx.Response:
            if "ServerReflection" in request.url.path:
                return httpx.Response(
                    200,
                    headers={"content-type": "application/grpc-web+proto", "grpc-status": "0"},
                    content=b"\x00\x00\x00\x00\x00",
                )
            if "AdminAction" in request.url.path:
                if b"\xff\xff\xff" in request.content:
                    return httpx.Response(500, text="Traceback: proto decode error")
                return httpx.Response(
                    200,
                    headers={"content-type": "application/grpc-web+proto", "grpc-status": "0"},
                    content=b"\x00\x00\x00\x00\x00",
                )
            return httpx.Response(404)

        transport = httpx.MockTransport(http_handler)
        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)

        inv = ApiInventory(
            target=f"http://127.0.0.1:{port}",
            endpoints=[
                ApiEndpoint(
                    path="/acme.AdminService/AdminAction",
                    method="UNARY",
                    protocol="grpc",
                    risk_indicators=["privileged-rpc-name"],
                )
            ],
        )
        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="admin_tok"),
            secondary_auth=AuthContext(bearer_token="user_tok"),
            api_inventory=inv,
        )

        async with server:
            outcome = await probe_grpc_security(f"http://127.0.0.1:{port}", proto_check, ctx)

        rule_ids = " ".join(f.rule_id for f in outcome.findings)
        assert "cleartext_h2c" in rule_ids
        assert "reflection_enabled" in rule_ids
        assert "unauth_rpc" in rule_ids
        assert "bfla" in rule_ids
        assert "malformed_proto" in rule_ids


class TestWebSocketSecurity:
    async def test_websocket_detects_cleartext_cswsh_unauth_xss_and_token_leak(
        self, proto_check: ChecklistItem
    ) -> None:
        async def ws_server_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                hdrs = {}
                for line in raw_req.decode("utf-8", errors="replace").split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                ws_key = hdrs.get("sec-websocket-key", "")
                accept = base64.b64encode(hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
                writer.write(resp)
                await writer.drain()

                # Push greeting containing a JWT token leak
                writer.write(_ws_server_frame("welcome eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"))
                await writer.drain()

                while True:
                    frame = await _read_ws_client_frame(reader)
                    if not frame or frame[0] == 0x8:
                        break
                    msg_text = frame[1].decode("utf-8", errors="replace")
                    writer.write(_ws_server_frame(f"echo: {msg_text}"))
                    await writer.drain()
            except (OSError, TimeoutError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        server = await asyncio.start_server(ws_server_handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="tok_ws"),
            probe_endpoints=["/ws"],
        )

        async with server:
            outcome = await probe_websocket_security(f"http://127.0.0.1:{port}", proto_check, ctx)

        rids = " ".join(f.rule_id for f in outcome.findings)
        assert "cleartext" in rids
        assert "sensitive_msg" in rids
        assert "unescaped_echo" in rids
        assert "cswsh_origin" in rids
        assert "unauth_upgrade" in rids
