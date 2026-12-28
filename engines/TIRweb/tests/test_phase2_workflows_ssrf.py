import asyncio
import json
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest
import yaml

from tirweb.core.safety import AuditLogger, EngagementMetadata, SafetyGuard
from tirweb.engines.ssrf import probe_ssrf_oob
from tirweb.engines.workflow import WorkflowDefinition, execute_workflow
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
from tirweb.probes import ScanContext


@pytest.fixture
def engine_check() -> ChecklistItem:
    return ChecklistItem(
        id="API-LOG-001",
        title="Business Logic & SSRF Fixture",
        category="Business Logic",
        severity=Severity.CRITICAL,
        execution_mode=ExecutionMode.HYBRID,
        protocol="rest",
        tool_binding=["api_business_logic"],
        profiles=[AppProfile.CORE],
        test_procedures=["Automated workflow and SSRF checks."],
        compliance=ComplianceMapping.model_validate(
            {"india": ["RBI Digital Payment Security Controls"], "global": ["OWASP API Top 10: API6:2023"]}
        ),
    )


class TestBusinessLogicWorkflows:
    def test_sector_workflow_templates_validate(self) -> None:
        wf_dir = Path("rules/workflows")
        templates = sorted(wf_dir.glob("*.yaml"))
        assert len(templates) == 7
        for tpl in templates:
            wf = WorkflowDefinition.from_file(tpl)
            assert wf.steps

    async def test_workflow_detects_bypass_unauth_approval_tamper_and_replay(
        self, engine_check: ChecklistItem, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        reset_called = False

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal reset_called
            path = request.url.path
            if path == "/api/v1/transfers":
                return httpx.Response(201, json={"id": "TX-777"})
            if path.endswith("/approve"):
                # Vulnerable: accepts uninitiated IDs AND user-role approval AND replays
                return httpx.Response(200, json={"approved": True})
            if path == "/api/v1/test/reset":
                reset_called = True
                return httpx.Response(200, json={"reset": True})
            return httpx.Response(404)

        transport = httpx.MockTransport(handler)
        orig = httpx.AsyncClient

        class MockClient(orig):
            def __init__(self, *args, **kwargs):
                kwargs["transport"] = transport
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("tirweb.probes.httpx.AsyncClient", MockClient)

        wf = WorkflowDefinition.from_file(Path("rules/workflows/banking_transfer.yaml"))
        ctx = ScanContext(
            primary_auth=AuthContext(bearer_token="manager_tok"),
            secondary_auth=AuthContext(bearer_token="user_tok"),
        )
        findings, _ = await execute_workflow("https://bank.example.in", wf, engine_check, ctx)

        rids = " ".join(f.rule_id for f in findings)
        assert "workflow_bypass" in rids
        assert "unauth_approval" in rids
        assert "tamper" in rids
        assert "replay" in rids
        assert reset_called is True


class TestControlledOOBSSRF:
    async def test_ssrf_oob_confirms_real_local_callback(self, engine_check: ChecklistItem) -> None:
        # Spin up a real local HTTP server that fetches the ?webhook= URL on the server side
        async def target_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
                first = raw.decode("utf-8", errors="replace").splitlines()[0]
                req_target = first.split(" ")[1]
                parsed = urlparse(req_target)
                cb_url = ""
                for part in parsed.query.split("&"):
                    if part.startswith("webhook="):
                        from urllib.parse import unquote

                        cb_url = unquote(part.split("=", 1)[1])
                if cb_url:
                    async with httpx.AsyncClient(timeout=2.0) as client:
                        await client.get(cb_url)
                body = b'{"fetched":true}'
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
                await writer.drain()
            except (OSError, TimeoutError, asyncio.IncompleteReadError, httpx.HTTPError):
                pass
            finally:
                writer.close()

        target_srv = await asyncio.start_server(target_handler, "127.0.0.1", 0)
        port = target_srv.sockets[0].getsockname()[1]

        inv = ApiInventory(
            target=f"http://127.0.0.1:{port}",
            endpoints=[
                ApiEndpoint(
                    path="/api/fetch",
                    method="GET",
                    parameters=[ApiParameter(name="webhook", location="query")],
                )
            ],
        )
        ctx = ScanContext(primary_auth=AuthContext(), api_inventory=inv)

        async with target_srv:
            outcome = await probe_ssrf_oob(f"http://127.0.0.1:{port}", engine_check, ctx)

        assert outcome.conclusive is True
        assert len(outcome.findings) == 1
        assert outcome.findings[0].confidence == "CONFIRMED"
        assert outcome.findings[0].cwe == "CWE-918"


class TestSafetyGuardAndAuditLog:
    async def test_production_safety_downgrade_emergency_stop_and_redaction(
        self, tmp_path: Path
    ) -> None:
        audit_path = tmp_path / "audit.jsonl"
        logger = AuditLogger(log_path=audit_path)
        guard = SafetyGuard(
            engagement=EngagementMetadata(
                engagement_id="ENG-2026-09",
                authorized_operator="Lead Analyst",
                environment="production",
                authorization_confirmed=False,
                target="https://prod.example.in",
            ),
            audit_logger=logger,
        )
        mode, warning = guard.enforce_mode_policy(AssessmentMode.COMPREHENSIVE)
        assert mode == AssessmentMode.SAFE_ACTIVE
        assert warning is not None

        guard.audit.record("test_token", target="https://prod.example.in?token=SecretABC123")
        guard.trigger_emergency_stop("manual halt")

        ctx = ScanContext(primary_auth=AuthContext(), safety_guard=guard)
        req = httpx.Request("GET", "https://prod.example.in/api")
        with pytest.raises(RuntimeError, match="Emergency stop active"):
            await ctx.track_request(req)

        lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines()]
        events = [ln["event"] for ln in lines]
        assert "production_safety_downgrade" in events
        assert "emergency_stop" in events
        assert "SecretABC123" not in audit_path.read_text(encoding="utf-8")

    def test_workflow_yaml_roundtrip(self, tmp_path: Path) -> None:
        wf_path = tmp_path / "custom.yaml"
        wf_path.write_text(
            yaml.safe_dump({"name": "Custom", "steps": [{"id": "s1", "name": "Step 1", "path": "/ok"}]}),
            encoding="utf-8",
        )
        wf = WorkflowDefinition.from_file(wf_path)
        assert wf.name == "Custom"
