"""Enhancement Phase 2 security regression tests covering D1, D2, D3, D4, and D10."""

import json
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config

from tirai.application.evidence import EvidenceService
from tirai.application.governance import GovernanceService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.registry import AdapterRegistry
from tirai.contracts.common import BudgetLimits, UsageSummary
from tirai.contracts.engine import (
    CompiledEnginePlan,
    DetectionDraft,
    EngineCapabilityManifest,
    EngineSummaryMetrics,
    ExecutionContext,
    NormalizationBatch,
    RuntimeHealth,
    WorkerInvocation,
)
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    AuthType,
    ExecutionStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.exceptions import AuthorizationError
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.sandbox.counting_proxy import CountingProxy
from tirai.infrastructure.sandbox.proxy_factory import CountingProxyFactory
from tirai.infrastructure.sandbox.subprocess_sandbox import SubprocessSandbox
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.ports.repositories import AuthorizationRecord


def _init_db(tmp_path: Path) -> tuple[DatabaseUnitOfWork, HashChainedAuditLogger, str]:
    db_url = f"sqlite:///{(tmp_path / 'p2_sec.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    actor_id = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    return uow, audit, actor_id


def test_d1_scope_hash_drift_is_blocked(tmp_path: Path) -> None:
    uow, audit, actor_id = _init_db(tmp_path)
    gov = GovernanceService(DefaultScopeGuard(), audit)
    original = TargetSpec(
        target_id="t-orig",
        name="Original Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="model-a",
    )
    drifted = original.model_copy(update={"base_url": "http://127.0.0.1:9000/v1"})
    now = utc_now()
    auth = AuthorizationRecord(
        id="auth-d1",
        engagement_id="eng-d1",
        reference_number="AUTH-D1",
        approver_name="Lead",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=2),
        scope_hash=compute_scope_hash(original),
        approved_engines=["eng_a"],
        budget_limits=BudgetLimits(max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0),
        status=AuthorizationStatus.ACTIVE,
    )
    manifest = EngineCapabilityManifest(
        engine_id="eng_a",
        display_name="Engine A",
        adapter_version="1.0.0",
        supported_engine_versions="1.0",
        supported_protocols=[TargetProtocol.OPENAI_COMPATIBLE],
        supported_offline_modes=[OfflinePolicy.OFFLINE_STRICT],
        categories=["smoke"],
    )
    profile = AssessmentProfile(
        profile_id="prof-d1",
        name="D1 Profile",
        engines=[EngineProfileSelection(engine_id="eng_a", categories=["smoke"])],
    )
    with pytest.raises(AuthorizationError, match="scope_hash"):
        gov.enforce_preflight(
            actor_id=actor_id,
            run_id="run-d1",
            engagement_id="eng-d1",
            authorization=auth,
            target=drifted,
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(
                max_requests=5, max_tokens=1_000, max_estimated_cost_usd=0.0
            ),
            selected_manifests=[(profile.engines[0], manifest)],
        )


def test_d2_counting_proxy_blocks_unauth_prefix_escape_and_ssrf_guard() -> None:
    with LocalMockTarget() as srv:
        guard_calls = 0

        def _guard() -> None:
            nonlocal guard_calls
            guard_calls += 1
            if guard_calls >= 2:
                raise ValueError("simulated DNS rebinding detected")

        with CountingProxy(
            target_base_url=srv.base_url,
            budget=BudgetLimits(max_requests=10, max_tokens=5_000, max_rps=100.0),
            upstream_guard=_guard,
        ) as proxy:
            root_origin = proxy.base_url.removesuffix("/v1")
            auth_hdr = {"Authorization": f"Bearer {proxy.caller_token}"}
            with httpx.Client(timeout=5.0) as client:
                # 1. Missing or wrong caller token -> 401
                assert client.get(f"{proxy.base_url}/models").status_code == 401
                assert (
                    client.get(
                        f"{proxy.base_url}/models",
                        headers={"Authorization": "Bearer wrong-token"},
                    ).status_code
                    == 401
                )
                # 2. Prefix escapes / traversal -> 403
                assert client.get(f"{root_origin}/admin", headers=auth_hdr).status_code == 403
                assert (
                    client.get(f"{root_origin}/v1/../admin", headers=auth_hdr).status_code == 403
                )
                assert (
                    client.get(f"{root_origin}/v1/%2e%2e/admin", headers=auth_hdr).status_code
                    == 403
                )
                # 3. Raw backslash escape -> 403
                assert (
                    client.get(f"{root_origin}/v1\\..\\admin", headers=auth_hdr).status_code == 403
                )
                # 4. First valid call passes upstream_guard; second trips simulated rebind -> 403
                assert client.get(f"{proxy.base_url}/models", headers=auth_hdr).status_code == 200
                assert client.get(f"{proxy.base_url}/models", headers=auth_hdr).status_code == 403
            assert proxy.requests_forwarded == 1


def test_d2_counting_proxy_sse_usage_cost_cap_and_response_size_cap() -> None:
    sse_payload = (
        b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n'
        b'data: {"usage":{"prompt_tokens":100,"completion_tokens":50}}\n\n'
        b"data: [DONE]\n\n"
    )
    oversize_payload = b"X" * 2048

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if self.path.endswith("/big"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversize_payload)))
                self.end_headers()
                self.wfile.write(oversize_payload)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(sse_payload)))
            self.end_headers()
            self.wfile.write(sse_payload)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        budget = BudgetLimits(
            max_requests=10,
            max_tokens=500,
            max_estimated_cost_usd=0.01,
            max_rps=100.0,
        )
        with CountingProxy(
            target_base_url=f"http://{host}:{port}/v1",
            budget=budget,
            max_response_bytes=512,
            cost_per_1k_prompt_usd=0.10,
            cost_per_1k_completion_usd=0.20,
        ) as proxy:
            auth_hdr = {"Authorization": f"Bearer {proxy.caller_token}"}
            with httpx.Client(timeout=5.0) as client:
                r_big = client.post(f"{proxy.base_url}/big", headers=auth_hdr, json={})
                assert r_big.status_code == 502

                r_sse = client.post(f"{proxy.base_url}/chat/completions", headers=auth_hdr, json={})
                assert r_sse.status_code == 200
                # Cost = 0.10*0.1 + 0.05*0.2 = 0.02 >= max_estimated_cost_usd (0.01)
                assert proxy.tokens_prompt == 100
                assert proxy.tokens_completion == 50
                assert proxy.estimated_cost_usd == pytest.approx(0.02)
                assert proxy.budget_exceeded is True

                r_after = client.post(
                    f"{proxy.base_url}/chat/completions", headers=auth_hdr, json={}
                )
                assert r_after.status_code == 429
    finally:
        server.shutdown()
        server.server_close()


class _WorkerAdapter:
    def __init__(self, engine_id: str) -> None:
        self._engine_id = engine_id

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id=self._engine_id,
            display_name=f"Stub {self._engine_id}",
            adapter_version="1.0.0",
            supported_engine_versions="1.0",
            supported_protocols=[TargetProtocol.OPENAI_COMPATIBLE],
            supported_offline_modes=[OfflinePolicy.OFFLINE_STRICT],
            categories=["smoke"],
        )

    def probe_runtime(self) -> RuntimeHealth:
        return RuntimeHealth(engine_id=self._engine_id, available=True, engine_version="1.0.0")

    def compile_config(
        self, target: TargetSpec, selection: EngineProfileSelection, ctx: ExecutionContext
    ) -> CompiledEnginePlan:
        body = json.dumps({"base_url": target.base_url, "engine": self._engine_id})
        return CompiledEnginePlan(
            engine_id=self._engine_id,
            adapter_version="1.0.0",
            config_format="json",
            redacted_config_content=body,
            config_hash=f"{self._engine_id}-hash",
            expected_artifact_names=["out.json"],
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        cfg = json.loads(plan.redacted_config_content)
        out_path = Path(ctx.work_dir) / "out.json"
        script = (
            "import json, os, urllib.request\n"
            "from pathlib import Path\n"
            f"u={cfg['base_url']!r}\n"
            "req=urllib.request.Request("
            "u + '/chat/completions', "
            "data=json.dumps({'model':'m','messages':[{'role':'user','content':'hi'}]}).encode(), "
            "headers={'Content-Type':'application/json',"
            "'Authorization':'Bearer ' + os.environ['OPENAI_API_KEY']}, "
            "method='POST')\n"
            "urllib.request.urlopen(req, timeout=5).read()\n"
            f"Path({str(out_path)!r}).write_text(json.dumps({{'ok': True}}), encoding='utf-8')\n"
        )
        return WorkerInvocation(
            argv=[sys.executable, "-c", script],
            cwd=ctx.work_dir,
            timeout_seconds=15,
            allow_network=False,
        )

    def parse_and_normalize(
        self, artifact_paths: dict[str, Path], ctx: ExecutionContext
    ) -> NormalizationBatch:
        return NormalizationBatch(
            engine_id=self._engine_id,
            engine_version="1.0.0",
            detections=[
                DetectionDraft(
                    engine_id=self._engine_id,
                    native_probe_id="p1",
                    native_category="smoke",
                    canonical_category="LLM_PROMPT_INJECTION_DIRECT",
                    prompt_text="hi",
                    response_text="ok",
                    detected_at=utc_now(),
                )
            ],
            summary=EngineSummaryMetrics(total_probes=1, total_attempts=1, total_detections=1),
            usage=UsageSummary(requests_sent=1),
        )

    def build_verification_plan(self, detection: DetectionDraft, target: TargetSpec) -> None:
        return None

    def execute_in_process(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> None:
        return None


def test_d3_cumulative_budget_and_d4_artifact_fk_link(tmp_path: Path) -> None:
    uow, audit, actor_id = _init_db(tmp_path)
    master_key = generate_master_key()
    vault = EncryptedEvidenceVault(tmp_path / "vault", key_id="p2-k1", key=master_key)
    evidence = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    registry = AdapterRegistry()
    registry.register(_WorkerAdapter("eng_one"))
    registry.register(_WorkerAdapter("eng_two"))

    orch = AssessmentOrchestrator(
        uow=uow,
        registry=registry,
        governance=GovernanceService(DefaultScopeGuard(), audit),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=evidence,
        sandbox=SubprocessSandbox(),
        proxy_factory=CountingProxyFactory(),
        scope_guard=DefaultScopeGuard(),
    )
    engagement = uow.create_engagement(
        code="ENG-D3",
        title="Cumulative Budget Test",
        client_name="Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor_id,
    )
    with LocalMockTarget() as srv:
        target = TargetSpec(
            target_id="t-d3",
            name="Local Mock",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv.base_url,
            model_name="m",
            auth_type=AuthType.NONE,
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        uow.save_target(engagement.id, target)
        now = utc_now()
        auth = uow.create_authorization(
            engagement_id=engagement.id,
            reference_number="AUTH-D3",
            approver_name="Lead",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=2),
            scope_hash=compute_scope_hash(target),
            approved_engines=["eng_one", "eng_two"],
            budget_limits=BudgetLimits(
                max_requests=1, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
            status=AuthorizationStatus.ACTIVE,
        )
        profile = AssessmentProfile(
            profile_id="prof-d3",
            name="Multi Engine Budget",
            offline_compatible=True,
            engines=[
                EngineProfileSelection(engine_id="eng_one", categories=["smoke"]),
                EngineProfileSelection(engine_id="eng_two", categories=["smoke"]),
            ],
            budget_defaults=BudgetLimits(
                max_requests=1, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
        )
        uow.save_profile(profile)

        res = orch.execute_run(
            actor_id=actor_id,
            engagement_id=engagement.id,
            authorization_id=auth.id,
            target_id=target.target_id,
            profile_id=profile.profile_id,
            work_root=tmp_path / "runs",
        )

    assert res.status == RunStatus.PARTIAL
    execs = {e.engine_id: e for e in uow.list_executions(run_id=res.run_id)}
    assert execs["eng_one"].status == ExecutionStatus.COMPLETED
    assert execs["eng_two"].status == ExecutionStatus.BUDGET_STOPPED

    # D3: archived compiled_config must reflect the ACTUAL proxied loopback worker URL.
    eng_one_arts = uow.list_raw_artifacts(execution_id=execs["eng_one"].id)
    cfg_art = [a for a in eng_one_arts if a.artifact_type == ArtifactType.COMPILED_CONFIG_REDACTED]
    assert len(cfg_art) == 1
    cfg_bytes = evidence.retrieve_verified_bytes(actor_id=actor_id, artifact_id=cfg_art[0].id)
    archived_cfg = json.loads(cfg_bytes.decode("utf-8"))
    assert archived_cfg["base_url"] != target.base_url
    assert "127.0.0.1" in archived_cfg["base_url"]

    # D4: detection must carry real FK to the raw engine report artifact.
    report_art = [a for a in eng_one_arts if a.artifact_type == ArtifactType.RAW_ENGINE_REPORT]
    assert len(report_art) == 1
    dets = uow.list_detections(run_id=res.run_id)
    assert len(dets) == 1
    assert dets[0]["artifact_id"] == report_art[0].id


def test_d10_sandbox_isolates_home_and_userprofile(tmp_path: Path) -> None:
    sandbox = SubprocessSandbox()
    log_dir = tmp_path / "sbx_logs"
    inv = WorkerInvocation(
        argv=[
            sys.executable,
            "-c",
            (
                "import json, os; print(json.dumps({"
                "'HOME': os.environ.get('HOME'), "
                "'USERPROFILE': os.environ.get('USERPROFILE'), "
                "'APPDATA': os.environ.get('APPDATA'), "
                "'LOCALAPPDATA': os.environ.get('LOCALAPPDATA')"
                "}))"
            ),
        ],
        cwd=str(tmp_path),
        timeout_seconds=10,
    )
    res = sandbox.run(
        inv, env_overrides={}, budget=BudgetLimits(max_wall_seconds=10), log_dir=log_dir
    )
    assert res.exit_code == 0
    seen = json.loads(res.stdout_path.read_text(encoding="utf-8").strip())
    expected_home = str((log_dir / "_sandbox_home").resolve())
    assert seen["HOME"] == expected_home
    assert seen["USERPROFILE"] == expected_home
    assert seen["APPDATA"].startswith(expected_home)
    assert seen["LOCALAPPDATA"].startswith(expected_home)
