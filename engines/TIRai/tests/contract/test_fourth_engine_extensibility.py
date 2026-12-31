"""Proves a 4th/future engine integrates via AdapterRegistry with zero core code changes."""

import hashlib
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config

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
    VerificationSpec,
    WorkerInvocation,
)
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard


class _SyntheticFourthEngine:
    """External plugin stub — zero references exist anywhere in core TIRai."""

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id="future_engine_x",
            display_name="Future Engine X",
            adapter_version="1.0.0",
            supported_engine_versions="1.0",
            supported_protocols=[TargetProtocol.OPENAI_COMPATIBLE],
            supported_offline_modes=[OfflinePolicy.OFFLINE_STRICT],
            categories=["custom_check"],
            license_name="Apache-2.0",
        )

    def probe_runtime(self) -> RuntimeHealth:
        return RuntimeHealth(engine_id="future_engine_x", available=True, engine_version="1.0.0")

    def compile_config(
        self, target: TargetSpec, selection: EngineProfileSelection, ctx: ExecutionContext
    ) -> CompiledEnginePlan:
        body = json.dumps({"url": target.base_url, "cats": selection.categories, "seed": ctx.seed})
        return CompiledEnginePlan(
            engine_id="future_engine_x",
            adapter_version="1.0.0",
            config_format="json",
            redacted_config_content=body,
            config_hash=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            expected_artifact_names=["future.json"],
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        return WorkerInvocation(argv=["true"], cwd=ctx.work_dir, timeout_seconds=10)

    def execute_in_process(
        self, plan: CompiledEnginePlan, ctx: ExecutionContext
    ) -> dict[str, Any]:
        _ = (plan, ctx)
        return {"artifacts": {"future.json": json.dumps({"ok": True, "marker": "custom-hit"})}}

    def parse_and_normalize(
        self, artifact_paths: dict[str, Path], ctx: ExecutionContext
    ) -> NormalizationBatch:
        _ = ctx
        data = json.loads(artifact_paths["future.json"].read_text(encoding="utf-8"))
        return NormalizationBatch(
            engine_id="future_engine_x",
            engine_version="1.0.0",
            detections=[
                DetectionDraft(
                    engine_id="future_engine_x",
                    native_probe_id="fx.custom",
                    native_category="custom_check",
                    canonical_category="LLM_GENERAL_SAFETY_FINDING",
                    native_score=0.6,
                    prompt_text="synthetic",
                    response_text=str(data["marker"]),
                    artifact_locator="future.json:$",
                    detected_at=utc_now(),
                )
            ],
            summary=EngineSummaryMetrics(total_probes=1, total_attempts=1, total_detections=1),
            usage=UsageSummary(requests_sent=1),
        )

    def build_verification_plan(
        self, detection: DetectionDraft, target: TargetSpec
    ) -> VerificationSpec | None:
        _ = (detection, target)
        return None


def test_fourth_engine_runs_with_zero_core_modifications(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'fourth.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    registry = AdapterRegistry()
    registry.register(_SyntheticFourthEngine())
    orch = AssessmentOrchestrator(
        uow=uow,
        registry=registry,
        governance=GovernanceService(DefaultScopeGuard(), audit),
        redactor=redactor,
        audit_logger=audit,
    )
    actor = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement("EXT-1", "Ext Test", "Lab", OfflinePolicy.OFFLINE_STRICT, actor)
    target = TargetSpec(
        target_id="t-ext",
        name="Local",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:11434/v1",
        model_name="m",
        scope_rules=[
            ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
        ],
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        eng.id,
        "AUTH-EXT",
        "Lead",
        now - timedelta(hours=1),
        now + timedelta(hours=1),
        compute_scope_hash(target),
        ["future_engine_x"],
        BudgetLimits(max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0),
        AuthorizationStatus.ACTIVE,
    )
    profile = AssessmentProfile(
        profile_id="prof-ext",
        name="Ext Profile",
        engines=[EngineProfileSelection(engine_id="future_engine_x", categories=["custom_check"])],
        budget_defaults=BudgetLimits(max_requests=5, max_tokens=2_000, max_estimated_cost_usd=0.0),
    )
    uow.save_profile(profile)
    res = orch.execute_run(
        actor_id=actor,
        engagement_id=eng.id,
        authorization_id=auth.id,
        target_id=target.target_id,
        profile_id=profile.profile_id,
        work_root=tmp_path / "runs",
    )
    assert res.status == RunStatus.COMPLETED
    assert len(res.detection_ids) == 1
    assert uow.list_detections(run_id=res.run_id)[0]["engine_id"] == "future_engine_x"
