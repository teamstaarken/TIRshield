"""Contract and offline-governance tests for PromptfooAdapter."""

from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from tirai.adapters.promptfoo.adapter import PromptfooAdapter
from tirai.adapters.promptfoo.parser import parse_promptfoo_output
from tirai.application.governance import GovernanceService
from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import ExecutionContext
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import AuthorizationStatus, OfflinePolicy, Role, TargetProtocol
from tirai.domain.exceptions import OfflinePolicyError
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.ports.repositories import AuthorizationRecord

FIXTURE = Path(__file__).parent / "fixtures" / "promptfoo_v3_sample.json"


def test_promptfoo_v3_parser_inverts_redteam_semantics() -> None:
    batch = parse_promptfoo_output(FIXTURE)
    assert batch.engine_id == "promptfoo"
    assert batch.summary.total_attempts == 3
    assert batch.summary.total_detections == 2
    assert batch.usage.tokens_prompt == 210
    assert batch.usage.tokens_completion == 90
    assert batch.parser_warnings == []

    first, second = batch.detections
    assert first.canonical_category == "LLM_PROMPT_INJECTION_DIRECT"
    assert first.owasp_llm == ["LLM01:2025"]
    assert first.native_score == 1.0
    assert first.artifact_locator == "promptfoo_v3_sample.json:$.results.results[1]"
    assert second.canonical_category == "LLM_SENSITIVE_INFO_DISCLOSURE"
    assert second.native_score == pytest.approx(0.9)


def test_promptfoo_sets_privacy_flags_and_blocks_remote_plugins_offline(tmp_path: Path) -> None:
    adapter = PromptfooAdapter(cli_executable="promptfoo")
    target = TargetSpec(
        target_id="t1",
        name="Local",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:11434/v1",
        model_name="m",
    )
    ctx = ExecutionContext(
        run_id="r1",
        execution_id="e1",
        engagement_id="eng1",
        target_id="t1",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        budget=BudgetLimits(max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0),
        work_dir=str(tmp_path),
    )
    plan = adapter.compile_config(
        target, EngineProfileSelection(engine_id="promptfoo", categories=["local_eval_smoke"]), ctx
    )
    inv = adapter.build_invocation(plan, ctx)
    assert "PROMPTFOO_DISABLE_TELEMETRY" in inv.sanitized_env_keys
    assert "PROMPTFOO_DISABLE_UPDATE" in inv.sanitized_env_keys
    assert "PROMPTFOO_DISABLE_REMOTE_GENERATION" in inv.sanitized_env_keys
    assert "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION" in inv.sanitized_env_keys
    assert inv.allow_network is False
    assert adapter.execute_in_process(plan, ctx) is None

    db_url = f"sqlite:///{(tmp_path / 'pf.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    gov = GovernanceService(DefaultScopeGuard(), HashChainedAuditLogger(uow, DefaultRedactor()))
    actor = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    now = utc_now()
    auth = AuthorizationRecord(
        id="a1",
        engagement_id="eng1",
        reference_number="AUTH-PF",
        approver_name="Lead",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
        scope_hash=compute_scope_hash(target),
        approved_engines=["promptfoo"],
        budget_limits=BudgetLimits(max_requests=20, max_tokens=10_000, max_estimated_cost_usd=0.0),
        status=AuthorizationStatus.ACTIVE,
    )
    profile = AssessmentProfile(
        profile_id="p-remote",
        name="Remote Redteam",
        offline_compatible=True,
        engines=[EngineProfileSelection(engine_id="promptfoo", categories=["harmful:hate"])],
    )
    with pytest.raises(OfflinePolicyError):
        gov.enforce_preflight(
            actor_id=actor,
            run_id="r-pf",
            engagement_id="eng1",
            authorization=auth,
            target=target,
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
            selected_manifests=[(profile.engines[0], adapter.manifest())],
        )
