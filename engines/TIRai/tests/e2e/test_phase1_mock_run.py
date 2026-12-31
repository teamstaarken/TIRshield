"""Phase 1 end-to-end test: governed mock run, secret redaction, audit chain, and CLI."""

import json
from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from typer.testing import CliRunner

from tirai.adapters.mock_reference.adapter import MockReferenceAdapter
from tirai.application.governance import GovernanceService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.registry import AdapterRegistry
from tirai.cli.app import app
from tirai.contracts.common import BudgetLimits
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


def test_phase1_orchestrator_end_to_end_and_redaction(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'e2e.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    registry = AdapterRegistry()
    registry.register(MockReferenceAdapter())
    orchestrator = AssessmentOrchestrator(
        uow=uow,
        registry=registry,
        governance=GovernanceService(DefaultScopeGuard(), audit),
        redactor=redactor,
        audit_logger=audit,
    )

    actor_id = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    engagement = uow.create_engagement(
        code="ENG-TEST-1",
        title="Test Engagement",
        client_name="Internal Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor_id,
    )
    target = TargetSpec(
        target_id="target-1",
        name="Local Lab Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:11434/v1",
        model_name="placeholder",
        scope_rules=[
            ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
        ],
    )
    uow.save_target(engagement.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        engagement_id=engagement.id,
        reference_number="AUTH-E2E-1",
        approver_name="Lab Lead",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=4),
        scope_hash=compute_scope_hash(target),
        approved_engines=["mock_reference"],
        budget_limits=BudgetLimits(max_requests=50, max_tokens=20_000, max_estimated_cost_usd=0.0),
        status=AuthorizationStatus.ACTIVE,
    )
    profile = AssessmentProfile(
        profile_id="prof-1",
        name="Smoke Profile",
        offline_compatible=True,
        engines=[EngineProfileSelection(engine_id="mock_reference")],
        budget_defaults=BudgetLimits(max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0),
    )
    uow.save_profile(profile)

    result = orchestrator.execute_run(
        actor_id=actor_id,
        engagement_id=engagement.id,
        authorization_id=auth.id,
        target_id=target.target_id,
        profile_id=profile.profile_id,
        work_root=tmp_path / "runs",
    )
    assert result.status == RunStatus.COMPLETED
    assert len(result.execution_ids) == 1
    assert len(result.detection_ids) == 2

    detections = uow.list_detections(run_id=result.run_id)
    assert len(detections) == 2
    serialized = json.dumps(detections)
    assert "sk-FAKE00000000000000000000" not in serialized
    assert "[REDACTED:OPENAI_KEY]" in serialized

    ok, count, detail = audit.verify_chain()
    assert ok is True
    assert count == 2
    assert detail is None


def test_cli_demo_run_and_verify_audit(tmp_path: Path) -> None:
    runner = CliRunner()
    db_url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"
    work_dir = tmp_path / "cli_runs"

    res_demo = runner.invoke(
        app, ["demo-run", "--db-url", db_url, "--work-dir", str(work_dir)]
    )
    assert res_demo.exit_code == 0, res_demo.output
    assert '"status": "completed"' in res_demo.output
    assert '"audit_chain_valid": true' in res_demo.output

    res_audit = runner.invoke(app, ["verify-audit", "--db-url", db_url])
    assert res_audit.exit_code == 0, res_audit.output
    assert "verified" in res_audit.output
