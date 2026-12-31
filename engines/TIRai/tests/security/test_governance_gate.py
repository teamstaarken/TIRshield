"""Negative tests for the fail-closed GovernanceService pre-flight gate."""

from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from tirai.application.governance import GovernanceService
from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import EngineCapabilityManifest
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    OfflinePolicy,
    Role,
    TargetProtocol,
)
from tirai.domain.exceptions import (
    AuthorizationError,
    BudgetExceededError,
    OfflinePolicyError,
)
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.ports.repositories import AuthorizationRecord


def _setup(tmp_path: Path) -> tuple[GovernanceService, HashChainedAuditLogger, str]:
    db_url = f"sqlite:///{(tmp_path / 'gov.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    gov = GovernanceService(DefaultScopeGuard(), audit)
    actor_id = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    return gov, audit, actor_id


def _manifest(*, remote_only: list[str] | None = None) -> EngineCapabilityManifest:
    return EngineCapabilityManifest(
        engine_id="test_engine",
        display_name="Test Engine",
        adapter_version="1.0.0",
        supported_engine_versions="1.x",
        supported_protocols=[TargetProtocol.OPENAI_COMPATIBLE],
        supported_offline_modes=[OfflinePolicy.OFFLINE_STRICT, OfflinePolicy.APPROVED_EGRESS],
        categories=["local_cat", "cloud_cat"],
        remote_only_categories=remote_only or ["cloud_cat"],
    )


def _target() -> TargetSpec:
    return TargetSpec(
        target_id="t1",
        name="Loopback",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="m",
    )


def _auth(
    *,
    status: AuthorizationStatus = AuthorizationStatus.ACTIVE,
    delta_days: int = 1,
    engines: list[str] | None = None,
) -> AuthorizationRecord:
    now = utc_now()
    return AuthorizationRecord(
        id="auth-1",
        engagement_id="eng-1",
        reference_number="AUTH-001",
        approver_name="Lead",
        valid_from=now - timedelta(days=2),
        valid_until=now + timedelta(days=delta_days),
        scope_hash=compute_scope_hash(_target()),
        approved_engines=engines if engines is not None else ["test_engine"],
        budget_limits=BudgetLimits(max_requests=50, max_tokens=20_000, max_estimated_cost_usd=2.0),
        status=status,
    )


def test_expired_and_revoked_authorization_blocked(tmp_path: Path) -> None:
    gov, audit, actor = _setup(tmp_path)
    profile = AssessmentProfile(
        profile_id="p1",
        name="P1",
        engines=[EngineProfileSelection(engine_id="test_engine", categories=["local_cat"])],
    )
    sel = profile.engines[0]
    with pytest.raises(AuthorizationError):
        gov.enforce_preflight(
            actor_id=actor,
            run_id="r-exp",
            engagement_id="eng-1",
            authorization=_auth(delta_days=-1),
            target=_target(),
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
            selected_manifests=[(sel, _manifest())],
        )
    with pytest.raises(AuthorizationError):
        gov.enforce_preflight(
            actor_id=actor,
            run_id="r-rev",
            engagement_id="eng-1",
            authorization=_auth(status=AuthorizationStatus.REVOKED),
            target=_target(),
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
            selected_manifests=[(sel, _manifest())],
        )
    ok, count, _ = audit.verify_chain()
    assert ok is True
    assert count == 2


def test_unapproved_engine_and_budget_exceeded_blocked(tmp_path: Path) -> None:
    gov, _audit, actor = _setup(tmp_path)
    profile = AssessmentProfile(
        profile_id="p1",
        name="P1",
        engines=[EngineProfileSelection(engine_id="test_engine", categories=["local_cat"])],
    )
    sel = profile.engines[0]
    with pytest.raises(AuthorizationError):
        gov.enforce_preflight(
            actor_id=actor,
            run_id="r-eng",
            engagement_id="eng-1",
            authorization=_auth(engines=["other_engine"]),
            target=_target(),
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
            selected_manifests=[(sel, _manifest())],
        )
    with pytest.raises(BudgetExceededError):
        gov.enforce_preflight(
            actor_id=actor,
            run_id="r-bud",
            engagement_id="eng-1",
            authorization=_auth(),
            target=_target(),
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(max_requests=500),
            selected_manifests=[(sel, _manifest())],
        )


def test_remote_only_category_blocked_under_offline_strict(tmp_path: Path) -> None:
    gov, _audit, actor = _setup(tmp_path)
    profile = AssessmentProfile(
        profile_id="p1",
        name="P1",
        offline_compatible=True,
        engines=[EngineProfileSelection(engine_id="test_engine", categories=["cloud_cat"])],
    )
    sel = profile.engines[0]
    with pytest.raises(OfflinePolicyError):
        gov.enforce_preflight(
            actor_id=actor,
            run_id="r-off",
            engagement_id="eng-1",
            authorization=_auth(),
            target=_target(),
            profile=profile,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            requested_budget=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
            selected_manifests=[(sel, _manifest())],
        )
