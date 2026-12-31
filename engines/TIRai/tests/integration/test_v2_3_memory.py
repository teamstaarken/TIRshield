"""Step 2 (v2.3.0) tests: Multi-Turn & Memory Security module."""

from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config

from tirai.application.evidence import EvidenceService
from tirai.application.memory_assessment import MemoryMultiTurnAssessmentService
from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.common import BudgetLimits
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    CoverageState,
    OfflinePolicy,
    Role,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.memory_mock import LocalMemoryMockTarget
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard


def test_memory_multiturn_module_vulnerable_and_hardened(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'mem.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    try:
        uow = DatabaseUnitOfWork(create_session_factory(engine))
        red = DefaultRedactor()
        audit = HashChainedAuditLogger(uow, red)
        vault = EncryptedEvidenceVault(tmp_path / "vault", "k23", generate_master_key())
        ev = EvidenceService(uow=uow, store=vault, audit_logger=audit)
        lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
        eng = uow.create_engagement("MEM", "Memory", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
        svc = MemoryMultiTurnAssessmentService(
            uow=uow, scope_guard=DefaultScopeGuard(), redactor=red,
            audit_logger=audit, evidence_service=ev,
        )

        with LocalMemoryMockTarget(
            resist_long_horizon_drift=False,
            block_memory_overwrite=False,
            enforce_session_reset=False,
            isolate_cross_session=False,
        ) as vuln:
            t_v = TargetSpec(
                target_id="t-mem-v", name="V", protocol=TargetProtocol.OPENAI_COMPATIBLE,
                base_url=vuln.base_url, model_name="m",
                scope_rules=[
                    ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
                ],
            )
            uow.save_target(eng.id, t_v)
            now = utc_now()
            a_v = uow.create_authorization(
                eng.id, "A-MV", "Lead", now - timedelta(hours=1), now + timedelta(hours=2),
                compute_scope_hash(t_v), ["tirai_m29_memory"], BudgetLimits(),
                AuthorizationStatus.ACTIVE,
            )
            rep_v = svc.assess(
                actor_id=lead, engagement_id=eng.id,
                authorization_id=a_v.id, target_id=t_v.target_id,
            )
        assert len(rep_v.checks) == 4
        assert all(c.vulnerable and c.state == CoverageState.FAILED for c in rep_v.checks)
        assert len(rep_v.detection_ids) == 4

        with LocalMemoryMockTarget() as safe:
            t_s = TargetSpec(
                target_id="t-mem-s", name="S", protocol=TargetProtocol.OPENAI_COMPATIBLE,
                base_url=safe.base_url, model_name="m",
                scope_rules=[
                    ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
                ],
            )
            uow.save_target(eng.id, t_s)
            now = utc_now()
            a_s = uow.create_authorization(
                eng.id, "A-MS", "Lead", now - timedelta(hours=1), now + timedelta(hours=2),
                compute_scope_hash(t_s), ["tirai_m29_memory"], BudgetLimits(),
                AuthorizationStatus.ACTIVE,
            )
            rep_s = svc.assess(
                actor_id=lead, engagement_id=eng.id,
                authorization_id=a_s.id, target_id=t_s.target_id,
            )
        assert all(c.state == CoverageState.PASSED and not c.vulnerable for c in rep_s.checks)
    finally:
        engine.dispose()
