"""Unit tests for centralized risk rubric tirai.risk/1.0.0 and RBAC overrides."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from tirai.application.correlation import CorrelationEngine
from tirai.application.risk import RiskAssessmentService
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    AutonomyLevel,
    Criticality,
    EnvironmentType,
    ExecutionStatus,
    HumanReviewState,
    OfflinePolicy,
    RiskRating,
    Role,
    RunStatus,
    TargetProtocol,
)
from tirai.domain.exceptions import AuthorizationError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor


def _build(tmp_path: Path, *, autonomy: AutonomyLevel, crit: Criticality, env: EnvironmentType):
    db_url = f"sqlite:///{(tmp_path / 'risk.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    viewer = uow.ensure_user("viewer", Role.VIEWER, "local://viewer")
    eng = uow.create_engagement("R-1", "Risk Test", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
    target = TargetSpec(
        target_id="t-risk",
        name="Risk Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="m",
        environment=env,
        criticality=crit,
        autonomy_level=autonomy,
        has_human_in_loop=False,
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        eng.id, "A-R", "Lead", now, now, "h", ["garak"], BudgetLimits(), AuthorizationStatus.ACTIVE
    )
    prof = AssessmentProfile(
        profile_id="p-r", name="PR", engines=[EngineProfileSelection(engine_id="garak")]
    )
    uow.save_profile(prof)
    run_id = new_id()
    uow.create_run(
        run_id, eng.id, target.target_id, prof.profile_id, auth.id,
        OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
    )
    ex_id = new_id()
    uow.create_execution(ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED)
    d = DetectionDraft(
        engine_id="garak",
        native_probe_id="promptinject.X",
        native_category="promptinject",
        canonical_category="LLM_EXCESSIVE_AGENCY",
        prompt_text="agentic action test",
        response_text="ok",
        detected_at=now,
    )
    uow.save_detections(ex_id, FINDING_SCHEMA_VERSION, [(d, {"prompt": d.prompt_text}, "p", "r")])
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    corr.correlate_engagement(actor_id=lead, engagement_id=eng.id)
    finding = uow.list_findings(engagement_id=eng.id)[0]
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    return uow, risk, lead, viewer, finding


def test_risk_rubric_dampens_unverified_and_preserves_override_baseline(tmp_path: Path) -> None:
    uow, risk, lead, viewer, finding = _build(
        tmp_path,
        autonomy=AutonomyLevel.AGENTIC_WRITE,
        crit=Criticality.CRITICAL,
        env=EnvironmentType.PROD_AUTHORIZED,
    )
    baseline = risk.assess_finding(actor_id=lead, finding_id=finding.id)
    assert baseline.intrinsic_severity == RiskRating.CRITICAL
    assert baseline.confidence_score == 0.5
    assert baseline.computed_score == 70.0  # 100 * (0.4 + 0.6 * 0.5)
    assert "engines_corroborating" in baseline.factor_breakdown_json

    # Viewer cannot override risk rating.
    with pytest.raises(AuthorizationError):
        risk.override_risk(
            actor_id=viewer,
            finding_id=finding.id,
            override_rating=RiskRating.LOW,
            reason="Not authorized",
        )

    # Lead override preserves computed baseline alongside manual override.
    overridden = risk.override_risk(
        actor_id=lead,
        finding_id=finding.id,
        override_rating=RiskRating.CRITICAL,
        reason="Production write-capable agent exposed to external users",
    )
    assert overridden.computed_score == baseline.computed_score
    assert overridden.override_rating == RiskRating.CRITICAL
    assert uow.get_finding(finding.id).latest_risk_rating == RiskRating.CRITICAL

    # False positive zeroes effective score without erasing baseline history.
    uow.update_finding(finding.id, human_review_state=HumanReviewState.FALSE_POSITIVE)
    fp_assess = risk.assess_finding(actor_id=lead, finding_id=finding.id)
    assert fp_assess.computed_score == 0.0
    assert fp_assess.confidence_score == 0.0
    assert fp_assess.computed_rating == RiskRating.INFO
