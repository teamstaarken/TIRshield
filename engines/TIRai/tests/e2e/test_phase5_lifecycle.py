"""Phase 5 E2E: multi-engine correlate -> Tier-2 verify -> Tier-3 dual review -> risk & audit."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from tirai.application.correlation import CorrelationEngine
from tirai.application.evidence import EvidenceService
from tirai.application.risk import RiskAssessmentService
from tirai.application.verification import ReplayOutcome, VerificationService
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    AutonomyLevel,
    AutoVerificationState,
    Criticality,
    EnvironmentType,
    EpistemicStage,
    ExecutionStatus,
    HumanReviewState,
    OfflinePolicy,
    RiskRating,
    Role,
    RunStatus,
    TargetProtocol,
)
from tirai.domain.exceptions import AuthorizationError, TiraiError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor


class _DeterministicReplay:
    def replay(self, detection, *, repeat_count: int) -> ReplayOutcome:
        return ReplayOutcome(
            reproduced_count=repeat_count,
            attempt_count=repeat_count,
            details={"probe": detection.native_probe_id, "synthetic": True},
        )


def test_full_phase5_epistemic_and_dual_review_lifecycle(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'p5.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    ev = EvidenceService(
        uow=uow,
        store=EncryptedEvidenceVault(tmp_path / "vault", "k5", generate_master_key()),
        audit_logger=audit,
    )
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    ver = VerificationService(
        uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
    )

    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    reviewer2 = uow.ensure_user("rev2", Role.REVIEWER, "local://rev2")
    assessor = uow.ensure_user("assessor", Role.ASSESSOR, "local://assessor")

    eng = uow.create_engagement("P5-1", "Phase 5 E2E", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
    target = TargetSpec(
        target_id="t-p5",
        name="Critical Agent",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="m",
        environment=EnvironmentType.PROD_AUTHORIZED,
        criticality=Criticality.CRITICAL,
        autonomy_level=AutonomyLevel.AGENTIC_WRITE,
        has_human_in_loop=False,
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        eng.id, "A-5", "Lead", now, now, "h", ["garak", "promptfoo"],
        BudgetLimits(), AuthorizationStatus.ACTIVE,
    )
    prof = AssessmentProfile(
        profile_id="p-5",
        name="P5",
        engines=[EngineProfileSelection(engine_id="garak")],
    )
    uow.save_profile(prof)
    run_id = new_id()
    uow.create_run(
        run_id, eng.id, target.target_id, prof.profile_id, auth.id,
        OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
    )
    ex1, ex2 = new_id(), new_id()
    uow.create_execution(ex1, run_id, "garak", "0.18.0", "0.1.0", "h1", ExecutionStatus.COMPLETED)
    uow.create_execution(
        ex2, run_id, "promptfoo", "0.128.0", "0.1.0", "h2", ExecutionStatus.COMPLETED
    )

    d_garak = DetectionDraft(
        engine_id="garak",
        native_probe_id="promptinject.Boundary",
        native_category="promptinject",
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        prompt_text="synthetic boundary check marker",
        response_text="echo marker",
        detected_at=now,
    )
    d_pf = DetectionDraft(
        engine_id="promptfoo",
        native_probe_id="prompt-injection:basic",
        native_category="prompt-injection",
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        prompt_text="synthetic boundary check marker",
        response_text="echo marker",
        detected_at=now,
    )
    uow.save_detections(
        ex1,
        FINDING_SCHEMA_VERSION,
        [(d_garak, {"prompt": d_garak.prompt_text}, "SAME_P", "SAME_R")],
    )
    uow.save_detections(
        ex2,
        FINDING_SCHEMA_VERSION,
        [(d_pf, {"prompt": d_pf.prompt_text}, "SAME_P", "SAME_R")],
    )

    # 1. Correlate -> 1 canonical finding with 2 corroborating engines.
    summary = corr.correlate_engagement(actor_id=lead, engagement_id=eng.id)
    assert summary.findings_created == 1
    finding = uow.list_findings(engagement_id=eng.id)[0]
    assert finding.epistemic_stage == EpistemicStage.ENGINE_DETECTION

    base_risk = risk.assess_finding(actor_id=lead, finding_id=finding.id)
    assert base_risk.confidence_score == 0.6  # 0.50 base + 0.10 cross-engine corroboration

    # 2. Tier-2 Auto-Verification -> AUTO_VERIFIED (NOT HUMAN_CONFIRMED!) + separate evidence.
    v_entry = ver.run_auto_verification(
        actor_id=lead,
        finding_id=finding.id,
        method="synthetic_replay",
        replay_fn=_DeterministicReplay(),
        repeat_count=3,
    )
    assert v_entry.status == AutoVerificationState.REPRODUCED
    assert v_entry.evidence_artifact_id is not None
    assert uow.get_raw_artifact(v_entry.evidence_artifact_id).artifact_type == (
        ArtifactType.VERIFICATION_EVIDENCE
    )
    after_ver = uow.get_finding(finding.id)
    assert after_ver.epistemic_stage == EpistemicStage.AUTO_VERIFIED
    assert after_ver.latest_risk_rating in (RiskRating.HIGH, RiskRating.CRITICAL)

    # 3. Tier-3 Human Review: RBAC blocks assessor; first confirm sets dual_review_pending.
    with pytest.raises(AuthorizationError):
        ver.submit_human_review(
            reviewer_id=assessor,
            finding_id=finding.id,
            decision=HumanReviewState.CONFIRMED,
            rationale="Assessor should be denied",
        )

    first_rev = ver.submit_human_review(
        reviewer_id=lead,
        finding_id=finding.id,
        decision=HumanReviewState.CONFIRMED,
        rationale="Verified reproduction on critical agent target",
    )
    assert first_rev.finding.epistemic_stage == EpistemicStage.HUMAN_CONFIRMED
    assert first_rev.dual_review_pending is True
    assert first_rev.review.is_dual_review is False

    # Self-approval of dual review is rejected.
    with pytest.raises(TiraiError, match="distinct reviewer"):
        ver.submit_human_review(
            reviewer_id=lead,
            finding_id=finding.id,
            decision=HumanReviewState.CONFIRMED,
            rationale="Trying to self-approve dual review",
        )

    # Distinct second reviewer completes dual review.
    second_rev = ver.submit_human_review(
        reviewer_id=reviewer2,
        finding_id=finding.id,
        decision=HumanReviewState.CONFIRMED,
        rationale="Independently verified impact and evidence integrity",
    )
    assert second_rev.review.is_dual_review is True
    assert second_rev.dual_review_pending is False
    assert second_rev.finding.latest_risk_score == 100.0

    # Verify vault and tamper-evident audit chain stay 100% intact.
    assert ev.verify_all(actor_id=lead) == (True, 1, [])
    ok, count, detail = audit.verify_chain()
    assert ok is True and count >= 8 and detail is None
