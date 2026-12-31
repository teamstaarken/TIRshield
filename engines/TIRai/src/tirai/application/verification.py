"""Tier-2 automated verification and Tier-3 human review workflow (RBAC + dual review)."""

import json
import math
from dataclasses import dataclass
from typing import Any, Protocol

from tirai.application.evidence import EvidenceService
from tirai.application.risk import RiskAssessmentService
from tirai.domain.enums import (
    ArtifactType,
    AutoVerificationState,
    HumanReviewState,
    RiskRating,
    Role,
)
from tirai.domain.exceptions import AuthorizationError, TiraiError
from tirai.domain.ids import new_id
from tirai.domain.state_machines import (
    derive_epistemic_stage,
    validate_auto_verification_transition,
    validate_human_review_transition,
)
from tirai.domain.time import utc_now
from tirai.ports.repositories import (
    DetectionRecord,
    FindingRecord,
    HumanReviewEntry,
    UnitOfWork,
    VerificationEntry,
)
from tirai.ports.security import AuditLogger

_REVIEWER_ROLES = frozenset({Role.ADMIN, Role.LEAD_ASSESSOR, Role.REVIEWER})
_DUAL_REVIEW_RATINGS = frozenset({RiskRating.HIGH, RiskRating.CRITICAL})


@dataclass(frozen=True)
class ReplayOutcome:
    reproduced_count: int
    attempt_count: int
    details: dict[str, Any]
    raw_evidence_bytes: bytes | None = None
    had_error: bool = False


class VerificationReplayFn(Protocol):
    """Injectable bounded re-check implementation for Tier-2 automated verification."""

    def replay(
        self, detection: DetectionRecord, *, repeat_count: int
    ) -> ReplayOutcome: ...


@dataclass(frozen=True)
class ReviewDecisionResult:
    finding: FindingRecord
    review: HumanReviewEntry
    dual_review_pending: bool


class VerificationService:
    """Enforces separate Tier-2 auto-verification and Tier-3 human confirmation."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        risk_service: RiskAssessmentService,
        audit_logger: AuditLogger,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        self._uow = uow
        self._risk = risk_service
        self._audit = audit_logger
        self._evidence = evidence_service

    def run_auto_verification(
        self,
        *,
        actor_id: str | None,
        finding_id: str,
        method: str,
        replay_fn: VerificationReplayFn,
        repeat_count: int = 3,
    ) -> VerificationEntry:
        if repeat_count < 1 or repeat_count > 10:
            raise TiraiError("repeat_count must be between 1 and 10")
        finding = self._uow.get_finding(finding_id)
        links = self._uow.list_finding_links(finding_id)
        if not links:
            raise TiraiError(f"Finding {finding_id!r} has no linked detections to verify")
        primary_link = next((lnk for lnk in links if lnk.is_primary), links[0])
        detection = self._uow.get_detection(primary_link.detection_id)

        outcome = replay_fn.replay(detection, repeat_count=repeat_count)
        if outcome.had_error or outcome.attempt_count == 0:
            new_state = AutoVerificationState.ERROR
        elif outcome.reproduced_count >= math.ceil(outcome.attempt_count * 0.5):
            new_state = AutoVerificationState.REPRODUCED
        elif outcome.reproduced_count == 0:
            new_state = AutoVerificationState.NOT_REPRODUCED
        else:
            new_state = AutoVerificationState.INCONCLUSIVE

        validate_auto_verification_transition(finding.auto_verification_state, new_state)

        artifact_id: str | None = None
        if self._evidence is not None:
            raw_bytes = outcome.raw_evidence_bytes or json.dumps(
                {
                    "finding_id": finding_id,
                    "detection_id": detection.id,
                    "method": method,
                    "reproduced_count": outcome.reproduced_count,
                    "attempt_count": outcome.attempt_count,
                    "details": outcome.details,
                },
                sort_keys=True,
                indent=2,
            ).encode("utf-8")
            art = self._evidence.archive_bytes(
                actor_id=actor_id,
                execution_id=detection.execution_id,
                artifact_type=ArtifactType.VERIFICATION_EVIDENCE,
                filename=f"verify_{finding_id[:8]}_{new_id()[:8]}.json",
                data=raw_bytes,
                is_redacted=True,
            )
            artifact_id = art.id

        entry = self._uow.save_verification_record(
            verification_id=new_id(),
            finding_id=finding_id,
            method=method,
            status=new_state,
            reproduced_count=outcome.reproduced_count,
            attempt_count=outcome.attempt_count,
            evidence_artifact_id=artifact_id,
            details_json=outcome.details,
            executed_at=utc_now(),
        )
        new_epistemic = derive_epistemic_stage(new_state, finding.human_review_state)
        self._uow.update_finding(
            finding_id,
            auto_verification_state=new_state,
            epistemic_stage=new_epistemic,
        )
        self._risk.assess_finding(actor_id=actor_id, finding_id=finding_id)
        self._audit.record(
            actor_id=actor_id,
            action="verification.completed",
            entity_type="finding",
            entity_id=finding_id,
            payload={
                "method": method,
                "status": str(new_state),
                "reproduced_count": outcome.reproduced_count,
                "attempt_count": outcome.attempt_count,
                "epistemic_stage": str(new_epistemic),
            },
        )
        return entry

    def submit_human_review(
        self,
        *,
        reviewer_id: str,
        finding_id: str,
        decision: HumanReviewState,
        rationale: str,
    ) -> ReviewDecisionResult:
        role = self._uow.get_user_role(reviewer_id)
        if role not in _REVIEWER_ROLES:
            raise AuthorizationError(
                f"Role {role} is not permitted to submit human review decisions"
            )
        if len(rationale.strip()) < 5:
            raise TiraiError("Human review rationale must be at least 5 characters")

        finding = self._uow.get_finding(finding_id)
        prior_reviews = self._uow.list_human_reviews(finding_id)
        requires_dual = finding.latest_risk_rating in _DUAL_REVIEW_RATINGS

        is_dual = False
        dual_pending = False
        if (
            decision == HumanReviewState.CONFIRMED
            and finding.human_review_state == HumanReviewState.CONFIRMED
        ):
            # Allow a second distinct reviewer to finalize dual review on High/Critical findings.
            first_confirm = next(
                (r for r in prior_reviews if r.decision == HumanReviewState.CONFIRMED), None
            )
            if first_confirm is not None and first_confirm.reviewer_id == reviewer_id:
                raise TiraiError(
                    "Dual review requires a second distinct reviewer (cannot self-approve)"
                )
            is_dual = True
            dual_pending = False
        else:
            validate_human_review_transition(finding.human_review_state, decision)
            if decision == HumanReviewState.CONFIRMED and requires_dual:
                dual_pending = True

        review = self._uow.save_human_review(
            review_id=new_id(),
            finding_id=finding_id,
            reviewer_id=reviewer_id,
            decision=decision,
            rationale=rationale.strip(),
            is_dual_review=is_dual,
            reviewed_at=utc_now(),
        )
        new_epistemic = derive_epistemic_stage(finding.auto_verification_state, decision)
        self._uow.update_finding(
            finding_id,
            human_review_state=decision,
            epistemic_stage=new_epistemic,
        )
        self._risk.assess_finding(actor_id=reviewer_id, finding_id=finding_id)
        updated = self._uow.get_finding(finding_id)

        self._audit.record(
            actor_id=reviewer_id,
            action="review.submitted",
            entity_type="finding",
            entity_id=finding_id,
            payload={
                "decision": str(decision),
                "is_dual_review": is_dual,
                "dual_review_pending": dual_pending,
                "epistemic_stage": str(new_epistemic),
                "rationale": rationale.strip(),
            },
        )
        return ReviewDecisionResult(
            finding=updated, review=review, dual_review_pending=dual_pending
        )
