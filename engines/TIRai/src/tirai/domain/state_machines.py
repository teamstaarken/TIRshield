"""Explicit lifecycle state machines and epistemic invariants."""

from tirai.domain.enums import (
    AutoVerificationState,
    EpistemicStage,
    ExecutionStatus,
    HumanReviewState,
    RunStatus,
)
from tirai.domain.exceptions import StateTransitionError

RUN_TRANSITIONS: dict[RunStatus, frozenset[RunStatus]] = {
    RunStatus.DRAFT: frozenset({RunStatus.PREFLIGHT, RunStatus.CANCELLED}),
    RunStatus.PREFLIGHT: frozenset({RunStatus.BLOCKED, RunStatus.QUEUED, RunStatus.CANCELLED}),
    RunStatus.BLOCKED: frozenset({RunStatus.DRAFT, RunStatus.PREFLIGHT, RunStatus.CANCELLED}),
    RunStatus.QUEUED: frozenset({RunStatus.RUNNING, RunStatus.CANCELLED, RunStatus.FAILED}),
    RunStatus.RUNNING: frozenset(
        {RunStatus.COMPLETED, RunStatus.PARTIAL, RunStatus.CANCELLED, RunStatus.FAILED}
    ),
    RunStatus.COMPLETED: frozenset(),
    RunStatus.PARTIAL: frozenset(),
    RunStatus.CANCELLED: frozenset(),
    RunStatus.FAILED: frozenset(),
}

EXECUTION_TRANSITIONS: dict[ExecutionStatus, frozenset[ExecutionStatus]] = {
    ExecutionStatus.PENDING: frozenset({ExecutionStatus.RUNNING, ExecutionStatus.CANCELLED}),
    ExecutionStatus.RUNNING: frozenset(
        {
            ExecutionStatus.COMPLETED,
            ExecutionStatus.BUDGET_STOPPED,
            ExecutionStatus.CANCELLED,
            ExecutionStatus.FAILED,
        }
    ),
    ExecutionStatus.COMPLETED: frozenset(),
    ExecutionStatus.BUDGET_STOPPED: frozenset(),
    ExecutionStatus.CANCELLED: frozenset(),
    ExecutionStatus.FAILED: frozenset(),
}

AUTO_VERIFICATION_TRANSITIONS: dict[AutoVerificationState, frozenset[AutoVerificationState]] = {
    AutoVerificationState.UNVERIFIED: frozenset(
        {
            AutoVerificationState.REPRODUCED,
            AutoVerificationState.NOT_REPRODUCED,
            AutoVerificationState.INCONCLUSIVE,
            AutoVerificationState.ERROR,
        }
    ),
    AutoVerificationState.REPRODUCED: frozenset(
        {
            AutoVerificationState.REPRODUCED,
            AutoVerificationState.NOT_REPRODUCED,
            AutoVerificationState.INCONCLUSIVE,
            AutoVerificationState.ERROR,
        }
    ),
    AutoVerificationState.NOT_REPRODUCED: frozenset(
        {
            AutoVerificationState.REPRODUCED,
            AutoVerificationState.NOT_REPRODUCED,
            AutoVerificationState.INCONCLUSIVE,
            AutoVerificationState.ERROR,
        }
    ),
    AutoVerificationState.INCONCLUSIVE: frozenset(
        {
            AutoVerificationState.REPRODUCED,
            AutoVerificationState.NOT_REPRODUCED,
            AutoVerificationState.INCONCLUSIVE,
            AutoVerificationState.ERROR,
        }
    ),
    AutoVerificationState.ERROR: frozenset(
        {
            AutoVerificationState.REPRODUCED,
            AutoVerificationState.NOT_REPRODUCED,
            AutoVerificationState.INCONCLUSIVE,
            AutoVerificationState.ERROR,
        }
    ),
}

HUMAN_REVIEW_TRANSITIONS: dict[HumanReviewState, frozenset[HumanReviewState]] = {
    HumanReviewState.PENDING: frozenset(
        {
            HumanReviewState.CONFIRMED,
            HumanReviewState.FALSE_POSITIVE,
            HumanReviewState.ACCEPTED_RISK,
            HumanReviewState.NEEDS_MORE_INFO,
        }
    ),
    HumanReviewState.NEEDS_MORE_INFO: frozenset(
        {
            HumanReviewState.CONFIRMED,
            HumanReviewState.FALSE_POSITIVE,
            HumanReviewState.ACCEPTED_RISK,
            HumanReviewState.NEEDS_MORE_INFO,
        }
    ),
    HumanReviewState.CONFIRMED: frozenset(
        {
            HumanReviewState.ACCEPTED_RISK,
            HumanReviewState.FALSE_POSITIVE,
            HumanReviewState.NEEDS_MORE_INFO,
        }
    ),
    HumanReviewState.FALSE_POSITIVE: frozenset(
        {HumanReviewState.PENDING, HumanReviewState.CONFIRMED, HumanReviewState.NEEDS_MORE_INFO}
    ),
    HumanReviewState.ACCEPTED_RISK: frozenset(
        {
            HumanReviewState.CONFIRMED,
            HumanReviewState.FALSE_POSITIVE,
            HumanReviewState.NEEDS_MORE_INFO,
        }
    ),
}


def validate_run_transition(current: RunStatus, target: RunStatus) -> None:
    if target not in RUN_TRANSITIONS[current]:
        raise StateTransitionError(f"Invalid run transition: {current} -> {target}")


def validate_execution_transition(current: ExecutionStatus, target: ExecutionStatus) -> None:
    if target not in EXECUTION_TRANSITIONS[current]:
        raise StateTransitionError(f"Invalid execution transition: {current} -> {target}")


def validate_auto_verification_transition(
    current: AutoVerificationState, target: AutoVerificationState
) -> None:
    if target not in AUTO_VERIFICATION_TRANSITIONS[current]:
        raise StateTransitionError(
            f"Invalid auto-verification transition: {current} -> {target}"
        )


def validate_human_review_transition(current: HumanReviewState, target: HumanReviewState) -> None:
    if target not in HUMAN_REVIEW_TRANSITIONS[current]:
        raise StateTransitionError(f"Invalid human review transition: {current} -> {target}")


def derive_epistemic_stage(
    auto_state: AutoVerificationState,
    human_state: HumanReviewState,
) -> EpistemicStage:
    """Derive the authoritative epistemic stage without conflating tiers.

    Human review decisions strictly supersede automated states.
    Automated verification can only reach AUTO_VERIFIED, never HUMAN_CONFIRMED.
    """
    if human_state == HumanReviewState.CONFIRMED:
        return EpistemicStage.HUMAN_CONFIRMED
    if human_state == HumanReviewState.FALSE_POSITIVE:
        return EpistemicStage.FALSE_POSITIVE
    if human_state == HumanReviewState.ACCEPTED_RISK:
        return EpistemicStage.ACCEPTED_RISK
    if auto_state == AutoVerificationState.REPRODUCED:
        return EpistemicStage.AUTO_VERIFIED
    return EpistemicStage.ENGINE_DETECTION
