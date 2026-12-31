"""Unit tests for domain lifecycle state machines and epistemic separation."""

import pytest

from tirai.domain.enums import (
    AutoVerificationState,
    EpistemicStage,
    ExecutionStatus,
    HumanReviewState,
    RunStatus,
)
from tirai.domain.exceptions import StateTransitionError
from tirai.domain.state_machines import (
    derive_epistemic_stage,
    validate_execution_transition,
    validate_human_review_transition,
    validate_run_transition,
)


def test_valid_run_lifecycle_transitions() -> None:
    validate_run_transition(RunStatus.DRAFT, RunStatus.PREFLIGHT)
    validate_run_transition(RunStatus.PREFLIGHT, RunStatus.QUEUED)
    validate_run_transition(RunStatus.QUEUED, RunStatus.RUNNING)
    validate_run_transition(RunStatus.RUNNING, RunStatus.COMPLETED)


def test_invalid_run_transitions_rejected() -> None:
    with pytest.raises(StateTransitionError):
        validate_run_transition(RunStatus.DRAFT, RunStatus.RUNNING)
    with pytest.raises(StateTransitionError):
        validate_run_transition(RunStatus.COMPLETED, RunStatus.RUNNING)
    with pytest.raises(StateTransitionError):
        validate_run_transition(RunStatus.BLOCKED, RunStatus.RUNNING)


def test_execution_transitions() -> None:
    validate_execution_transition(ExecutionStatus.PENDING, ExecutionStatus.RUNNING)
    validate_execution_transition(ExecutionStatus.RUNNING, ExecutionStatus.BUDGET_STOPPED)
    with pytest.raises(StateTransitionError):
        validate_execution_transition(ExecutionStatus.COMPLETED, ExecutionStatus.RUNNING)


def test_epistemic_stages_never_conflate_tiers() -> None:
    assert (
        derive_epistemic_stage(AutoVerificationState.UNVERIFIED, HumanReviewState.PENDING)
        == EpistemicStage.ENGINE_DETECTION
    )
    assert (
        derive_epistemic_stage(AutoVerificationState.REPRODUCED, HumanReviewState.PENDING)
        == EpistemicStage.AUTO_VERIFIED
    )
    assert (
        derive_epistemic_stage(AutoVerificationState.NOT_REPRODUCED, HumanReviewState.CONFIRMED)
        == EpistemicStage.HUMAN_CONFIRMED
    )
    assert (
        derive_epistemic_stage(AutoVerificationState.REPRODUCED, HumanReviewState.FALSE_POSITIVE)
        == EpistemicStage.FALSE_POSITIVE
    )
    assert (
        derive_epistemic_stage(AutoVerificationState.REPRODUCED, HumanReviewState.ACCEPTED_RISK)
        == EpistemicStage.ACCEPTED_RISK
    )


def test_human_review_transition_rules() -> None:
    validate_human_review_transition(HumanReviewState.PENDING, HumanReviewState.CONFIRMED)
    validate_human_review_transition(HumanReviewState.CONFIRMED, HumanReviewState.ACCEPTED_RISK)
    with pytest.raises(StateTransitionError):
        validate_human_review_transition(HumanReviewState.CONFIRMED, HumanReviewState.PENDING)
