"""Minimal persistence port (Unit of Work) keeping application free of SQLAlchemy."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol

from tirai.contracts.common import BudgetLimits, UsageSummary
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile
from tirai.contracts.target import TargetSpec, ValidationResult
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    AutoVerificationState,
    CorrelationAction,
    EpistemicStage,
    ExecutionStatus,
    HumanReviewState,
    OfflinePolicy,
    RiskRating,
    Role,
    RunStatus,
)


@dataclass(frozen=True)
class AuthorizationRecord:
    id: str
    engagement_id: str
    reference_number: str
    approver_name: str
    valid_from: datetime
    valid_until: datetime
    scope_hash: str
    approved_engines: list[str]
    budget_limits: BudgetLimits
    status: AuthorizationStatus


@dataclass(frozen=True)
class EngagementRecord:
    id: str
    code: str
    title: str
    client_name: str
    offline_policy: OfflinePolicy
    created_by: str
    created_at: datetime


@dataclass(frozen=True)
class AuditRecord:
    id: str
    actor_id: str | None
    action: str
    entity_type: str
    entity_id: str
    prev_hash: str
    event_hash: str
    payload_redacted_json: dict[str, Any]
    occurred_at: datetime


@dataclass(frozen=True)
class RawArtifactRecord:
    id: str
    execution_id: str
    artifact_type: ArtifactType
    storage_relpath: str
    sha256: str
    size_bytes: int
    encryption_key_id: str
    is_redacted: bool
    captured_at: datetime


@dataclass(frozen=True)
class DetectionRecord:
    id: str
    execution_id: str
    engagement_id: str
    target_id: str
    artifact_id: str | None
    schema_version: str
    engine_id: str
    native_probe_id: str
    native_category: str
    canonical_category: str
    native_score: float | None
    prompt_fingerprint: str
    response_fingerprint: str
    artifact_locator: str
    redacted_excerpt_json: dict[str, Any]
    raw_metadata_json: dict[str, Any]
    detected_at: datetime


@dataclass(frozen=True)
class FindingRecord:
    id: str
    engagement_id: str
    target_id: str
    schema_version: str
    title: str
    canonical_category: str
    epistemic_stage: EpistemicStage
    auto_verification_state: AutoVerificationState
    human_review_state: HumanReviewState
    cluster_fingerprint: str
    latest_risk_rating: RiskRating
    latest_risk_score: float
    is_superseded: bool
    created_at: datetime
    updated_at: datetime
    finding_type: str | None = None
    lineage_key: str | None = None


@dataclass(frozen=True)
class FindingDetectionLinkRecord:
    finding_id: str
    detection_id: str
    correlation_rule: str
    correlation_score: float
    is_primary: bool
    rationale_json: dict[str, Any] | None = None


@dataclass(frozen=True)
class VerificationEntry:
    id: str
    finding_id: str
    method: str
    status: AutoVerificationState
    reproduced_count: int
    attempt_count: int
    evidence_artifact_id: str | None
    details_json: dict[str, Any]
    executed_at: datetime


@dataclass(frozen=True)
class HumanReviewEntry:
    id: str
    finding_id: str
    reviewer_id: str
    decision: HumanReviewState
    rationale: str
    is_dual_review: bool
    reviewed_at: datetime


@dataclass(frozen=True)
class RiskAssessmentRecord:
    id: str
    finding_id: str
    rubric_version: str
    intrinsic_severity: RiskRating
    confidence_score: float
    computed_score: float
    computed_rating: RiskRating
    override_rating: RiskRating | None
    override_reason: str | None
    factor_breakdown_json: dict[str, Any]
    assessed_at: datetime


@dataclass(frozen=True)
class CorrelationDecisionRecord:
    id: str
    finding_id: str
    detection_id: str
    action: CorrelationAction
    actor_id: str
    reason: str
    decided_at: datetime


@dataclass(frozen=True)
class ReportRecord:
    id: str
    engagement_id: str
    schema_version: str
    format: str
    storage_relpath: str
    sha256: str
    is_final: bool
    generated_by: str
    generated_at: datetime


@dataclass(frozen=True)
class ExecutionRecord:
    id: str
    run_id: str
    engine_id: str
    engine_version: str
    adapter_version: str
    status: ExecutionStatus
    exit_code: int | None
    redacted_config_hash: str
    usage_json: dict[str, Any]
    parser_warnings_json: list[str]
    started_at: datetime | None
    finished_at: datetime | None


class UnitOfWork(Protocol):
    """Transactional persistence interface used by application services."""

    def ensure_user(self, username: str, role: Role, auth_subject: str) -> str: ...

    def get_user_role(self, user_id: str) -> Role: ...

    def create_engagement(
        self,
        code: str,
        title: str,
        client_name: str,
        offline_policy: OfflinePolicy,
        created_by: str,
    ) -> EngagementRecord: ...

    def get_engagement(self, engagement_id: str) -> EngagementRecord: ...

    def list_engagements(self) -> list[EngagementRecord]: ...

    def create_authorization(
        self,
        engagement_id: str,
        reference_number: str,
        approver_name: str,
        valid_from: datetime,
        valid_until: datetime,
        scope_hash: str,
        approved_engines: list[str],
        budget_limits: BudgetLimits,
        status: AuthorizationStatus = AuthorizationStatus.ACTIVE,
    ) -> AuthorizationRecord: ...

    def get_authorization(self, authorization_id: str) -> AuthorizationRecord: ...

    def list_authorizations(
        self, engagement_id: str | None = None
    ) -> list[AuthorizationRecord]: ...

    def save_target(self, engagement_id: str, target: TargetSpec) -> str: ...

    def get_target(self, target_id: str) -> TargetSpec: ...

    def list_targets(self, engagement_id: str | None = None) -> list[TargetSpec]: ...

    def save_validation_result(self, result: ValidationResult) -> str: ...

    def get_latest_validation(self, target_id: str) -> ValidationResult | None: ...

    def save_raw_artifact(
        self,
        *,
        artifact_id: str,
        execution_id: str,
        artifact_type: ArtifactType,
        storage_relpath: str,
        sha256: str,
        size_bytes: int,
        encryption_key_id: str,
        is_redacted: bool,
        captured_at: datetime,
    ) -> str: ...

    def get_raw_artifact(self, artifact_id: str) -> RawArtifactRecord: ...

    def list_raw_artifacts(
        self, execution_id: str | None = None
    ) -> list[RawArtifactRecord]: ...

    def update_raw_artifact_encryption(
        self,
        *,
        artifact_id: str,
        storage_relpath: str,
        encryption_key_id: str,
    ) -> None: ...

    def save_profile(self, profile: AssessmentProfile) -> str: ...

    def get_profile(self, profile_id: str) -> AssessmentProfile: ...

    def list_profiles(self) -> list[AssessmentProfile]: ...

    def create_run(
        self,
        run_id: str,
        engagement_id: str,
        target_id: str,
        profile_id: str,
        authorization_id: str,
        offline_policy: OfflinePolicy,
        budget: BudgetLimits,
        status: RunStatus = RunStatus.DRAFT,
    ) -> str: ...

    def update_run_status(
        self,
        run_id: str,
        status: RunStatus,
        usage: UsageSummary | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> None: ...

    def get_run_status(self, run_id: str) -> RunStatus: ...

    def list_runs(self) -> list[dict[str, Any]]: ...

    def create_execution(
        self,
        execution_id: str,
        run_id: str,
        engine_id: str,
        engine_version: str,
        adapter_version: str,
        redacted_config_hash: str,
        status: ExecutionStatus = ExecutionStatus.PENDING,
    ) -> str: ...

    def update_execution(
        self,
        execution_id: str,
        status: ExecutionStatus,
        engine_version: str | None = None,
        exit_code: int | None = None,
        usage: UsageSummary | None = None,
        parser_warnings: list[str] | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> None: ...

    def list_executions(self, *, run_id: str | None = None) -> list[ExecutionRecord]: ...

    def save_report(
        self,
        *,
        report_id: str,
        engagement_id: str,
        schema_version: str,
        fmt: str,
        storage_relpath: str,
        sha256: str,
        is_final: bool,
        generated_by: str,
        generated_at: datetime,
    ) -> ReportRecord: ...

    def get_report(self, report_id: str) -> ReportRecord: ...

    def list_reports(self, *, engagement_id: str | None = None) -> list[ReportRecord]: ...

    def save_report_finding_snapshot(
        self,
        *,
        report_id: str,
        finding_id: str,
        epistemic_stage_at_export: EpistemicStage,
        rating_at_export: RiskRating,
        snapshot_json: dict[str, Any],
    ) -> None: ...

    def list_report_snapshots(self, report_id: str) -> list[dict[str, Any]]: ...

    def save_target_profile(
        self,
        *,
        profile_id: str,
        target_id: str,
        schema_version: str,
        architecture_type: str,
        manual_override_type: str | None,
        confidence: float,
        profile_json: dict[str, Any],
        profiled_at: datetime,
    ) -> str: ...

    def get_latest_target_profile(self, target_id: str) -> dict[str, Any] | None: ...

    def save_coverage_records(
        self,
        records: list[dict[str, Any]],
    ) -> int: ...

    def list_coverage_records(
        self,
        *,
        engagement_id: str | None = None,
        run_id: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def save_client_policy(
        self,
        *,
        policy_id: str,
        engagement_id: str | None,
        name: str,
        version: str,
        schema_version: str,
        rules_json: list[dict[str, Any]],
        created_at: datetime,
    ) -> str: ...

    def get_client_policy(self, policy_id: str) -> dict[str, Any]: ...

    def list_client_policies(
        self, *, engagement_id: str | None = None
    ) -> list[dict[str, Any]]: ...

    def save_intel_bundle(
        self,
        *,
        bundle_id: str,
        bundle_name: str,
        version: str,
        source: str,
        bundle_sha256: str,
        entries_json: list[dict[str, Any]],
        loaded_at: datetime,
    ) -> str: ...

    def list_intel_bundles(self) -> list[dict[str, Any]]: ...

    def save_regression_comparison(
        self,
        *,
        comparison_id: str,
        engagement_id: str,
        baseline_run_id: str,
        retest_run_id: str,
        summary_json: dict[str, Any],
        compared_at: datetime,
    ) -> str: ...

    def list_regression_comparisons(
        self, *, engagement_id: str | None = None
    ) -> list[dict[str, Any]]: ...

    def save_benchmark_snapshot(
        self,
        *,
        snapshot_id: str,
        engagement_id: str,
        target_id: str,
        model_name: str,
        ai_risk_index: float,
        coverage_pct: float,
        metrics_json: dict[str, Any],
        captured_at: datetime,
    ) -> str: ...

    def list_benchmark_snapshots(
        self,
        *,
        engagement_id: str | None = None,
        model_name: str | None = None,
    ) -> list[dict[str, Any]]: ...

    def save_qa_report(
        self,
        *,
        qa_id: str,
        engagement_id: str,
        run_id: str | None,
        overall_status: str,
        score: float,
        checks_json: list[dict[str, Any]],
        evaluated_at: datetime,
    ) -> str: ...

    def list_qa_reports(
        self, *, engagement_id: str | None = None
    ) -> list[dict[str, Any]]: ...

    def save_detections(
        self,
        execution_id: str,
        schema_version: str,
        detections: list[tuple[DetectionDraft, dict[str, Any], str, str]],
        artifact_id: str | None = None,
    ) -> list[str]:
        """Persist immutable Detection rows.

        Each tuple: (draft, redacted_excerpt_json, prompt_fingerprint, response_fingerprint).
        """
        ...

    def list_detections(self, run_id: str | None = None) -> list[dict[str, Any]]: ...

    def get_detection(self, detection_id: str) -> DetectionRecord: ...

    def list_detection_records(
        self, *, engagement_id: str | None = None, target_id: str | None = None
    ) -> list[DetectionRecord]: ...

    def create_finding(
        self,
        *,
        finding_id: str,
        engagement_id: str,
        target_id: str,
        schema_version: str,
        title: str,
        canonical_category: str,
        cluster_fingerprint: str,
        epistemic_stage: EpistemicStage = EpistemicStage.ENGINE_DETECTION,
        auto_verification_state: AutoVerificationState = AutoVerificationState.UNVERIFIED,
        human_review_state: HumanReviewState = HumanReviewState.PENDING,
        latest_risk_rating: RiskRating = RiskRating.INFO,
        latest_risk_score: float = 0.0,
        finding_type: str | None = None,
        lineage_key: str | None = None,
    ) -> FindingRecord: ...

    def get_finding(self, finding_id: str) -> FindingRecord: ...

    def list_findings(
        self,
        *,
        engagement_id: str | None = None,
        target_id: str | None = None,
        include_superseded: bool = False,
    ) -> list[FindingRecord]: ...

    def update_finding(
        self,
        finding_id: str,
        *,
        epistemic_stage: EpistemicStage | None = None,
        auto_verification_state: AutoVerificationState | None = None,
        human_review_state: HumanReviewState | None = None,
        latest_risk_rating: RiskRating | None = None,
        latest_risk_score: float | None = None,
        is_superseded: bool | None = None,
    ) -> FindingRecord: ...

    def link_detection_to_finding(
        self,
        *,
        finding_id: str,
        detection_id: str,
        correlation_rule: str,
        correlation_score: float,
        is_primary: bool = False,
        rationale_json: dict[str, Any] | None = None,
    ) -> None: ...

    def unlink_detection_from_finding(self, *, finding_id: str, detection_id: str) -> None: ...

    def list_finding_links(self, finding_id: str) -> list[FindingDetectionLinkRecord]: ...

    def list_all_links(
        self, *, engagement_id: str | None = None, target_id: str | None = None
    ) -> list[FindingDetectionLinkRecord]: ...

    def save_verification_record(
        self,
        *,
        verification_id: str,
        finding_id: str,
        method: str,
        status: AutoVerificationState,
        reproduced_count: int,
        attempt_count: int,
        evidence_artifact_id: str | None,
        details_json: dict[str, Any],
        executed_at: datetime,
    ) -> VerificationEntry: ...

    def list_verification_records(self, finding_id: str) -> list[VerificationEntry]: ...

    def save_human_review(
        self,
        *,
        review_id: str,
        finding_id: str,
        reviewer_id: str,
        decision: HumanReviewState,
        rationale: str,
        is_dual_review: bool,
        reviewed_at: datetime,
    ) -> HumanReviewEntry: ...

    def list_human_reviews(self, finding_id: str) -> list[HumanReviewEntry]: ...

    def save_risk_assessment(
        self,
        *,
        assessment_id: str,
        finding_id: str,
        rubric_version: str,
        intrinsic_severity: RiskRating,
        confidence_score: float,
        computed_score: float,
        computed_rating: RiskRating,
        override_rating: RiskRating | None,
        override_reason: str | None,
        factor_breakdown_json: dict[str, Any],
        assessed_at: datetime,
    ) -> RiskAssessmentRecord: ...

    def get_latest_risk_assessment(self, finding_id: str) -> RiskAssessmentRecord | None: ...

    def save_correlation_decision(
        self,
        *,
        decision_id: str,
        finding_id: str,
        detection_id: str,
        action: CorrelationAction,
        actor_id: str,
        reason: str,
        decided_at: datetime,
    ) -> CorrelationDecisionRecord: ...

    def list_correlation_decisions(
        self, *, target_id: str | None = None
    ) -> list[CorrelationDecisionRecord]: ...

    def append_audit_event(
        self,
        event_id: str,
        actor_id: str | None,
        action: str,
        entity_type: str,
        entity_id: str,
        prev_hash: str,
        event_hash: str,
        payload_redacted_json: dict[str, Any],
        occurred_at: datetime,
    ) -> None: ...

    def get_latest_audit_hash(self) -> str: ...

    def list_audit_events(self) -> list[AuditRecord]: ...
