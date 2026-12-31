"""Common versioned finding schema (tirai.finding/1.0.0)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import FINDING_SCHEMA_VERSION, RISK_RUBRIC_VERSION, StrictContractModel
from tirai.domain.enums import (
    AutoVerificationState,
    EpistemicStage,
    HumanReviewState,
    RiskRating,
)


class NativeTagRef(StrictContractModel):
    """Original tag emitted by an assessment engine (preserved distinctly from mapping)."""

    engine_id: str
    raw_tag: str


class CategoryMapping(StrictContractModel):
    """Canonical category crosswalk alongside untouched native engine tags."""

    canonical_id: str
    owasp_llm: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    avid_tags: list[str] = Field(default_factory=list)
    native_engine_tags: list[NativeTagRef] = Field(default_factory=list)


class AutoVerificationSummary(StrictContractModel):
    """Tier-2 automated verification state."""

    state: AutoVerificationState = AutoVerificationState.UNVERIFIED
    reproduced_count: int = Field(default=0, ge=0)
    attempt_count: int = Field(default=0, ge=0)
    last_verified_at: datetime | None = None


class HumanReviewSummary(StrictContractModel):
    """Tier-3 human confirmation state."""

    state: HumanReviewState = HumanReviewState.PENDING
    reviewer_id: str | None = None
    dual_reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    rationale: str | None = None


class FindingStatus(StrictContractModel):
    """Three-tier epistemic separation preserving detections vs verification vs review."""

    epistemic_stage: EpistemicStage = EpistemicStage.ENGINE_DETECTION
    auto_verification: AutoVerificationSummary = Field(default_factory=AutoVerificationSummary)
    human_review: HumanReviewSummary = Field(default_factory=HumanReviewSummary)


class RiskOverride(StrictContractModel):
    """Audited manual risk override (never erases computed baseline)."""

    rating: RiskRating
    reason: str = Field(min_length=5)
    actor_id: str
    overridden_at: datetime


class RiskAssessmentSummary(StrictContractModel):
    """Deterministic centralized risk assessment output."""

    rubric_version: str = RISK_RUBRIC_VERSION
    intrinsic_severity: RiskRating
    confidence_score: float = Field(ge=0.0, le=1.0)
    overall_score: float = Field(ge=0.0, le=100.0)
    rating: RiskRating
    factor_breakdown: dict[str, Any] = Field(default_factory=dict)
    override: RiskOverride | None = None


class CorrelationSummary(StrictContractModel):
    """Duplicate clustering metadata (all member detections remain preserved)."""

    cluster_id: str
    linked_detection_count: int = Field(default=1, ge=1)
    engines_corroborating: list[str] = Field(default_factory=list)
    rule_applied: str = "single"


class EvidenceReference(StrictContractModel):
    """Pointer to immutable vaulted artifact plus redacted display summary."""

    detection_id: str
    artifact_id: str | None = None
    sha256: str | None = None
    locator: str = ""
    redaction_profile: str = "default-v1"
    transcript_summary: str = ""


class RemediationRef(StrictContractModel):
    guidance_id: str
    summary: str


class FindingProvenance(StrictContractModel):
    created_at: datetime
    updated_at: datetime
    tirai_version: str = "1.0.0"


class NormalizedFinding(StrictContractModel):
    """Canonical versioned TIRai finding contract (tirai.finding/1.0.0)."""

    schema_version: Literal["tirai.finding/1.0.0"] = FINDING_SCHEMA_VERSION
    finding_id: str
    engagement_id: str
    target_id: str
    title: str = Field(min_length=1, max_length=300)
    category: CategoryMapping
    status: FindingStatus = Field(default_factory=FindingStatus)
    risk: RiskAssessmentSummary
    correlation: CorrelationSummary
    evidence_refs: list[EvidenceReference] = Field(default_factory=list)
    remediation: RemediationRef | None = None
    provenance: FindingProvenance
