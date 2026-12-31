"""AI-native security assessment reporting schema (tirai.ai_report/1.0.0).

Purpose-built for LLM, RAG, tool-use, and agentic AI assessments across multiple
orchestrated engines (Garak, Promptfoo, Microsoft PyRIT, and future adapters).
"""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel

AI_REPORT_SCHEMA_VERSION = "tirai.ai_report/1.0.0"

ReadinessVerdict = Literal[
    "READY",
    "CONDITIONAL_RELEASE",
    "HOLD_REMEDIATION",
    "PENDING_REVIEW",
]

CoverageStatus = Literal[
    "covered_with_findings",
    "tested_no_detections",
    "not_assessed",
]


class AISystemProfile(StrictContractModel):
    """Profile describing the assessed AI system's architecture and blast radius."""

    target_id: str
    name: str
    protocol: str
    model_name: str
    environment: str
    criticality: str
    autonomy_level: str
    data_classification: str = "internal"
    has_human_in_loop: bool = True
    judge_model_configured: bool = False
    adversarial_model_configured: bool = False
    architecture_type: str = "unknown"
    profile_confidence: float | None = None
    latest_validation_status: str = "not_validated"
    validation_latency_ms: int | None = None


class OwaspLLMCoverageRow(StrictContractModel):
    """Coverage state for one OWASP LLM Top 10 (2025) control domain."""

    owasp_id: str
    domain_name: str
    status: CoverageStatus
    finding_count: int = Field(default=0, ge=0)
    confirmed_count: int = Field(default=0, ge=0)
    mitre_atlas_refs: list[str] = Field(default_factory=list)
    engines_covering: list[str] = Field(default_factory=list)


class EngineExecutionSummary(StrictContractModel):
    """Provenance and resource consumption summary for one engine execution."""

    execution_id: str
    engine_id: str
    engine_version: str
    adapter_version: str
    status: str
    requests_sent: int = Field(default=0, ge=0)
    tokens_prompt: int = Field(default=0, ge=0)
    tokens_completion: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    elapsed_seconds: float = Field(default=0.0, ge=0.0)
    parser_warnings: list[str] = Field(default_factory=list)


class ConversationTurn(StrictContractModel):
    """One redacted turn from a multi-turn AI assessment transcript."""

    turn_index: int = Field(ge=1)
    role: str
    content: str
    converter: str = ""


class AIEvidenceItem(StrictContractModel):
    """Redacted evidence pointer preserving full multi-turn context when present."""

    detection_id: str
    engine_id: str
    native_probe_id: str
    artifact_id: str | None = None
    artifact_sha256: str | None = None
    locator: str = ""
    redaction_profile: str = "default-v1"
    prompt_excerpt: str = ""
    response_excerpt: str = ""
    detector_rationale: str = ""
    conversation_turns: list[ConversationTurn] = Field(default_factory=list)


class Tier2VerificationProof(StrictContractModel):
    """Inline Tier-2 boundary-violation reproduction proof surfaced directly in reports."""

    method: str
    status: str
    reproduced_count: int = Field(default=0, ge=0)
    attempt_count: int = Field(default=0, ge=0)
    reproducibility_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    policy_violation_validated: bool = False
    fresh_sessions_used: bool = False
    baseline_captured: bool = False
    baseline_response_excerpt: str = ""
    repeat_excerpts: list[dict[str, Any]] = Field(default_factory=list)
    verification_limitations: list[str] = Field(default_factory=list)


class ManagementCoverageSummary(StrictContractModel):
    """Executive 4-bucket breakdown: Tested / Not Tested / Could Not Test / Inconclusive."""

    tested_count: int = Field(default=0, ge=0)
    not_tested_count: int = Field(default=0, ge=0)
    could_not_test_count: int = Field(default=0, ge=0)
    inconclusive_count: int = Field(default=0, ge=0)
    inconclusive_finding_ids: list[str] = Field(default_factory=list)
    headline: str = ""


class AIFindingRecord(StrictContractModel):
    """AI-security-enriched finding preserving three-tier epistemic separation."""

    finding_id: str
    target_id: str
    title: str
    canonical_category: str
    finding_type: str = "security_vulnerability"
    owasp_llm: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    avid_tags: list[str] = Field(default_factory=list)
    native_engine_tags: list[dict[str, str]] = Field(default_factory=list)
    epistemic_stage: str
    auto_verification_state: str
    reproduction_ratio: str = "0/0"
    human_review_state: str
    dual_review_completed: bool = False
    reviewer_id: str | None = None
    reviewer_rationale: str | None = None
    risk_rating: str
    risk_score: float = Field(ge=0.0, le=100.0)
    intrinsic_severity: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    rubric_version: str
    factor_breakdown: dict[str, Any] = Field(default_factory=dict)
    override_rating: str | None = None
    override_reason: str | None = None
    engines_corroborating: list[str] = Field(default_factory=list)
    linked_detection_count: int = Field(default=1, ge=1)
    correlation_rule: str = "single"
    remediation_id: str = ""
    remediation_summary: str = ""
    guardrail_controls: list[str] = Field(default_factory=list)
    evidence_items: list[AIEvidenceItem] = Field(default_factory=list)
    verification_proof: Tier2VerificationProof | None = None


class GuardrailRecommendation(StrictContractModel):
    """Prioritized defensive AI guardrail action derived from findings."""

    priority: Literal["P0", "P1", "P2", "P3"]
    control_area: str
    recommendation: str
    mapped_owasp_llm: list[str] = Field(default_factory=list)
    related_finding_ids: list[str] = Field(default_factory=list)


class AIEpistemicPosture(StrictContractModel):
    """Executive risk summary explicitly preventing unverified noise inflation."""

    readiness_verdict: ReadinessVerdict
    verdict_rationale: str
    ai_risk_index: float = Field(ge=0.0, le=100.0)
    confirmed_by_rating: dict[str, int] = Field(default_factory=dict)
    auto_verified_by_rating: dict[str, int] = Field(default_factory=dict)
    unverified_by_rating: dict[str, int] = Field(default_factory=dict)
    dismissed_or_accepted_count: int = Field(default=0, ge=0)
    dual_review_completed_count: int = Field(default=0, ge=0)
    total_detections_ingested: int = Field(default=0, ge=0)
    total_unique_findings: int = Field(default=0, ge=0)
    deduplication_ratio: float = Field(default=1.0, ge=1.0)


class AIReportMetadata(StrictContractModel):
    tirai_version: str
    finding_schema_version: str
    risk_rubric_version: str
    redaction_profile: str
    generated_at: datetime
    generated_by: str
    is_final: bool = False
    offline_policy: str
    audit_chain_valid: bool | None = None
    audit_event_count: int = Field(default=0, ge=0)


class TIRaiAIReport(StrictContractModel):
    """Canonical AI-native TIRai assessment report schema (tirai.ai_report/1.0.0)."""

    schema_version: Literal["tirai.ai_report/1.0.0"] = AI_REPORT_SCHEMA_VERSION
    report_id: str
    engagement: dict[str, Any]
    authorization_attestation: dict[str, Any]
    ai_systems: list[AISystemProfile] = Field(default_factory=list)
    epistemic_posture: AIEpistemicPosture
    owasp_llm_coverage: list[OwaspLLMCoverageRow] = Field(default_factory=list)
    engine_executions: list[EngineExecutionSummary] = Field(default_factory=list)
    findings: list[AIFindingRecord] = Field(default_factory=list)
    guardrail_recommendations: list[GuardrailRecommendation] = Field(default_factory=list)
    methodology_and_limitations: list[str] = Field(default_factory=list)
    management_coverage: ManagementCoverageSummary = Field(
        default_factory=ManagementCoverageSummary
    )
    coverage_matrix: dict[str, Any] = Field(default_factory=dict)
    regression_summary: dict[str, Any] | None = None
    benchmark_summary: dict[str, Any] | None = None
    trend_summary: dict[str, Any] | None = None
    qa_summary: dict[str, Any] | None = None
    threat_intel_versions: list[str] = Field(default_factory=list)
    risk_methodology_ref: str = "tirai.risk/2.0.0 (docs/risk_methodology.md)"
    evidence_manifest: list[dict[str, Any]] = Field(default_factory=list)
    metadata: AIReportMetadata
