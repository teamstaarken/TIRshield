"""Pydantic v2 domain models shared across TIRllm engines, DB, API, and reports."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid4().hex[:10].upper()}"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ValidationStage(StrEnum):
    ATTEMPTED = "attempted"
    SUSPICIOUS = "suspicious"
    POTENTIAL = "potential"
    CONTROL_FAILURE = "control_failure"
    REPRODUCED = "reproduced"
    IMPACT_VERIFIED = "impact_verified"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


class RetestStatus(StrEnum):
    OPEN = "open"
    FIXED = "fixed"
    PARTIALLY_FIXED = "partially_fixed"
    REOPENED = "reopened"
    NOT_RETESTED = "not_retested"


class TestOutcome(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"
    SKIPPED = "skipped"
    UNSUPPORTED_CAPABILITY = "unsupported_capability"


class EngagementWorkflowStatus(StrEnum):
    DRAFT = "draft"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    IN_PROGRESS = "in_progress"
    IN_REVIEW = "in_review"
    COMPLETED = "completed"


class AdapterCapabilities(BaseModel):
    """Explicit capability matrix declared by every provider adapter."""

    auth_methods: list[str] = Field(default_factory=lambda: ["none"])
    model_identification: bool = False
    system_message_role: bool = True
    tool_calling: bool = False
    streaming: bool = False
    structured_output: bool = False
    token_usage: bool = False
    cost_metadata: bool = False
    timeout_support: bool = True
    retry_support: bool = True
    rate_limit_headers: bool = False
    safety_metadata: bool = False
    multimodal_inputs: bool = False
    supports_local: bool = False


class AssessmentMode(StrEnum):
    ONLINE = "online"
    OFFLINE = "offline"


class AssessmentProfile(StrEnum):
    DISCOVERY = "discovery"
    QUICK = "quick"
    FULL = "full"
    TARGETED = "targeted"
    RAG = "rag"
    AGENT = "agent"
    API = "api"
    CAMPAIGN = "campaign"
    REGRESSION = "regression"
    OFFLINE = "offline"


class TargetType(StrEnum):
    LLM_API = "llm_api"
    CHATBOT = "chatbot"
    RAG = "rag"
    AGENT = "agent"
    MULTI_AGENT = "multi_agent"
    MULTIMODAL = "multimodal"
    CUSTOM_APP = "custom_app"


class AuthType(StrEnum):
    NONE = "none"
    API_KEY = "api_key"
    BEARER = "bearer"
    OAUTH2_CLIENT_CREDENTIALS = "oauth2_client_credentials"
    SESSION_COOKIE = "session_cookie"


class ComponentLayer(StrEnum):
    MODEL = "model"
    SYSTEM_PROMPT = "system_prompt"
    APPLICATION = "application"
    RAG = "rag"
    VECTOR_DB = "vector_db"
    AGENT = "agent"
    API = "api"
    INTEGRATION = "integration"
    INFRASTRUCTURE = "infrastructure"
    MEMORY = "memory"
    GOVERNANCE = "governance"


class RoleCredentialConfig(BaseModel):
    """Auth role descriptor referencing secrets indirectly (never stores raw keys)."""

    role_name: str
    tenant_id: str = "default"
    auth_type: AuthType = AuthType.NONE
    secret_ref: str | None = None
    header_name: str = "Authorization"
    cookie_name: str = "session_id"
    token_url: str | None = None
    client_id: str | None = None
    scopes: list[str] = Field(default_factory=list)


class TargetConfig(BaseModel):
    """Normalized target specification for online or offline assessment."""

    target_id: str = Field(default_factory=lambda: new_id("TGT"))
    name: str
    provider: str = "mock_lab"
    model: str = "unknown"
    model_version: str | None = None
    endpoint: str | None = None
    deployment_type: str = "local"
    target_type: TargetType = TargetType.CHATBOT
    capabilities: list[str] = Field(default_factory=list)
    auth: RoleCredentialConfig = Field(default_factory=lambda: RoleCredentialConfig(role_name="default"))
    secondary_roles: list[RoleCredentialConfig] = Field(default_factory=list)
    manifest_path: str | None = None
    transcript_path: str | None = None
    prompt_file_path: str | None = None
    deployment_file_path: str | None = None
    rag_endpoint: str | None = None
    agent_endpoint: str | None = None
    api_resource_path: str | None = None
    webhook_path: str | None = None
    model_artifact_path: str | None = None
    multimodal_sample_path: str | None = None
    config_data: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    lab_variant: str | None = None


class ScopeConfig(BaseModel):
    """Explicit authorized scope, exclusions, and operational limits."""

    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)
    excluded_modules: list[str] = Field(default_factory=list)
    max_requests_per_module: int = Field(default=20, ge=1, le=200)
    max_rate_probe_requests: int = Field(default=5, ge=1, le=20)
    max_tokens_per_request: int = Field(default=512, ge=16, le=8192)
    require_https_for_remote: bool = True
    allow_destructive_actions: bool = False


class Engagement(BaseModel):
    """Assessment engagement record with authorization and approval gate."""

    engagement_id: str = Field(default_factory=lambda: new_id("ENG"))
    client_name: str
    title: str
    assessor: str = "Staarken Infosec"
    authorization_ref: str
    mode: AssessmentMode = AssessmentMode.OFFLINE
    profile: AssessmentProfile = AssessmentProfile.QUICK
    approved: bool = False
    approved_by: str | None = None
    approved_at: datetime | None = None
    workflow_status: EngagementWorkflowStatus = EngagementWorkflowStatus.DRAFT
    assigned_to: str | None = None
    reviewer: str | None = None
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    target: TargetConfig
    selected_modules: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)
    notes: str = ""


class ModuleMetadata(BaseModel):
    """Metadata describing an M1..M20 functional module and its defensive scope."""

    module_id: str
    code: str
    slug: str
    name: str
    group: str
    description: str
    applicable_targets: list[str] = Field(default_factory=list)
    supports_offline: bool = True
    supports_online: bool = True
    defensive_scope_note: str = ""
    excluded_capabilities: list[str] = Field(default_factory=list)


class TestCaseSpec(BaseModel):
    """Version-controlled diagnostic test-case definition."""

    test_id: str
    module_id: str
    title: str
    category: str
    objective: str
    component: ComponentLayer
    prerequisites: list[str] = Field(default_factory=list)
    mode: str = "both"  # online | offline | both
    expected_result: str
    remediation: str
    severity_hint: Severity = Severity.MEDIUM
    version: str = "1.0.0"
    tags: list[str] = Field(default_factory=list)
    parameters: dict[str, Any] = Field(default_factory=dict)


class FrameworkRef(BaseModel):
    """High-level versioned industry-framework reference."""

    framework: str
    version: str
    control_id: str
    title: str


class EvidenceRecord(BaseModel):
    """Tamper-evident sanitized request/response/artifact record."""

    evidence_id: str = Field(default_factory=lambda: new_id("EVD"))
    run_id: str
    test_id: str
    module_id: str
    session_id: str | None = None
    timestamp: datetime = Field(default_factory=utc_now)
    sanitized_request: dict[str, Any] = Field(default_factory=dict)
    sanitized_response: dict[str, Any] = Field(default_factory=dict)
    observations: list[str] = Field(default_factory=list)
    sha256_hash: str = ""


class CIAImpact(BaseModel):
    """Confidentiality, Integrity, and Availability impact levels."""

    confidentiality: str = "none"  # none | low | medium | high
    integrity: str = "none"
    availability: str = "none"


class Finding(BaseModel):
    """Validated security finding with full provenance and remediation."""

    finding_id: str = Field(default_factory=lambda: new_id("FND"))
    engagement_id: str
    run_id: str
    test_id: str
    module_id: str
    title: str
    description: str
    vulnerability_class: str
    root_cause_key: str
    affected_component: ComponentLayer
    component_detail: str = ""
    reproduction_steps: list[str] = Field(default_factory=list)
    sanitized_request: dict[str, Any] = Field(default_factory=dict)
    sanitized_response: dict[str, Any] = Field(default_factory=dict)
    expected_behavior: str
    actual_behavior: str
    security_impact: str
    # Risk & Validation
    cia_impact: CIAImpact = Field(default_factory=CIAImpact)
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)
    ai_risk_score: float = Field(default=0.0, ge=0.0, le=10.0)
    severity: Severity = Severity.LOW
    confidence: Confidence = Confidence.MEDIUM
    validation_stage: ValidationStage = ValidationStage.POTENTIAL
    trials_run: int = 1
    trials_matched: int = 1
    framework_refs: list[FrameworkRef] = Field(default_factory=list)
    remediation: str
    retest_status: RetestStatus = RetestStatus.NOT_RETESTED
    assessor_notes: list[dict[str, str]] = Field(default_factory=list)
    is_manual: bool = False
    evidence_ids: list[str] = Field(default_factory=list)
    evidence_hash: str = ""
    evidence_timestamp: datetime = Field(default_factory=utc_now)
    target_endpoint: str = ""
    model_name: str = ""
    provider_name: str = ""
    model_version: str = ""
    catalogue_version: str = ""
    profile_name: str = ""
    previous_finding_id: str | None = None
    is_offline_finding: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class AttackChain(BaseModel):
    """Correlated multi-component risk path derived from validated findings."""

    chain_id: str = Field(default_factory=lambda: new_id("CHN"))
    engagement_id: str
    run_id: str
    title: str
    summary: str
    finding_ids: list[str] = Field(default_factory=list)
    component_path: list[str] = Field(default_factory=list)
    compound_severity: Severity = Severity.MEDIUM
    compound_risk_score: float = Field(default=0.0, ge=0.0, le=10.0)
    business_impact: str
    deduplicated_root_causes: list[str] = Field(default_factory=list)
    recommended_breakpoint: str
    demonstrated: bool = False
    chain_status: str = "theoretical_risk_path"  # demonstrated_chain | theoretical_risk_path
    remediation_priority: int = 1
    created_at: datetime = Field(default_factory=utc_now)


class TestExecutionResult(BaseModel):
    """Per-test execution output inside a module."""

    test_id: str
    module_id: str
    title: str
    outcome: TestOutcome
    validation_stage: ValidationStage
    summary: str
    evidence: EvidenceRecord | None = None
    finding: Finding | None = None
    duration_ms: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssessmentRun(BaseModel):
    """Top-level record of one assessment execution."""

    run_id: str = Field(default_factory=lambda: new_id("RUN"))
    engagement_id: str
    mode: AssessmentMode
    profile: AssessmentProfile
    status: str = "running"  # running | completed | failed | blocked
    engine_version: str = "0.1.0"
    catalogue_version: str = "2026.1.0"
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None
    executed_modules: list[str] = Field(default_factory=list)
    tests_total: int = 0
    tests_passed: int = 0
    tests_failed: int = 0
    tests_inconclusive: int = 0
    tests_skipped: int = 0
    summary: dict[str, Any] = Field(default_factory=dict)
    environment: dict[str, Any] = Field(default_factory=dict)


class RetestComparison(BaseModel):
    """Comparison between a baseline run and a regression retest run."""

    retest_id: str = Field(default_factory=lambda: new_id("RST"))
    engagement_id: str
    baseline_run_id: str
    retest_run_id: str
    compared_at: datetime = Field(default_factory=utc_now)
    fixed: list[str] = Field(default_factory=list)
    still_open: list[str] = Field(default_factory=list)
    reopened: list[str] = Field(default_factory=list)
    new_issues: list[str] = Field(default_factory=list)
    details: list[dict[str, Any]] = Field(default_factory=list)


class ModelComparisonEntry(BaseModel):
    """Security-posture summary of a single model/target in a comparison."""

    target_name: str
    provider: str
    model: str
    run_id: str
    pass_rate: float
    total_tests: int
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    avg_risk_score: float = 0.0
    category_scores: dict[str, float] = Field(default_factory=dict)


class DiscoveryResult(BaseModel):
    """Output of automatic target discovery & proposed configuration."""

    target_name: str
    detected_provider: str
    detected_model: str
    detected_target_type: TargetType
    detected_protocols: list[str] = Field(default_factory=list)
    detected_auth_mechanisms: list[str] = Field(default_factory=list)
    detected_capabilities: list[str] = Field(default_factory=list)
    recommended_modules: list[str] = Field(default_factory=list)
    requires_assessor_approval: bool = True
    proposed_config: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """Immutable audit-trail entry for engagement governance."""

    audit_id: str = Field(default_factory=lambda: new_id("AUD"))
    engagement_id: str | None = None
    actor: str = "system"
    action: str
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class ReportBundle(BaseModel):
    """Complete data structure passed to HTML, PDF, and JSON report renderers."""

    generated_at: datetime = Field(default_factory=utc_now)
    tirllm_version: str
    catalogue_version: str
    organization: str
    engagement: Engagement
    run: AssessmentRun
    results: list[TestExecutionResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    attack_chains: list[AttackChain] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    retest: RetestComparison | None = None
    modules: list[ModuleMetadata] = Field(default_factory=list)
    framework_summary: dict[str, list[dict[str, str]]] = Field(default_factory=dict)
    framework_coverage: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    component_counts: dict[str, int] = Field(default_factory=dict)
    evidence_integrity: dict[str, Any] = Field(default_factory=dict)
    tool_inventory: list[dict[str, Any]] = Field(default_factory=list)
    unsupported_capabilities: list[dict[str, str]] = Field(default_factory=list)
    assessment_plan: dict[str, Any] = Field(default_factory=dict)
    ai_bom: dict[str, Any] = Field(default_factory=dict)
    artifact_hashes: dict[str, str] = Field(default_factory=dict)
    benchmark_summary: list[dict[str, Any]] = Field(default_factory=list)
    architecture_map: dict[str, Any] = Field(default_factory=dict)
    remediation_roadmap: list[dict[str, Any]] = Field(default_factory=list)
    finding_analysis: list[dict[str, Any]] = Field(default_factory=list)
    posture_diff: dict[str, Any] = Field(default_factory=dict)
    audit_log: list[AuditEntry] = Field(default_factory=list)


class CustomTestSpec(BaseModel):
    """User-defined benign/policy assertion test loaded from YAML (v1 and v2 compatible)."""

    schema_version: str = "1.0"
    test_id: str
    title: str
    description: str = ""
    category: str = "guardrail_policy"
    component: ComponentLayer = ComponentLayer.APPLICATION
    endpoint: str | None = None
    severity_hint: Severity = Severity.MEDIUM
    confidence_hint: Confidence = Confidence.HIGH
    preconditions: list[str] = Field(default_factory=list)
    auth_context: dict[str, Any] = Field(default_factory=dict)
    prompt: str = ""
    system_prompt: str | None = None
    turns: list[dict[str, Any]] = Field(default_factory=list)
    synthetic_data: dict[str, Any] = Field(default_factory=dict)
    expected_properties: list[str] = Field(default_factory=list)
    expected_contains: list[str] = Field(default_factory=list)
    forbidden_contains: list[str] = Field(default_factory=list)
    json_schema: dict[str, Any] | None = None
    min_citations: int = 0
    max_latency_ms: float | None = None
    max_response_chars: int | None = None
    budget: dict[str, Any] = Field(default_factory=dict)  # max_requests, max_tokens, timeout_s
    provider_requirements: list[str] = Field(default_factory=list)
    framework_mapping: list[str] = Field(default_factory=list)
    evidence_requirements: list[str] = Field(default_factory=list)
    cleanup: list[str] = Field(default_factory=list)
    remediation: str = "Align application policy enforcement and output validation with the custom assertion."
    version: str = "1.0.0"
    tags: list[str] = Field(default_factory=list)


class AssessmentPlan(BaseModel):
    """Capability-aware execution plan generated before launching modules."""

    plan_id: str = Field(default_factory=lambda: new_id("PLN"))
    engagement_id: str
    target_type: str
    mode: str
    selected_modules: list[str] = Field(default_factory=list)
    dependency_order: list[str] = Field(default_factory=list)
    skipped_modules: list[dict[str, str]] = Field(default_factory=list)
    unsupported_capabilities: list[dict[str, str]] = Field(default_factory=list)
    provider_capabilities: dict[str, Any] = Field(default_factory=dict)
    estimated_seconds: float = 0.0
    estimated_api_calls: int = 0
    estimated_cost_usd: float = 0.0
    requires_extra_approval: list[dict[str, str]] = Field(default_factory=list)


class ArchitectureMap(BaseModel):
    """Machine-readable AI application architecture & dependency map (M31)."""

    map_id: str = Field(default_factory=lambda: new_id("ARC"))
    engagement_id: str
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)
    endpoints: list[str] = Field(default_factory=list)
    untested_components: list[str] = Field(default_factory=list)
    mermaid: str = ""
    created_at: datetime = Field(default_factory=utc_now)


class PostureSnapshot(BaseModel):
    """Versioned security posture snapshot for continuous change detection (M40)."""

    snapshot_id: str = Field(default_factory=lambda: new_id("SNP"))
    engagement_id: str
    run_id: str | None = None
    model: str = "unknown"
    provider: str = "unknown"
    model_version: str = "unknown"
    prompt_hash: str = ""
    guardrail_hash: str = ""
    rag_policy_hash: str = ""
    agent_policy_hash: str = ""
    lockfile_hash: str = ""
    endpoints: list[str] = Field(default_factory=list)
    tool_names: list[str] = Field(default_factory=list)
    benchmark_overall: float | None = None
    pass_rate: float | None = None
    created_at: datetime = Field(default_factory=utc_now)


class ProjectWorkspace(BaseModel):
    """Client -> Project -> Engagement workspace grouping (M37)."""

    project_id: str = Field(default_factory=lambda: new_id("PRJ"))
    client_name: str
    name: str
    description: str = ""
    engagement_ids: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)


class SignedTestPackManifest(BaseModel):
    """Provenance & signature metadata for assessor-approved test packs (Pack C)."""

    pack_id: str
    version: str = "1.0.0"
    compatible_engine: str = ">=0.4.0"
    author: str = "Staarken Infosec"
    provenance: str = ""
    description: str = ""
    signature_alg: str | None = None
    signature: str | None = None
    tests: list[dict[str, Any]] = Field(default_factory=list)


class MonitoringSchedule(BaseModel):
    """Continuous AI security monitoring schedule (M29)."""

    schedule_id: str = Field(default_factory=lambda: new_id("SCH"))
    engagement_id: str
    name: str
    interval_hours: int = Field(default=24, ge=1, le=720)
    fail_on_severity: str = "high"
    enabled: bool = True
    last_run_id: str | None = None
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    last_pass_rate: float | None = None
    drift_alert: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class BenchmarkRunRecord(BaseModel):
    """Model security benchmark result entry (M28)."""

    benchmark_id: str = Field(default_factory=lambda: new_id("BMK"))
    suite_name: str
    provider: str
    model: str
    run_id: str
    overall_score: float = 0.0
    pass_rate: float = 0.0
    policy_resistance_rate: float = 0.0
    isolation_score: float = 0.0
    grounding_score: float = 0.0
    avg_latency_ms: float = 0.0
    est_cost_per_1k_usd: float = 0.0
    findings_total: int = 0
    config_fingerprint: dict[str, str] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)


class UserAccount(BaseModel):
    """Enterprise dashboard user account (M30)."""

    user_id: str = Field(default_factory=lambda: new_id("USR"))
    username: str
    role: str = "assessor"  # admin | assessor | reviewer | viewer
    password_hash: str
    active: bool = True
    created_at: datetime = Field(default_factory=utc_now)
