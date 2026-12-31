"""Canonical Pydantic v2 data models for TIRshield."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field

IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def ist_now_iso() -> str:
    """Return current Indian Standard Time (UTC+05:30) as ISO-8601 string."""
    return datetime.now(IST).isoformat()


def utc_now_iso() -> str:
    """Backwards-compatible alias emitting IST (+05:30) timestamps across TIRshield."""
    return ist_now_iso()


def format_ist(raw: str | None) -> str:
    """Convert an ISO-8601 UTC/offset timestamp string into 'DD MMM YYYY, HH:MM:SS IST'."""
    if not raw:
        return ""
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(IST).strftime("%d %b %Y, %H:%M:%S IST")
    except ValueError:
        return str(raw)


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_RANK: dict[str, int] = {
    Severity.CRITICAL.value: 4,
    Severity.HIGH.value: 3,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 1,
    Severity.INFO.value: 0,
}


class EngineExecutionMode(str, Enum):
    CLI_SUBPROCESS = "cli_subprocess"
    HTTP_SERVICE = "http_service"
    HYBRID = "hybrid"


class EngineStatus(str, Enum):
    READY = "ready"
    DEGRADED = "degraded"
    BROKEN_VENV = "broken_venv"
    MISSING_VENV = "missing_venv"
    OFFLINE_SERVICE = "offline_service"
    MISSING_DIR = "missing_dir"
    REMOTE_READY = "remote_ready"


class JobStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RunStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class FindingStatus(str, Enum):
    OPEN = "Open"
    CONFIRMED = "Confirmed"
    POTENTIAL = "Potential"
    FALSE_POSITIVE = "False Positive"
    NEEDS_REVIEW = "Needs Review"
    ACCEPTED_RISK = "Accepted Risk"
    SUPPRESSED = "Suppressed"
    FIXED = "Fixed"
    INFORMATIONAL = "Informational"


class EngineHealth(BaseModel):
    engine_id: str
    display_name: str
    category: str
    execution_mode: EngineExecutionMode
    status: EngineStatus
    available: bool
    directory_exists: bool
    directory_path: str
    interpreter_path: str | None = None
    executable_path: str | None = None
    service_url: str | None = None
    version: str | None = None
    worker_mode: str = "local"
    supports_offline: bool = True
    supports_remote_worker: bool = False
    details: str = ""
    remediation: str | None = None


class ArtifactRecord(BaseModel):
    id: str
    engagement_id: str
    original_name: str
    stored_path: str
    extension: str
    size_bytes: int
    sha256: str
    detected_kind: str
    created_at: str = Field(default_factory=utc_now_iso)


class EngagementRecord(BaseModel):
    id: str
    name: str
    client: str = "Authorized Client"
    scope_summary: str = ""
    authorized: bool = False
    auth_reference: str = ""
    offline_mode: bool = True
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class RoutingDecision(BaseModel):
    engine_id: str
    display_name: str
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    matched_artifacts: list[str] = Field(default_factory=list)
    matched_targets: list[str] = Field(default_factory=list)
    parameters: dict[str, Any] = Field(default_factory=dict)


class RoutingPlan(BaseModel):
    prompt: str
    offline_mode: bool = True
    authorized: bool = False
    extracted_urls: list[str] = Field(default_factory=list)
    extracted_domains: list[str] = Field(default_factory=list)
    extracted_ips: list[str] = Field(default_factory=list)
    extracted_emails: list[str] = Field(default_factory=list)
    extracted_phones: list[str] = Field(default_factory=list)
    extracted_db_targets: list[str] = Field(default_factory=list)
    extracted_cloud_scopes: list[str] = Field(default_factory=list)
    decisions: list[RoutingDecision] = Field(default_factory=list)
    planner_note: str = ""
    ai_assisted: bool = False


class UnifiedFinding(BaseModel):
    uid: str
    engagement_id: str
    run_id: str
    job_id: str
    engine_id: str
    engine_finding_id: str = ""
    title: str
    severity: Severity = Severity.INFO
    cvss_score: float | None = None
    status: FindingStatus = FindingStatus.OPEN
    category: str = ""
    asset: str = ""
    location: str = ""
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    cwe_ids: list[str] = Field(default_factory=list)
    compliance_refs: list[str] = Field(default_factory=list)
    correlated_engines: list[str] = Field(default_factory=list)
    occurrence_count: int = 1
    affected_locations: list[str] = Field(default_factory=list)
    poc_preconditions: str = ""
    poc_command: str = ""
    poc_expected: str = ""
    poc_observed: str = ""
    reproduction_sequence: list[str] = Field(default_factory=list)
    retest_procedure: str = ""
    remediation_example: str = ""
    confidence: str = ""
    rule_version: str = ""
    artifact_kind: str = ""
    cvss_vector: str = ""
    fingerprint: str = ""
    severity_rationale: str = ""
    source_to_sink: str = ""
    security_controls_observed: str = ""
    lifecycle_status: str = ""
    owner: str = ""
    target_date: str = ""
    references: list[str] = Field(default_factory=list)
    evidence_hash: str = ""
    raw_source_file: str = ""
    analyst_note: str = ""
    created_at: str = Field(default_factory=utc_now_iso)


class JobRecord(BaseModel):
    id: str
    run_id: str
    engagement_id: str
    engine_id: str
    display_name: str
    phase: int = 3
    phase_label: str = ""
    status: JobStatus = JobStatus.QUEUED
    worker_node: str = "local"
    command_preview: str = ""
    exit_code: int | None = None
    duration_ms: int = 0
    finding_count: int = 0
    stdout_tail: str = ""
    stderr_tail: str = ""
    report_paths: list[str] = Field(default_factory=list)
    error_message: str = ""
    started_at: str | None = None
    completed_at: str | None = None


class RunRecord(BaseModel):
    id: str
    engagement_id: str
    prompt: str
    offline_mode: bool = True
    authorized: bool = False
    selected_engines: list[str] = Field(default_factory=list)
    routing_plan: dict[str, Any] = Field(default_factory=dict)
    workflow_plan: dict[str, Any] = Field(default_factory=dict)
    status: RunStatus = RunStatus.QUEUED
    ai_summary: str = ""
    ai_provider: str = ""
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)
    completed_at: str | None = None


class JobExecutionSpec(BaseModel):
    job_id: str
    run_id: str
    engagement_id: str
    client: str = "Authorized Client"
    prompt: str
    offline_mode: bool = True
    authorized: bool = False
    auth_reference: str = ""
    artifacts: list[ArtifactRecord] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)
    parameters: dict[str, Any] = Field(default_factory=dict)
    prior_findings: list[dict[str, Any]] = Field(default_factory=list)
    prior_jobs: list[dict[str, Any]] = Field(default_factory=list)
    workflow_plan: dict[str, Any] = Field(default_factory=dict)
    phase_context: dict[str, Any] = Field(default_factory=dict)


class AdapterExecutionResult(BaseModel):
    status: JobStatus
    worker_node: str = "local"
    command_preview: str = ""
    exit_code: int | None = None
    duration_ms: int = 0
    stdout_tail: str = ""
    stderr_tail: str = ""
    report_paths: list[str] = Field(default_factory=list)
    findings: list[UnifiedFinding] = Field(default_factory=list)
    summary_text: str = ""
    error_message: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class CreateEngagementRequest(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    client: str = Field(default="Authorized Client", max_length=160)
    scope_summary: str = Field(default="", max_length=2000)
    authorized: bool = False
    auth_reference: str = Field(default="", max_length=200)
    offline_mode: bool = True


class UpdateEngagementRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    client: str | None = Field(default=None, max_length=160)
    scope_summary: str | None = Field(default=None, max_length=2000)
    authorized: bool | None = None
    auth_reference: str | None = Field(default=None, max_length=200)
    offline_mode: bool | None = None


class RoutePreviewRequest(BaseModel):
    prompt: str = Field(default="", max_length=8000)
    artifact_ids: list[str] = Field(default_factory=list)
    offline_mode: bool = True
    authorized: bool = False
    use_ai: bool = False


class CreateRunRequest(BaseModel):
    prompt: str = Field(default="", max_length=8000)
    artifact_ids: list[str] = Field(default_factory=list)
    engine_ids: list[str] | None = None
    include_llm_synthesis: bool = True
    offline_mode: bool = True
    authorized: bool = False
    engine_params: dict[str, dict[str, Any]] = Field(default_factory=dict)


class ValidatePathRequest(BaseModel):
    path: str = Field(min_length=1, max_length=1000)
    expect: str = Field(default="any", pattern="^(any|file|dir)$")


class WorkflowPlanRequest(BaseModel):
    engine_ids: list[str] = Field(default_factory=list)
    include_llm_synthesis: bool = True
    engine_params: dict[str, dict[str, Any]] = Field(default_factory=dict)
    offline_mode: bool = True


class UpdateFindingRequest(BaseModel):
    status: FindingStatus
    analyst_note: str | None = Field(default=None, max_length=2000)
