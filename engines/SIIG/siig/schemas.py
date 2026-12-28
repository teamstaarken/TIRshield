"""Pydantic v2 data models for SIIG (person + organization OSINT & monitoring)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

EntityType = Literal[
    "phone",
    "email",
    "username",
    "domain",
    "company",
    "cin",
    "gstin",
    "service",
    "news",
    "regulatory",
    "record",
]
AdapterState = Literal[
    "pending",
    "running",
    "completed",
    "partial",
    "skipped",
    "unavailable",
    "timed_out",
    "error",
    "stub",
]
CorrelationRelation = Literal[
    "derived_handle",
    "cross_tool_match",
    "shared_profile_hint",
    "shared_domain_context",
    "organization_domain",
    "company_registration",
    "tax_registration",
    "lookalike_risk",
    "exposed_service",
    "code_or_leak_mention",
    "news_or_regulatory_mention",
    "shared_target_scan",
]
CoverageState = Literal[
    "checked_api",
    "checked_offline",
    "checked_manual_link",
    "login_walled_manual",
    "api_key_required",
    "rate_limited_or_timeout",
    "skipped_opsec",
    "stub",
]


def utc_now() -> datetime:
    """Return timezone-aware current UTC timestamp."""
    return datetime.now(timezone.utc)


class PhoneInfo(BaseModel):
    """Normalized telephone metadata extracted via SIIG native phone parser."""

    model_config = ConfigDict(extra="forbid")

    raw: str
    e164: str
    international: str
    national: str
    rfc3966: str = ""
    country_code: str = Field(..., description="Digits-only calling code, e.g. '91'.")
    national_number: str = Field(..., description="Digits-only subscriber number.")
    region_code: str | None = None
    location: str | None = None
    carrier: str | None = None
    timezones: list[str] = Field(default_factory=list)
    line_type: str = "UNKNOWN"
    is_valid: bool
    is_possible: bool


class EmailInfo(BaseModel):
    """Validated email representation with MX status and pivot handles."""

    model_config = ConfigDict(extra="forbid")

    raw: str
    normalized: str
    local_part: str
    domain: str
    email_prefix: str = Field(..., description="Normalized base handle before any '+tag'.")
    candidate_usernames: list[str] = Field(default_factory=list)
    is_role_prefix: bool = False
    is_valid: bool = True
    mx_checked: bool = False
    mx_valid: bool | None = None
    mx_records: list[str] = Field(default_factory=list)
    mx_error: str | None = None


class DomainInfo(BaseModel):
    """Normalized target domain for external attack surface & web recon."""

    model_config = ConfigDict(extra="forbid")

    raw: str
    normalized: str
    apex_label: str
    tld: str
    lookalike_candidates: list[str] = Field(default_factory=list)


class CinInfo(BaseModel):
    """Validated Indian Corporate Identity Number (MCA 21-char identifier)."""

    model_config = ConfigDict(extra="forbid")

    raw: str
    cin: str
    listing_status: str
    nic_code: str
    state_code: str
    incorporation_year: int
    company_type: str
    roc_number: str


class GstinInfo(BaseModel):
    """Validated Indian 15-char GSTIN with checksum verification & embedded PAN."""

    model_config = ConfigDict(extra="forbid")

    raw: str
    gstin: str
    state_code: str
    state_name: str
    pan: str
    taxpayer_type: str
    entity_number: str
    checksum_valid: bool


class CompanyInfo(BaseModel):
    """Normalized organization profile combining company name, domain, CIN, and GSTIN."""

    model_config = ConfigDict(extra="forbid")

    raw_name: str | None = None
    normalized_name: str | None = None
    core_name: str | None = None
    candidate_handles: list[str] = Field(default_factory=list)
    cin: CinInfo | None = None
    gstin: GstinInfo | None = None


class ProfileSeedInfo(BaseModel):
    """Normalized analyst-provided public profile URL seed."""

    model_config = ConfigDict(extra="forbid")

    raw_url: str
    url: str
    platform: str
    handle: str | None = None


class TargetInput(BaseModel):
    """Normalized scan target for persons and/or organizations."""

    model_config = ConfigDict(extra="forbid")

    phone: PhoneInfo | None = None
    email: EmailInfo | None = None
    domain: DomainInfo | None = None
    company: CompanyInfo | None = None
    profile_urls: list[ProfileSeedInfo] = Field(default_factory=list)
    manual_usernames: list[str] = Field(default_factory=list)
    default_region: str = "IN"
    pivot_username: bool = True

    @model_validator(mode="after")
    def _require_at_least_one_target(self) -> TargetInput:
        has_company = self.company is not None and any(
            [
                self.company.normalized_name,
                self.company.cin is not None,
                self.company.gstin is not None,
            ]
        )
        if (
            self.phone is None
            and self.email is None
            and self.domain is None
            and not has_company
            and not self.profile_urls
            and not self.manual_usernames
        ):
            raise ValueError(
                "Provide at least one target: phone, email, domain, company_name, cin, gstin, or profile_url."
            )
        return self

    @property
    def email_prefix(self) -> str | None:
        return self.email.email_prefix if self.email else None

    @property
    def effective_domain(self) -> str | None:
        """Return explicit target domain, or custom email domain if non-webmail."""
        if self.domain is not None:
            return self.domain.normalized
        return self.email.domain if self.email is not None else None

    @property
    def company_name(self) -> str | None:
        return self.company.normalized_name if self.company else None

    @property
    def all_candidate_usernames(self) -> list[str]:
        """Return ordered unique handles: manual overrides, profile seeds, email prefix, company handles."""
        merged: list[str] = []
        for h in self.manual_usernames:
            clean = h.strip().lstrip("@").lower()
            if clean and clean not in merged:
                merged.append(clean)
        for seed in self.profile_urls:
            if seed.handle:
                clean = seed.handle.strip().lstrip("@").lower()
                if clean and clean not in merged:
                    merged.append(clean)
        if self.pivot_username and self.email is not None:
            for h in self.email.candidate_usernames:
                clean = h.strip().lower()
                if clean and clean not in merged:
                    merged.append(clean)
        if self.pivot_username and self.company is not None:
            for h in self.company.candidate_handles:
                clean = h.strip().lower()
                if clean and clean not in merged:
                    merged.append(clean)
        return merged

    @property
    def target_types(self) -> list[str]:
        types: list[str] = []
        if self.phone is not None:
            types.append("phone")
        if self.email is not None:
            types.append("email")
        if self.domain is not None:
            types.append("domain")
        if self.company is not None:
            if self.company.normalized_name:
                types.append("company")
            if self.company.cin is not None:
                types.append("cin")
            if self.company.gstin is not None:
                types.append("gstin")
        if self.profile_urls:
            types.append("profile_url")
        if self.manual_usernames:
            types.append("username")
        return types


class Finding(BaseModel):
    """Unified finding schema with provenance and two-signal match state."""

    model_config = ConfigDict(extra="forbid")

    entity_type: EntityType
    source_tool: str
    platform: str
    exists: bool | None = None
    url: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    timestamp: datetime = Field(default_factory=utc_now)
    data_date: datetime | str | None = None
    signals: list[str] = Field(default_factory=list)
    corroborated: bool = True
    error: str | None = None


class AdapterStatus(BaseModel):
    """Execution telemetry and outcome for one collector adapter."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    status: AdapterState
    duration_ms: float = 0.0
    findings_count: int = 0
    positive_count: int = 0
    error_count: int = 0
    message: str | None = None


class AdapterResult(BaseModel):
    """Return envelope for every BaseAdapter.collect() call."""

    model_config = ConfigDict(extra="forbid")

    adapter_name: str
    status: AdapterStatus
    findings: list[Finding] = Field(default_factory=list)


class CorrelationLink(BaseModel):
    """Explicit relationship discovered or derived across entities and tools."""

    model_config = ConfigDict(extra="forbid")

    source_entity: str
    target_entity: str
    relation: CorrelationRelation
    platforms: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    verified: bool = True
    signal_count: int = 1
    evidence: str


class GraphNode(BaseModel):
    """Node in the SIIG entity relationship graph."""

    model_config = ConfigDict(extra="forbid")

    id: str
    label: str
    entity_type: str
    verified: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Directed or contextual edge in the SIIG entity relationship graph."""

    model_config = ConfigDict(extra="forbid")

    source: str
    target: str
    relation: str
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    verified: bool = True
    evidence: str = ""


class RelationshipGraph(BaseModel):
    """Serializable entity-relationship graph connecting domains, companies, handles & records."""

    model_config = ConfigDict(extra="forbid")

    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class CandidateNameCluster(BaseModel):
    """Ranked identity candidate clustered across Stage 1 and Stage 2 platforms."""

    model_config = ConfigDict(extra="forbid")

    canonical_name: str
    variants: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    source_urls: list[str] = Field(default_factory=list)
    designations: list[str] = Field(default_factory=list)
    locations: list[str] = Field(default_factory=list)
    source_count: int = 1
    confidence: float = Field(default=0.35, ge=0.0, le=1.0)
    tier: Literal["High", "Medium", "Low"] = "Low"


class ScanSummary(BaseModel):
    """Aggregated counts across a completed scan."""

    model_config = ConfigDict(extra="forbid")

    total_findings: int = 0
    positive_findings: int = 0
    corroborated_findings: int = 0
    uncorroborated_findings: int = 0
    negative_findings: int = 0
    metadata_findings: int = 0
    error_findings: int = 0
    tools_run: int = 0
    tools_succeeded: int = 0
    tools_with_errors: int = 0
    correlations_count: int = 0
    graph_nodes_count: int = 0
    graph_edges_count: int = 0
    findings_by_tool: dict[str, int] = Field(default_factory=dict)
    findings_by_entity: dict[str, int] = Field(default_factory=dict)
    candidate_names_count: int = 0


class CoverageItem(BaseModel):
    """Explicit platform/capability coverage disclosure for analysts and clients."""

    model_config = ConfigDict(extra="forbid")

    platform: str
    category: str
    coverage_status: CoverageState
    url: str | None = None
    note: str = ""


class ScanReport(BaseModel):
    """Complete standardized output produced by SIIG."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str
    siig_version: str
    organization: str = "Staarken Infosec"
    tool_name: str = "SIIG — Staarken Infosec Information Gathering"
    started_at: datetime
    completed_at: datetime
    duration_ms: float
    target: TargetInput
    input_hash: str
    candidate_names: list[CandidateNameCluster] = Field(default_factory=list)
    offline_mode: bool = False
    opsec_hash_only: bool = False
    redacted: bool = False
    tool_statuses: list[AdapterStatus] = Field(default_factory=list)
    coverage_matrix: list[CoverageItem] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    correlations: list[CorrelationLink] = Field(default_factory=list)
    graph: RelationshipGraph = Field(default_factory=RelationshipGraph)
    summary: ScanSummary
    raw_findings_sha256: str


class ScanRequest(BaseModel):
    """HTTP API request body to start a SIIG scan."""

    model_config = ConfigDict(extra="forbid")

    phone: str | None = None
    email: str | None = None
    domain: str | None = None
    company_name: str | None = None
    cin: str | None = None
    gstin: str | None = None
    profile_urls: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    region: str = "IN"
    check_mx: bool = True
    check_rdap: bool = True
    pivot_username: bool = True
    enable_dns_bruteforce: bool = True
    enable_lookalike: bool = True
    max_pivot_hops: int = Field(default=2, ge=0, le=3)
    offline: bool = False
    opsec_hash_only: bool = False
    redact: bool = False

    @model_validator(mode="before")
    @classmethod
    def _coerce_usernames(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            for field_name in ("usernames", "profile_urls"):
                if isinstance(data.get(field_name), str):
                    raw = data[field_name]
                    data[field_name] = [
                        part.strip()
                        for part in raw.replace("\n", ",").replace(";", ",").split(",")
                        if part.strip()
                    ]
        return data

    @model_validator(mode="after")
    def _validate_non_empty(self) -> ScanRequest:
        for attr in ("phone", "email", "domain", "company_name", "cin", "gstin"):
            val = (getattr(self, attr) or "").strip()
            setattr(self, attr, val or None)
        if not any(
            (
                self.phone,
                self.email,
                self.domain,
                self.company_name,
                self.cin,
                self.gstin,
                self.profile_urls,
                self.usernames,
            )
        ):
            raise ValueError(
                "Provide at least one target: phone, email, domain, company_name, cin, gstin, or profile_url."
            )
        self.region = (self.region or "IN").strip().upper() or "IN"
        return self


class MonitorConfig(BaseModel):
    """Saved target definition for scheduled SIIG monitoring & diff alerting."""

    model_config = ConfigDict(extra="forbid")

    monitor_id: str
    name: str
    phone: str | None = None
    email: str | None = None
    domain: str | None = None
    company_name: str | None = None
    cin: str | None = None
    gstin: str | None = None
    usernames: list[str] = Field(default_factory=list)
    region: str = "IN"
    interval_hours: int = Field(default=24, ge=1, le=720)
    enabled: bool = True
    created_at: datetime = Field(default_factory=utc_now)
    last_run_at: datetime | None = None
    last_scan_id: str | None = None
    last_alert_count: int = 0


class MonitorAlert(BaseModel):
    """Single new-finding alert generated when a scheduled re-scan detects changes."""

    model_config = ConfigDict(extra="forbid")

    category: Literal["lookalike_domain", "leak_or_code", "news_or_regulatory", "attack_surface", "social_or_web"]
    severity: Literal["high", "medium", "info"]
    platform: str
    title: str
    url: str | None = None
    evidence: str = ""
    detected_at: datetime = Field(default_factory=utc_now)


class MonitorRunResult(BaseModel):
    """Summary returned when running a scheduled monitor check."""

    model_config = ConfigDict(extra="forbid")

    monitor_id: str
    monitor_name: str
    scan_id: str
    previous_scan_id: str | None = None
    is_baseline: bool = False
    alerts: list[MonitorAlert] = Field(default_factory=list)
    checked_at: datetime = Field(default_factory=utc_now)


class DoctorCheck(BaseModel):
    """Single environment preflight verification item."""

    model_config = ConfigDict(extra="forbid")

    name: str
    category: Literal["runtime", "dependency", "compliance", "storage", "optional"]
    status: Literal["ok", "warn", "fail"]
    detail: str


class DoctorReport(BaseModel):
    """Complete preflight report returned by `siig doctor` and `/api/doctor`."""

    model_config = ConfigDict(extra="forbid")

    ready: bool
    python_version: str
    executable: str
    siig_version: str
    checks: list[DoctorCheck] = Field(default_factory=list)
