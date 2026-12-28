"""Canonical data models for TIRdb database security assessments."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class DatabaseEngine(str, Enum):
    MYSQL = "mysql"
    MARIADB = "mariadb"
    POSTGRESQL = "postgresql"
    MSSQL = "mssql"
    ORACLE = "oracle"
    MONGODB = "mongodb"
    SQLITE = "sqlite"
    # Extensible Section 2.2 platforms
    REDIS = "redis"
    DB2 = "db2"
    CASSANDRA = "cassandra"
    ELASTICSEARCH = "elasticsearch"
    AWS_RDS = "aws_rds"
    AZURE_SQL = "azure_sql"
    GCP_CLOUD_SQL = "gcp_cloud_sql"


INITIAL_ENGINES: tuple[DatabaseEngine, ...] = (
    DatabaseEngine.MYSQL,
    DatabaseEngine.MARIADB,
    DatabaseEngine.POSTGRESQL,
    DatabaseEngine.MSSQL,
    DatabaseEngine.ORACLE,
    DatabaseEngine.MONGODB,
    DatabaseEngine.SQLITE,
)

EXTENSIBLE_ENGINES: tuple[DatabaseEngine, ...] = (
    DatabaseEngine.REDIS,
    DatabaseEngine.DB2,
    DatabaseEngine.CASSANDRA,
    DatabaseEngine.ELASTICSEARCH,
    DatabaseEngine.AWS_RDS,
    DatabaseEngine.AZURE_SQL,
    DatabaseEngine.GCP_CLOUD_SQL,
)


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class AssessmentType(str, Enum):
    BLACK_BOX = "black-box"
    GREY_BOX = "grey-box"
    WHITE_BOX = "white-box"


class AuthProfile(str, Enum):
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"
    LOW_PRIVILEGE = "low-privilege"
    ADMIN = "admin"


class ValidationStatus(str, Enum):
    CONFIRMED = "Confirmed"
    CONFIRMED_AFFECTED = "Confirmed Affected"
    SUSPECTED = "Suspected"
    POTENTIALLY_AFFECTED = "Potentially Affected"
    NOT_AFFECTED = "Not Affected"
    MITIGATED = "Mitigated"
    UNABLE_TO_DETERMINE = "Unable to Determine"
    INCONCLUSIVE = "Inconclusive"
    FALSE_POSITIVE = "False Positive"


class RetestStatus(str, Enum):
    OPEN = "Open"
    FIXED = "Fixed"
    PARTIALLY_FIXED = "Partially Fixed"
    RISK_ACCEPTED = "Risk Accepted"


class ServiceStatus(str, Enum):
    OPEN = "Open"
    CLOSED = "Closed"
    FILTERED = "Filtered"


class ExposureScope(str, Enum):
    INTERNAL = "Internal"
    EXTERNAL = "External"


class AuthRequirementStatus(str, Enum):
    REQUIRED = "Required"
    NOT_REQUIRED = "Not required"
    UNKNOWN = "Unknown"


EnvironmentTier = Literal["development", "testing", "staging", "production"]


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class EngagementRecord(BaseModel):
    """Formal engagement governance record (SOW Section 5.1)."""

    engagement_id: str = Field(..., min_length=3, max_length=64)
    client_name: str = Field(default="Internal Assessment Client")
    project_name: str = Field(default="Database Security Assessment")
    tester_name: str = Field(default="Security Assessment Team")
    start_date: str = Field(default_factory=lambda: datetime.now(UTC).strftime("%Y-%m-%d"))
    end_date: str = Field(default="")
    authorized_targets: list[str] = Field(default_factory=list)
    approved_database_types: list[str] = Field(
        default_factory=lambda: [e.value for e in INITIAL_ENGINES]
    )
    assessment_type: AssessmentType = AssessmentType.BLACK_BOX
    testing_restrictions: list[str] = Field(
        default_factory=lambda: ["read-only-default", "no-destructive-payloads"]
    )
    evidence_directory: str = Field(default="")
    assessment_status: str = Field(default="Initialized")
    report_version: str = Field(default="1.0")
    authorization_confirmed: bool = False
    environment: EnvironmentTier = "staging"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class TargetAsset(BaseModel):
    """Database or application target attached to an engagement."""

    target_id: str = Field(default="")
    engagement_id: str
    host: str
    port: int | None = None
    database_type: str = "unknown"
    database_name: str = ""
    instance_name: str = ""
    secret_ref: str = ""  # Reference key in EncryptedSecretVault; never raw password
    username: str = ""
    auth_profile: AuthProfile = AuthProfile.UNAUTHENTICATED
    config_files: list[str] = Field(default_factory=list)
    application_endpoints: list[str] = Field(default_factory=list)
    source_code_paths: list[str] = Field(default_factory=list)
    backup_paths: list[str] = Field(default_factory=list)
    log_paths: list[str] = Field(default_factory=list)
    sqlite_path: str = ""
    cloud_metadata: dict[str, Any] = Field(default_factory=dict)
    auth_contexts: dict[str, dict[str, str]] = Field(default_factory=dict)
    use_tls: bool = False
    notes: str = ""

    def model_post_init(self, __context: Any) -> None:
        if not self.target_id:
            seed = f"{self.engagement_id}|{self.host}|{self.port or 0}|{self.database_type}|{self.database_name}|{self.sqlite_path}"
            self.target_id = f"TGT-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:10].upper()}"


class DiscoveryAsset(BaseModel):
    """M1 discovery output matching SOW Section 3 M1 Expected Output fields."""

    target_host: str
    database_type: str
    version: str = "Unknown"
    port: int
    service_status: ServiceStatus = ServiceStatus.OPEN
    exposure: ExposureScope = ExposureScope.INTERNAL
    authentication: AuthRequirementStatus = AuthRequirementStatus.UNKNOWN
    risk: Literal["Critical", "High", "Medium", "Low"] = "Low"
    instance_name: str = ""
    banner: str = ""
    tls_supported: bool = False
    tls_required: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class ComplianceReference(BaseModel):
    """Supports-relation compliance reference (never auto-declares legal violation)."""

    framework: str
    control_id: str
    relation: Literal["supporting_evidence", "informational_support"] = "supporting_evidence"
    note: str = (
        "Technical indicator mapped to supporting control; final compliance determination "
        "must be made by the qualified assessor."
    )


class EvidenceItem(BaseModel):
    """Captured artifact metadata with SHA-256 integrity digest."""

    evidence_id: str
    engagement_id: str
    finding_id: str = ""
    module_id: str
    evidence_type: str
    title: str
    file_path: str = ""
    sha256_hash: str = ""
    summary: str = ""
    captured_at: str = Field(default_factory=utc_now_iso)
    tester_name: str = "Security Assessment Team"
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """Canonical finding object implementing all 20 SOW Section 6.2 fields."""

    finding_id: str
    title: str
    severity: Severity
    cvss: str = "N/A"
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cwe: str = "CWE-16"
    database_type: str
    database_version: str = "Unknown"
    host: str
    port: int = 0
    database_name: str = ""
    affected_component: str
    description: str
    impact: str
    evidence: str
    reproduction_steps: list[str] = Field(default_factory=list)
    poc: str
    root_cause: str
    remediation: str
    references: list[str] = Field(default_factory=list)
    retest_status: RetestStatus = RetestStatus.OPEN

    # Extended tracking & TIR ecosystem fields
    engagement_id: str = ""
    module_id: str = ""
    check_id: str = ""
    validation_status: ValidationStatus = ValidationStatus.CONFIRMED
    confidence: Literal["High", "Medium", "Low"] = "High"
    confidence_score: float = 0.0
    cvss4_score: float | None = None
    cvss4_vector: str = ""
    injection_layer: str = ""  # "Application-level" | "Database-level" | ""
    kev_listed: bool = False
    epss_score: float | None = None
    minimum_permission_changes: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    compliance_refs: list[ComplianceReference] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    screenshots: list[str] = Field(default_factory=list)
    source_tool: str = "TIRdb"
    fingerprint: str = ""
    tester_name: str = "Security Assessment Team"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: Any) -> Severity:
        if isinstance(value, Severity):
            return value
        text = str(value).strip().lower()
        mapping = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFORMATIONAL,
            "informational": Severity.INFORMATIONAL,
        }
        return mapping.get(text, Severity.INFORMATIONAL)

    def model_post_init(self, __context: Any) -> None:
        if not self.fingerprint:
            raw = (
                f"{self.database_type}|{self.host}|{self.port}|{self.database_name}|"
                f"{self.affected_component}|{self.check_id}|{self.title}"
            ).lower()
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        if self.cvss == "N/A" and self.cvss_score > 0:
            self.cvss = f"{self.cvss_score:.1f} ({self.cvss_vector})" if self.cvss_vector else f"{self.cvss_score:.1f}"


class ModuleExecutionResult(BaseModel):
    """Structured per-module execution output covering all SOW Section 10 display fields."""

    module_id: str
    module_name: str
    target: str
    test_description: str
    status: Literal["Completed", "Skipped", "Partial", "Aborted", "Error"] = "Completed"
    progress_pct: float = 100.0
    tests_passed: int = 0
    findings_count: int = 0
    tests_skipped: int = 0
    errors_count: int = 0
    evidence_location: str = ""
    skip_reasons: list[str] = Field(default_factory=list)
    error_messages: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    discovery_assets: list[DiscoveryAsset] = Field(default_factory=list)
    attack_paths: list[dict[str, Any]] = Field(default_factory=list)
    duration_ms: int = 0
    summary: str = ""


class SafetyOptions(BaseModel):
    """Execution guardrails and limits for an assessment run."""

    read_only: bool = True
    authorization_confirmed: bool = False
    allow_intrusive: bool = False
    allow_password_spray: bool = False
    max_requests: int = 500
    rate_limit_rps: float = 20.0
    max_connections: int = 10
    connect_timeout_sec: float = 4.0
    query_timeout_sec: float = 5.0
    max_auth_attempts: int = 5
    max_critical_errors: int = 10
    oob_callback_host: str = ""
    custom_payloads: list[str] = Field(default_factory=list)
    sqli_categories: list[str] = Field(default_factory=list)
    test_post_body: bool = True
    test_http_headers: bool = True
    allow_isolated_restore_test: bool = False
    credential_ttl_sec: int = 1800
