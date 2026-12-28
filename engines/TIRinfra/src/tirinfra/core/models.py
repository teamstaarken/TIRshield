"""Canonical Pydantic v2 domain models for TIRinfra."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tirinfra.core.enums import (
    AttackPathStatus,
    ConfidenceTier,
    Criticality,
    DeviceCategory,
    ExecutionProfile,
    FindingStatus,
    Severity,
    SkipReason,
    ValidationStatus,
    ZoneType,
)


def utc_now() -> datetime:
    return datetime.now(UTC)


def utc_iso() -> str:
    return utc_now().isoformat()


class BaseDomainModel(BaseModel):
    model_config = ConfigDict(extra="ignore", use_enum_values=False)


class CIAImpact(BaseDomainModel):
    confidentiality: Criticality = Criticality.MEDIUM
    integrity: Criticality = Criticality.MEDIUM
    availability: Criticality = Criticality.MEDIUM
    physical_safety: Criticality = Criticality.LOW


class ServiceRecord(BaseDomainModel):
    port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    service_name: str = "unknown"
    product: str = ""
    version: str = ""
    banner: str = ""
    tls_enabled: bool = False
    tls_version: str = ""
    tls_cipher: str = ""
    tls_dh_bits: int | None = None
    cert_subject: str = ""
    cert_issuer: str = ""
    cert_not_after: str = ""
    cert_self_signed: bool | None = None
    cert_key_bits: int | None = None
    cert_san_mismatch: bool | None = None
    auth_required: bool | None = None
    http_headers: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetRecord(BaseDomainModel):
    asset_id: str
    engagement_id: str
    ip: str
    mac: str = ""
    hostname: str = ""
    vendor: str = ""
    model: str = ""
    device_category: DeviceCategory = DeviceCategory.UNKNOWN
    classification_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    classification_signals: list[str] = Field(default_factory=list)
    profile_id: str = ""
    manual_category_override: bool = False
    firmware_version: str = ""
    os_name: str = ""
    os_confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    vlan: str = ""
    zone: ZoneType = ZoneType.UNKNOWN
    network_location: str = ""
    physical_location: str = ""
    business_owner: str = ""
    criticality: Criticality = Criticality.MEDIUM
    cia_impact: CIAImpact = Field(default_factory=CIAImpact)
    auth_status: str = "unauthenticated"
    ot_protected: bool = False
    registered_in_baseline: bool = True
    excluded: bool = False
    services: list[ServiceRecord] = Field(default_factory=list)
    config_facts: dict[str, Any] = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    last_seen: str = Field(default_factory=utc_iso)
    last_assessment_date: str = ""
    risk_score: float = Field(default=0.0, ge=0.0, le=10.0)
    risk_rating: Severity = Severity.INFO


class EvidenceItem(BaseDomainModel):
    evidence_id: str
    finding_id: str
    evidence_type: str  # header, banner, config_line, flow, cert, metadata, manual
    summary: str
    content: str
    sha256: str = ""
    collected_at_utc: str = Field(default_factory=utc_iso)
    collector_version: str = "1.0.0"
    rule_version: str = "1.0.0"
    redacted: bool = True


class ComplianceMapping(BaseDomainModel):
    cis: list[str] = Field(default_factory=list)
    nist_csf: list[str] = Field(default_factory=list)
    nist_800_53: list[str] = Field(default_factory=list)
    iso_27001: list[str] = Field(default_factory=list)
    pci_dss: list[str] = Field(default_factory=list)
    mitre_attack: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    cert_in: list[str] = Field(default_factory=list)


class FindingRecord(BaseDomainModel):
    finding_id: str
    fingerprint: str = ""
    engagement_id: str
    asset_id: str
    ip: str = ""
    port: int | None = None
    protocol: str = ""
    vendor: str = ""
    model: str = ""
    device_category: DeviceCategory = DeviceCategory.UNKNOWN
    rule_id: str = ""
    rule_version: str = "1.0.0"
    cve_id: str = ""
    title: str
    category: str = "configuration"
    severity: Severity = Severity.MEDIUM
    cvss_score: float | None = None
    epss_score: float | None = None
    kev_listed: bool = False
    risk_score: float = Field(default=0.0, ge=0.0, le=10.0)
    confidence_tier: ConfidenceTier = ConfidenceTier.CONFIGURATION_WEAKNESS
    validation_status: ValidationStatus = ValidationStatus.OBSERVED
    status: FindingStatus = FindingStatus.OPEN
    business_impact: str = ""
    description: str = ""
    reproduction: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    compliance: ComplianceMapping = Field(default_factory=ComplianceMapping)
    owner: str = ""
    priority: str = "P3"
    target_date: str = ""
    first_seen: str = Field(default_factory=utc_iso)
    last_seen: str = Field(default_factory=utc_iso)
    evidence: list[EvidenceItem] = Field(default_factory=list)


class CheckExecutionRecord(BaseDomainModel):
    engagement_id: str
    run_id: str
    asset_id: str
    ip: str
    port: int | None = None
    check_id: str
    category: str
    profile: ExecutionProfile
    risk_level: Severity = Severity.LOW
    expected_impact: str = "None (read-only metadata inspection)"
    timeout_seconds: float = 5.0
    rate_limit_rps: float = 2.0
    stop_condition: str = "Abort on host error threshold or kill-switch"
    authorization_status: str = "approved"
    outcome: str = "completed"  # completed | skipped | failed | aborted
    skip_reason: SkipReason | None = None
    detail: str = ""
    timestamp_utc: str = Field(default_factory=utc_iso)


class ObservedFlow(BaseDomainModel):
    src_ip: str
    src_vlan: str = ""
    src_zone: ZoneType = ZoneType.UNKNOWN
    dst_ip: str
    dst_port: int = Field(ge=1, le=65535)
    protocol: str = "tcp"
    dst_vlan: str = ""
    dst_zone: ZoneType = ZoneType.UNKNOWN
    action: str = "allow"
    packet_count: int = 1
    source: str = "flow_log"


class SegmentationPolicyRule(BaseDomainModel):
    rule_id: str
    src_zone: ZoneType
    dst_zone: ZoneType
    allowed_ports: list[int] = Field(default_factory=list)
    action: str = "deny"  # allow | deny | mgmt_only
    description: str = ""
    severity: Severity = Severity.HIGH


class SegmentationViolation(BaseDomainModel):
    violation_id: str
    rule_id: str
    src_ip: str
    src_zone: ZoneType
    src_vlan: str = ""
    dst_ip: str
    dst_zone: ZoneType
    dst_vlan: str = ""
    dst_port: int
    protocol: str = "tcp"
    severity: Severity = Severity.HIGH
    evidence: str = ""
    recommended_acl: str = ""


class AttackPathNode(BaseDomainModel):
    asset_id: str
    label: str
    ip: str
    category: DeviceCategory
    zone: ZoneType
    criticality: Criticality


class AttackPath(BaseDomainModel):
    path_id: str
    title: str
    status: AttackPathStatus = AttackPathStatus.THEORETICAL
    risk_score: float = Field(default=0.0, ge=0.0, le=10.0)
    severity: Severity = Severity.HIGH
    entry_asset_id: str
    target_asset_id: str
    hops: list[AttackPathNode] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    related_findings: list[str] = Field(default_factory=list)
    business_impact: str = ""
    evidence_basis: str = ""
    remediation_priority: str = ""


class EngagementRecord(BaseDomainModel):
    engagement_id: str
    client_name: str
    assessment_name: str
    authorization_ref: str = ""
    authorized_by: str = ""
    start_date: str = ""
    end_date: str = ""
    profile: ExecutionProfile = ExecutionProfile.PASSIVE
    scope_digest: str = ""
    notes: str = ""
    created_at: str = Field(default_factory=utc_iso)


class AuthorizationInfo(BaseDomainModel):
    approved: bool = False
    ticket_id: str = ""
    approved_by: str = ""
    valid_from: str = ""
    valid_until: str = ""
    maintenance_window: bool = False
    allow_controlled_validation: bool = False
    allow_authenticated_checks: bool = False
    signed_digest: str = ""


class ScopeLimits(BaseDomainModel):
    max_concurrency: int = Field(default=8, ge=1, le=64)
    rate_limit_rps: float = Field(default=2.0, gt=0.0, le=50.0)
    connect_timeout_seconds: float = Field(default=2.5, gt=0.1, le=30.0)
    per_check_timeout_seconds: float = Field(default=8.0, gt=0.5, le=120.0)
    host_error_threshold: int = Field(default=3, ge=1, le=20)
    max_active_ports: int = Field(default=64, ge=1, le=65535)


class ScopeDefinition(BaseDomainModel):
    engagement_id: str
    client_name: str
    assessment_name: str
    authorization: AuthorizationInfo = Field(default_factory=AuthorizationInfo)
    profile: ExecutionProfile = ExecutionProfile.PASSIVE
    allowed_cidrs: list[str] = Field(default_factory=list)
    allowed_ips: list[str] = Field(default_factory=list)
    exclusions: list[str] = Field(default_factory=list)
    vlans: dict[str, dict[str, str]] = Field(default_factory=dict)
    ports: list[int] = Field(default_factory=list)
    limits: ScopeLimits = Field(default_factory=ScopeLimits)
    approved_high_impact_checks: list[str] = Field(default_factory=list)
    custom_allowed_checks: list[str] = Field(default_factory=list)
    credential_env_refs: dict[str, str] = Field(default_factory=dict)
    notes: str = ""


class AuditEvent(BaseDomainModel):
    seq: int = 0
    timestamp_utc: str = Field(default_factory=utc_iso)
    actor: str = "cli"
    engagement_id: str = ""
    action: str
    target: str = ""
    decision: str = "ok"
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = ""
    event_hash: str = ""
