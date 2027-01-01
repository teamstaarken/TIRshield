"""Standardized finding, compliance control, correlation, and assessment result models."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from tirfirewall.core.constants import (
    ControlStatus,
    FindingStatus,
    PathConfidence,
    RetestStatus,
    RiskDomain,
    Severity,
    ValidationStatus,
    VulnerabilityApplicability,
)


def compute_finding_fingerprint(
    asset_id: str,
    check_id: str,
    target: str,
    rule_id: str | None = None,
) -> str:
    """Compute a stable SHA-256 fingerprint independent of line numbers or display IDs."""
    canonical = f"{asset_id.strip().lower()}|{check_id.strip().upper()}|{target.strip().lower()}|{(rule_id or '').strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


class EvidenceRef(BaseModel):
    """Reference tying a finding or control directly to tamper-evident evidence."""

    evidence_id: str
    evidence_type: str  # config_excerpt | rule_detail | api_record | screenshot | advisory | analyst_note
    title: str
    sha256: str
    source: str
    excerpt: str = ""  # ALWAYS redacted
    line_ref: str | None = None
    collected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RiskScoreBreakdown(BaseModel):
    """Transparent internal risk scoring for configuration findings (distinct from CVSS)."""

    score: float = Field(ge=0.0, le=100.0)
    exposure: float = Field(ge=0.0, le=10.0, default=5.0)
    privilege_impact: float = Field(ge=0.0, le=10.0, default=5.0)
    reachability: float = Field(ge=0.0, le=10.0, default=5.0)
    asset_criticality: float = Field(ge=0.0, le=10.0, default=7.0)
    exploitability: float = Field(ge=0.0, le=10.0, default=5.0)
    compensating_controls_credit: float = Field(ge=0.0, le=10.0, default=0.0)
    potential_impact: float = Field(ge=0.0, le=10.0, default=5.0)
    methodology: str = "TIRfirewall Internal Config Risk v1.0 (0-100, non-CVSS)"


class Finding(BaseModel):
    """Common normalized finding schema shared by every vendor adapter and engine."""

    finding_id: str = ""  # Assigned per report (e.g., FW-001)
    fingerprint: str = ""
    check_id: str  # e.g., RB-001, ADM-003, VPN-002, LOG-004, CVE-2024-21762
    module_id: str  # Canonical M01-M24
    title: str
    asset_id: str
    asset_hostname: str = ""
    asset_vendor: str = ""
    asset_model: str = ""
    asset_ip: str | None = None
    target: str = ""  # Canonical object/rule/interface identifier for stable retest matching
    rule_id: str | None = None
    severity: Severity
    risk_domain: RiskDomain = RiskDomain.CONFIGURATION
    # CVSS preserved strictly when genuinely applicable (CVEs); NEVER fabricated for config findings
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_reason_na: str | None = "Configuration finding; internal risk score used instead of CVSS"
    epss_score: float | None = None
    epss_reason_na: str | None = "Not applicable or offline intelligence unavailable"
    cisa_kev: bool | None = None
    internal_risk: RiskScoreBreakdown | None = None
    cwe: str | None = None
    cwe_reason_na: str | None = None
    cve: str | None = None
    cve_reason_na: str | None = "Not a software vulnerability finding"
    vulnerability_applicability: VulnerabilityApplicability | None = None
    cis_references: list[str] = Field(default_factory=list)
    cert_in_references: list[str] = Field(default_factory=list)
    iso27001_references: list[str] = Field(default_factory=list)
    nist_csf_references: list[str] = Field(default_factory=list)
    nist_800_41_references: list[str] = Field(default_factory=list)
    pci_dss_references: list[str] = Field(default_factory=list)
    observation: str
    technical_evidence: str  # ALWAYS redacted
    security_impact: str
    business_impact: str
    recommendation: str
    remediation_priority: str = "P2 - Scheduled"
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    status: FindingStatus = FindingStatus.OPEN
    validation_status: ValidationStatus = ValidationStatus.UNVERIFIED
    retest_status: RetestStatus = RetestStatus.NOT_RETESTED
    owner: str | None = None
    target_date: str | None = None
    comments: list[str] = Field(default_factory=list)
    manual_verification_required: bool = False
    accepted_risk_approver: str | None = None
    accepted_risk_expiry: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.fingerprint:
            self.fingerprint = compute_finding_fingerprint(
                self.asset_id, self.check_id, self.target or self.title, self.rule_id
            )
        if self.severity in (Severity.CRITICAL, Severity.HIGH) and not self.manual_verification_required:
            self.manual_verification_required = True


class CorrelatedExposure(BaseModel):
    """Correlated attack-exposure chain linking existing findings WITHOUT inflating counts."""

    correlation_id: str
    title: str
    asset_id: str
    combined_severity: Severity
    member_finding_ids: list[str] = Field(default_factory=list)
    member_check_ids: list[str] = Field(default_factory=list)
    narrative: str
    business_risk: str
    priority_action: str


class ControlResult(BaseModel):
    """CIS / compliance benchmark control evaluation outcome."""

    control_id: str
    benchmark_id: str
    benchmark_version: str
    vendor: str
    title: str
    status: ControlStatus
    severity: Severity
    assessment_type: str = "automated"  # automated | manual | hybrid
    evidence_summary: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    evidence_snapshot: dict[str, Any] = Field(default_factory=dict)
    evaluation_basis: str = "finding_correlation"  # explicit_config | includes_vendor_default | finding_correlation | missing_section | partial_parse | manual_required
    remediation: str = ""
    reason: str = ""
    cert_in_refs: list[str] = Field(default_factory=list)
    iso27001_refs: list[str] = Field(default_factory=list)
    nist_csf_refs: list[str] = Field(default_factory=list)
    nist_800_41_refs: list[str] = Field(default_factory=list)
    pci_dss_refs: list[str] = Field(default_factory=list)


class OptimizationRecommendation(BaseModel):
    """Non-destructive policy optimization recommendation (v1.0.0 never modifies devices)."""

    rule_id: str
    category: str  # restrict_source | restrict_dest | restrict_service | consolidate | review_unused | segment | logging
    current_condition: str
    recommended_improvement: str
    expected_benefit: str
    confidence: str = "high"  # high | medium | low
    requires_change_control: bool = True


class RuleUsageAssessment(BaseModel):
    """Nuanced rule usage status avoiding blind deletion based on zero hit counts."""

    rule_id: str
    rule_name: str
    status: str  # RuleUsageStatus value
    hit_count: int | None = None
    observation_window_days: float | None = None
    rationale: str


class AttackPath(BaseModel):
    """Potential exposure path discovered from normalized policy, NAT, and zone graph."""

    path_id: str
    asset_id: str
    source_zone: str
    destination_zone: str
    hops: list[str] = Field(default_factory=list)
    via_rules: list[str] = Field(default_factory=list)
    exposed_services: list[str] = Field(default_factory=list)
    nat_translated: bool = False
    confidence: PathConfidence = PathConfidence.THEORETICAL_POLICY
    confidence_score: float = 35.0
    confidence_reasons: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    vpn_involved: bool = False
    multi_firewall: bool = False
    single_point_of_exposure: bool = False
    severity: Severity = Severity.MEDIUM
    explanation: str


class VpnExposureEntry(BaseModel):
    """Remote-access VPN group -> reachable internal networks matrix row (Gap 9)."""

    tunnel_name: str
    vpn_type: str
    user_groups: list[str] = Field(default_factory=list)
    reachable_networks: list[str] = Field(default_factory=list)
    mfa_enabled: bool | None = None
    split_tunnel_enabled: bool | None = None
    risk_level: Severity = Severity.MEDIUM


class SegmentationScore(BaseModel):
    """Quantified segmentation effectiveness score (Gap 10)."""

    score: float | None = None
    evidence_completeness_percent: float = 0.0
    evaluated_paths: int = 0
    isolated_critical_tiers: bool | None = None
    dmz_isolated: bool | None = None
    guest_isolated: bool | None = None
    mgmt_isolated: bool | None = None
    ipv6_segmented: bool | None = None
    notes: list[str] = Field(default_factory=list)


class RecoveryReadinessReport(BaseModel):
    """HA & backup recovery assurance report (Gap 12 / M34)."""

    readiness_rating: str = "Unknown"  # High | Moderate | Low | Unknown
    score: float | None = None
    ha_status: str = "unknown"
    backup_status: str = "unknown"
    key_gaps: list[str] = Field(default_factory=list)
    verification_disclaimer: str = (
        "Configuration evidence alone does NOT constitute proof that a live failover or backup restore test succeeded."
    )


class BenchmarkCoverageMatrix(BaseModel):
    """Transparent CIS/benchmark coverage vs compliance separation (Gap 5)."""

    applicable_controls: int = 0
    evaluated_controls: int = 0
    automated_controls: int = 0
    partial_controls: int = 0
    manual_controls: int = 0
    unsupported_controls: int = 0
    evaluation_coverage_percent: float = 0.0
    compliance_percent_of_evaluated: float | None = None
    domain_breakdown: dict[str, dict[str, int]] = Field(default_factory=dict)
    warning: str | None = None


class ConfigurationReadinessReport(BaseModel):
    """Pre-assessment configuration completeness report (Gap 1 / M25 / 3.1)."""

    readiness_status: str = "Ready"  # Ready | Partial | Insufficient
    completeness_percent: float = 0.0
    available_domains: list[str] = Field(default_factory=list)
    missing_domains: list[str] = Field(default_factory=list)
    unresolved_references: list[str] = Field(default_factory=list)
    plain_language_guidance: list[str] = Field(default_factory=list)


class QualityGateReport(BaseModel):
    """Pre-delivery report quality gate verification (Gap 15 / M32)."""

    passed: bool = True
    checks: list[dict[str, Any]] = Field(default_factory=list)
    blocking_issues: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class PolicySimulationResult(BaseModel):
    """Hypothetical traffic flow simulation result (M29)."""

    query: dict[str, Any]
    outcome: str  # Allowed | Denied | NAT Translated | Conditional | Indeterminate
    matched_rule_id: str | None = None
    matched_rule_name: str | None = None
    matched_nat_rule: str | None = None
    matched_route: str | None = None
    translated_destination: str | None = None
    reasons: list[str] = Field(default_factory=list)
    disclaimer: str = (
        "Configuration-based simulation only — NOT proof of actual packet delivery or live reachability."
    )


class FirmwareAssessment(BaseModel):
    """Vendor-aware firmware lifecycle & upgrade intelligence result."""

    asset_id: str
    vendor: str
    platform: str
    installed_version: str | None = None
    parsed_branch: str | None = None
    build_number: str | None = None
    hotfix_or_take: str | None = None
    recommended_release: str | None = None
    end_of_sale: bool | None = None
    end_of_support: bool | None = None
    eos_date: str | None = None
    eol_date: str | None = None
    lifecycle_status: str = "unknown"  # supported | maintenance | approaching_eol | end_of_support | unknown
    advisory_notes: list[str] = Field(default_factory=list)
    end_of_development: bool | None = None
    eod_date: str | None = None
    security_patch_available: bool | None = None
    upgrade_dependencies: list[str] = Field(default_factory=list)
    upgrade_compatibility_notes: list[str] = Field(default_factory=list)
    hardware_specific_note: str | None = None
    advisory_references: list[str] = Field(default_factory=list)
    source: str = "local_intel_db"


class VulnerabilityMatch(BaseModel):
    """CVE correlation result with strict applicability determination."""

    cve_id: str
    asset_id: str
    vendor: str
    product: str
    title: str
    applicability: VulnerabilityApplicability
    applicability_reason: str
    cvss_score: float | None = None
    cvss_vector: str | None = None
    epss_score: float | None = None
    epss_reason_na: str | None = None
    cisa_kev: bool = False
    affected_versions: str = ""
    fixed_version: str | None = None
    required_feature: str | None = None
    advisory_url: str | None = None
    source: str = "local_intel_db"
    retrieved_at: str | None = None
    analyst_override: str | None = None
    override_justification: str | None = None
    priority_score: float = 0.0
    priority_factors: dict[str, Any] = Field(default_factory=dict)
    hardware_variant_matched: bool = False


class AssessmentSummary(BaseModel):
    """Aggregated metrics (total_findings NEVER inflated by correlated_exposures)."""

    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    correlated_exposure_count: int = 0
    controls_pass: int = 0
    controls_fail: int = 0
    controls_partial: int = 0
    controls_not_applicable: int = 0
    controls_not_assessed: int = 0
    controls_manual_review: int = 0
    cis_compliance_percent: float | None = None
    overall_risk_rating: Severity = Severity.INFORMATIONAL
    overall_risk_score: float = 0.0
    rules_analyzed: int = 0
    nat_rules_analyzed: int = 0
    attack_paths_found: int = 0
    cves_confirmed: int = 0
    cves_potential: int = 0
    secrets_redacted: int = 0


class AssetAssessmentResult(BaseModel):
    """Complete assessment output for a single firewall/WAF/cloud asset."""

    assessment_id: str
    engagement_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    asset_id: str
    vendor: str
    platform: str
    model: str | None = None
    hostname: str
    firmware_version: str | None = None
    management_ip: str | None = None
    assessment_profile: str = "network_firewall"
    adapter_tier: str = "production_ready"
    collection_method: str = "config_upload"
    raw_sha256: str = ""
    redacted_sha256: str = ""
    completeness_score: float = 0.0
    parse_warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    summary: AssessmentSummary = Field(default_factory=AssessmentSummary)
    findings: list[Finding] = Field(default_factory=list)
    correlated_exposures: list[CorrelatedExposure] = Field(default_factory=list)
    controls: list[ControlResult] = Field(default_factory=list)
    optimizations: list[OptimizationRecommendation] = Field(default_factory=list)
    rule_usage: list[RuleUsageAssessment] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    firmware_assessment: FirmwareAssessment | None = None
    vulnerabilities: list[VulnerabilityMatch] = Field(default_factory=list)
    segmentation_mermaid: str = ""
    segmentation_svg: str = ""
    parser_coverage: dict[str, Any] = Field(default_factory=dict)
    readiness_report: ConfigurationReadinessReport | None = None
    benchmark_coverage: BenchmarkCoverageMatrix | None = None
    vpn_exposure_matrix: list[VpnExposureEntry] = Field(default_factory=list)
    segmentation_score: SegmentationScore | None = None
    recovery_readiness: RecoveryReadinessReport | None = None
    attack_surface: dict[str, Any] = Field(default_factory=dict)
    hygiene_summary: dict[str, Any] = Field(default_factory=dict)
    baseline_comparison: dict[str, Any] = Field(default_factory=dict)
    quality_gate: QualityGateReport | None = None
    siem_delivery_note: str = (
        "SIEM configuration evidence is evaluated separately from log delivery verification. "
        "Delivery remains NOT ASSESSED until external SIEM receipt evidence is provided."
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
