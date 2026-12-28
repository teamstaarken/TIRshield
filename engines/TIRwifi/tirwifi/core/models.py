"""Canonical Pydantic v2 data models for TIRwifi v2.0 wireless security assessments."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class ValidationStatus(StrEnum):
    CONFIRMED = "Confirmed"
    CONFIRMED_AFFECTED = "Confirmed Affected"
    SUSPECTED = "Suspected"
    POTENTIALLY_AFFECTED = "Potentially Affected"
    NOT_AFFECTED = "Not Affected"
    MITIGATED = "Mitigated"
    UNVERIFIED = "Unverified"
    UNABLE_TO_DETERMINE = "Unable to Determine"
    INCONCLUSIVE = "Inconclusive"
    FALSE_POSITIVE = "False Positive"


class ModuleExecutionStatus(StrEnum):
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    NOT_TESTED = "NOT_TESTED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    UNSUPPORTED = "UNSUPPORTED"


class FindingCategory(StrEnum):
    SECURITY_VULNERABILITY = "Security Vulnerability"
    SECURITY_MISCONFIGURATION = "Security Misconfiguration"
    OPERATIONAL_WEAKNESS = "Operational Weakness"
    PERFORMANCE_AVAILABILITY = "Performance / Availability Observation"
    INFORMATIONAL = "Informational Observation"


class EvilTwinClassification(StrEnum):
    DUPLICATE_SSID = "Duplicate SSID"
    SECURITY_DIVERGENCE = "Security divergence"
    SUSPICIOUS_IMPERSONATION = "Suspicious impersonation"
    SUSPECTED_EVIL_TWIN = "Suspected Evil Twin"
    VALIDATED_EVIL_TWIN = "Validated Evil Twin"


class AssessmentAccessMode(StrEnum):
    MODE_1_PASSIVE = "Mode 1 — Passive Discovery"
    MODE_2_AUTHENTICATED = "Mode 2 — Authenticated Assessment"
    MODE_3_ADVANCED = "Mode 3 — Advanced Security Validation"


class FindingClassification(StrEnum):
    OBSERVED_CONDITION = "Observed Condition"
    SUSPECTED_WEAKNESS = "Suspected Weakness"
    SUSPECTED_UNAUTHORIZED_ASSET = "Suspected Unauthorized Asset"
    CONFIGURATION_GAP = "Configuration / Policy Gap"
    VALIDATED_VULNERABILITY = "Validated Vulnerability"
    INFORMATIONAL = "Informational"


class EvidenceLevel(StrEnum):
    E1 = "E1"  # Passive observation
    E2 = "E2"  # Configuration evidence
    E3 = "E3"  # Authenticated validation
    E4 = "E4"  # Controlled security validation
    E5 = "E5"  # Corroborated finding from multiple independent sources


class CapabilityStatus(StrEnum):
    SUPPORTED = "SUPPORTED"
    PARTIAL = "PARTIAL"
    UNSUPPORTED = "UNSUPPORTED"
    NOT_TESTED = "NOT_TESTED"
    REQUIRES_EXTERNAL_HARDWARE = "REQUIRES_EXTERNAL_HARDWARE"


class OperatorRole(StrEnum):
    ADMIN = "admin"
    LEAD_ASSESSOR = "lead_assessor"
    ASSESSOR = "assessor"
    REVIEWER = "reviewer"
    AUDITOR = "auditor"


class RetestStatus(StrEnum):
    OPEN = "Open"
    FIXED = "Fixed"
    PARTIALLY_FIXED = "Partially Fixed"
    RISK_ACCEPTED = "Risk Accepted"


class DetectionMethod(StrEnum):
    PASSIVE_OS_SCAN = "passive_os_scan"
    PASSIVE_PACKET_CAPTURE = "passive_packet_capture"
    AUTHENTICATED_CONNECTION = "authenticated_connection"
    CONFIG_INSPECTION = "config_inspection"
    CONTROLLED_SIMULATION = "controlled_simulation"
    HARDWARE_DEPENDENT_UNTESTED = "hardware_dependent_untested"
    ECOSYSTEM_IMPORT = "ecosystem_import"


class RogueClassification(StrEnum):
    APPROVED = "approved"
    CONFIRMED_ROGUE = "confirmed_rogue"
    SUSPICIOUS = "suspicious"
    NEIGHBOR_UNKNOWN = "neighbor_unknown"


class Band(StrEnum):
    BAND_2_4GHZ = "2.4 GHz"
    BAND_5GHZ = "5 GHz"
    BAND_6GHZ = "6 GHz"
    UNKNOWN = "Unknown"


class PMFStatus(StrEnum):
    REQUIRED = "Required"
    CAPABLE = "Capable"
    DISABLED = "Disabled"
    UNKNOWN = "Unknown"


def utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class ApprovedAPEntry(BaseModel):
    """Approved access point inventory record for M02/M22 baseline comparison."""

    bssid: str = ""
    ssid: str = ""
    vendor: str = ""
    expected_security: str = ""
    expected_band: str = ""
    expected_channel: int | None = None
    location: str = ""
    controller_managed: bool = False


class EngagementRecord(BaseModel):
    """M15 formal wireless engagement governance & scope record."""

    engagement_id: str = Field(..., min_length=3, max_length=64)
    client_name: str = Field(default="Internal Assessment Client")
    project_name: str = Field(default="Enterprise Wireless Security Assessment")
    assessor_name: str = Field(default="TIRwifi Assessment Team")
    assessor_email: str = Field(default="")
    operator_role: OperatorRole = OperatorRole.LEAD_ASSESSOR
    location: str = Field(default="Primary Campus")
    site_id: str = Field(default="SITE-PRIMARY")
    sensor_id: str = Field(default="")
    regulatory_region: str = Field(default="IN")
    authorized_ssids: list[str] = Field(default_factory=list)
    authorized_bssids: list[str] = Field(default_factory=list)
    authorized_cidrs: list[str] = Field(default_factory=list)
    authorized_targets: list[str] = Field(default_factory=list)
    guest_ssids: list[str] = Field(default_factory=list)
    corporate_ssids: list[str] = Field(default_factory=list)
    corporate_test_targets: list[str] = Field(default_factory=list)
    approved_aps: list[ApprovedAPEntry] = Field(default_factory=list)
    client_authorization_ref: str = Field(default="")
    authorization_document_path: str = Field(default="")
    signed_authorization_hash: str = Field(default="")
    authorization_confirmed: bool = False
    testing_window_start: str = Field(default="")
    testing_window_end: str = Field(default="")
    retention_days: int = 90
    permitted_tests: list[str] = Field(
        default_factory=lambda: [
            "passive_discovery",
            "rogue_ap_analysis",
            "wpa_config_analysis",
            "enterprise_eap_analysis",
            "bluetooth_discovery",
            "cve_matching",
            "reporting",
            "protocol_analysis",
            "rf_analysis",
            "nac_analysis",
            "services_analysis",
            "iot_analysis",
            "roaming_analysis",
            "benchmarking",
            "threat_correlation",
            "multi_site_monitoring",
        ]
    )
    prohibited_tests: list[str] = Field(
        default_factory=lambda: [
            "deauth_flood",
            "disassoc_flood",
            "beacon_flood",
            "production_evil_twin_impersonation",
            "destructive_dos",
            "live_credential_harvesting",
        ]
    )
    status: str = Field(default="Initialized")
    evidence_directory: str = Field(default="")
    stop_requested: bool = False
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class AdapterCapability(BaseModel):
    """5-state hardware & OS wireless adapter capability report."""

    adapter_name: str
    adapter_type: Literal["wifi", "bluetooth", "spectrum_analyzer", "iot_radio", "capture_file"]
    os_platform: str
    driver: str = ""
    vendor: str = ""
    model: str = ""
    chipset: str = ""
    mac_address: str = ""
    monitor_mode_supported: bool = False
    packet_injection_supported: bool = False
    supports_2_4ghz: bool = True
    supports_5ghz: bool = False
    supports_6ghz: bool = False
    supports_80211w_pmf: bool = False
    supports_wpa3_sae: bool = False
    supports_raw_mgmt_frames: bool = False
    supports_ble: bool = False
    supports_gatt_client: bool = False
    supports_spectrum_analysis: bool = False
    supports_zigbee_thread: bool = False
    os_permissions_ok: bool = True
    supported_channels: list[int] = Field(default_factory=list)
    supported_widths_mhz: list[int] = Field(default_factory=list)
    supported_standards: list[str] = Field(default_factory=list)
    feature_matrix: dict[str, CapabilityStatus] = Field(default_factory=dict)
    limitations: list[str] = Field(default_factory=list)
    capability_tier: str = "passive_os_scan"


class AccessPointRecord(BaseModel):
    """M01/M02/M16 wireless access point (BSSID) record."""

    engagement_id: str = ""
    ssid: str = ""
    is_hidden: bool = False
    bssid: str
    oui_vendor: str = "Unknown"
    vendor_model: str = ""
    is_consumer_grade: bool = False
    frequency_mhz: int = 0
    band: Band = Band.UNKNOWN
    channel: int = 0
    channel_width_mhz: int = 20
    wifi_standard: str = "Unknown"
    rssi_dbm: int | None = None
    signal_percent: int | None = None
    security_mode: str = "Unknown"
    auth_suite: str = "Unknown"
    cipher_suite: str = "Unknown"
    akm_suites: list[str] = Field(default_factory=list)
    pmf_status: PMFStatus = PMFStatus.UNKNOWN
    wps_enabled: bool | None = None
    wps_locked: bool | None = None
    sae_h2e_supported: bool | None = None
    ft_80211r_enabled: bool = False
    neighbor_report_80211k: bool = False
    bss_transition_80211v: bool = False
    mlo_80211be_enabled: bool = False
    is_wifi_direct: bool = False
    is_bridge_or_mesh: bool = False
    channel_utilization_pct: float | None = None
    country_code: str = ""
    network_role: Literal["corporate", "guest", "iot", "unknown"] = "unknown"
    rogue_classification: RogueClassification = RogueClassification.NEIGHBOR_UNKNOWN
    rogue_confidence: float = 0.0
    rogue_reason: str = ""
    controller_confirmed: bool = False
    lan_confirmed: bool = False
    dhcp_nac_corroborated: bool = False
    detection_method: DetectionMethod = DetectionMethod.PASSIVE_OS_SCAN
    firmware_version: str = ""
    site_id: str = "SITE-PRIMARY"
    first_seen: str = Field(default_factory=utc_now_iso)
    last_seen: str = Field(default_factory=utc_now_iso)
    metadata: dict[str, Any] = Field(default_factory=dict)


class WirelessNetworkSummary(BaseModel):
    """M01 logical SSID summary grouping sibling BSSIDs."""

    engagement_id: str = ""
    ssid: str
    is_hidden: bool = False
    bssid_count: int = 0
    bssids: list[str] = Field(default_factory=list)
    bands: list[str] = Field(default_factory=list)
    security_modes: list[str] = Field(default_factory=list)
    network_role: Literal["corporate", "guest", "iot", "unknown"] = "unknown"
    duplicate_ssid_detected: bool = False
    mixed_security_across_radios: bool = False
    first_seen: str = Field(default_factory=utc_now_iso)
    last_seen: str = Field(default_factory=utc_now_iso)


class WirelessClientRecord(BaseModel):
    """M10/M21 observable wireless station & endpoint profile record."""

    engagement_id: str = ""
    client_mac: str
    mac_randomized: bool = False
    oui_vendor: str = "Unknown"
    os_hint: str = "Unknown"
    device_category: str = "Unknown"
    associated_bssid: str = ""
    associated_ssid: str = ""
    probed_ssids: list[str] = Field(default_factory=list)
    roaming_transitions: list[dict[str, Any]] = Field(default_factory=list)
    auto_connect_open: bool | None = None
    cert_validation_enabled: bool | None = None
    eap_method: str = ""
    detection_method: DetectionMethod = DetectionMethod.PASSIVE_PACKET_CAPTURE
    metadata: dict[str, Any] = Field(default_factory=dict)
    observed_at: str = Field(default_factory=utc_now_iso)


class BluetoothDeviceRecord(BaseModel):
    """M07/M23 Bluetooth Classic & BLE device inventory record."""

    engagement_id: str = ""
    address: str
    address_type: Literal["Public", "Random Static", "Resolvable Private", "Non-Resolvable Private", "Unknown"] = "Unknown"
    device_name: str = ""
    protocol_type: Literal["BLE", "BR/EDR", "Dual-Mode", "Unknown"] = "Unknown"
    manufacturer: str = "Unknown"
    chipset: str = ""
    firmware_version: str = ""
    rssi_dbm: int | None = None
    discoverable: bool | None = None
    connectable: bool | None = None
    advertised_uuids: list[str] = Field(default_factory=list)
    gatt_services: list[dict[str, Any]] = Field(default_factory=list)
    bluetooth_version: str = ""
    pairing_mode: str = "Unknown"
    le_secure_connections: bool | None = None
    rpa_rotation_observed: bool | None = None
    threat_model_context: str = "standard"  # e.g. audio_peripheral | access_control | medical | corporate_endpoint
    detection_method: DetectionMethod = DetectionMethod.PASSIVE_OS_SCAN
    notes: str = ""
    first_seen: str = Field(default_factory=utc_now_iso)
    last_seen: str = Field(default_factory=utc_now_iso)


class RFSpectrumObservation(BaseModel):
    """M17 RF Spectrum & Wireless Interference observation."""

    engagement_id: str = ""
    band: Band
    channel: int
    frequency_mhz: int = 0
    channel_utilization_pct: float = 0.0
    noise_floor_dbm: int | None = None
    co_channel_aps: int = 0
    adjacent_channel_aps: int = 0
    non_wifi_interference_detected: bool | None = None
    interference_source: str = ""
    hardware_source: str = "Wi-Fi RSSI/Scan Heuristic"
    capability_status: CapabilityStatus = CapabilityStatus.PARTIAL
    observed_at: str = Field(default_factory=utc_now_iso)


class NetworkServiceRecord(BaseModel):
    """M19/M20 wireless-exposed network or IoT service."""

    engagement_id: str = ""
    host: str
    port: int
    protocol: str = "tcp"
    service_name: str
    device_category: str = "network_service"  # dhcp|dns|ipv6_ra|mdns|llmnr|ssdp|mqtt|cctv|printer|attendance|zigbee
    vendor: str = ""
    firmware_version: str = ""
    authenticated: bool | None = None
    encrypted: bool | None = None
    vlan_segment: str = ""
    evidence: str = ""
    observed_at: str = Field(default_factory=utc_now_iso)


class ComplianceReference(BaseModel):
    """Supporting compliance indicator (never auto-declares legal violation)."""

    framework: str
    control_id: str
    applicability: str = "applicable"
    relation: Literal["supporting_evidence", "informational_support"] = "supporting_evidence"
    note: str = "Supporting technical evidence; final compliance interpretation rests with the assessor."


class EvidenceItem(BaseModel):
    """E1-E5 classified, SHA-256 checksummed evidence artifact with chain-of-custody."""

    evidence_id: str
    engagement_id: str
    finding_id: str = ""
    module_id: str
    evidence_type: str
    title: str
    file_path: str = ""
    sha256_hash: str = ""
    summary: str = ""
    evidence_level: EvidenceLevel = EvidenceLevel.E1
    evidence_source: str = ""
    test_method: str = ""
    test_input: str = ""
    actual_observed_output: str = ""
    detection_method: DetectionMethod = DetectionMethod.PASSIVE_OS_SCAN
    captured_at: str = Field(default_factory=utc_now_iso)
    assessor_name: str = "TIRwifi Assessment Team"
    chain_of_custody: list[dict[str, str]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """Canonical finding covering all 16 SOW fields + 14 v2.0 accuracy/evidence/risk fields."""

    finding_id: str
    title: str
    severity: Severity
    affected_asset: str
    vendor_model: str = "Unknown"
    ip_address: str = ""
    mac_bssid: str = ""
    evidence: str
    description: str
    impact: str
    poc: str
    cve_ids: list[str] = Field(default_factory=list)
    cwe: str = "CWE-16"
    cvss: str = "N/A"
    cvss_score: float = 0.0
    cvss_vector: str = ""
    remediation: str
    references: list[str] = Field(default_factory=list)

    # Accuracy, Evidence & Enterprise Risk Fields
    engagement_id: str = ""
    module_id: str = ""
    check_id: str = ""
    detection_event_id: str = Field(default_factory=lambda: f"DET-{uuid.uuid4().hex[:8].upper()}")
    retest_id: str = ""
    category: FindingCategory = FindingCategory.SECURITY_VULNERABILITY
    affected_component: str = ""
    patch_status: str = ""
    evil_twin_classification: str = ""
    detection_method: DetectionMethod = DetectionMethod.PASSIVE_OS_SCAN
    validation_status: ValidationStatus = ValidationStatus.CONFIRMED
    finding_classification: FindingClassification = FindingClassification.VALIDATED_VULNERABILITY
    evidence_level: EvidenceLevel = EvidenceLevel.E1
    retest_status: RetestStatus = RetestStatus.OPEN
    confidence: Literal["High", "Medium", "Low"] = "High"
    confidence_score: float = 0.85
    completeness_score: float = 0.85
    validation_strength_score: float = 0.35
    validation_strength_label: str = "Passive Observation (E1)"
    evidence_quality_breakdown: dict[str, Any] = Field(default_factory=dict)
    risk_score: float = 0.0
    asset_criticality: float = 1.0
    compensating_controls_factor: float = 0.0
    kev_listed: bool = False
    epss_score: float | None = None
    mitre_attack: list[str] = Field(default_factory=list)
    test_method: str = ""
    test_input: str = ""
    actual_observed_output: str = ""
    evidence_source: str = ""
    hardware_or_source_used: str = ""
    limitations: str = ""
    reproduction_steps: list[str] = Field(default_factory=list)
    corroborated_by_modules: list[str] = Field(default_factory=list)
    corroboration_sources: list[str] = Field(default_factory=list)
    parent_finding_id: str = ""
    consolidated_children: list[dict[str, Any]] = Field(default_factory=list)
    reviewer_override_by: str = ""
    reviewer_override_reason: str = ""
    compliance_refs: list[ComplianceReference] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    source_tool: str = "TIRwifi"
    fingerprint: str = ""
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
        if not self.retest_id:
            seed = f"{self.engagement_id}|{self.check_id}|{self.affected_asset}|{self.mac_bssid}".lower()
            self.retest_id = f"RET-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:8].upper()}"
        if not self.affected_component:
            self.affected_component = self.check_id or self.module_id or "general"
        if not self.fingerprint:
            norm_asset = (self.mac_bssid or self.affected_asset or self.ip_address or "unknown").strip().lower()
            rule = (self.check_id or self.title).strip().lower()
            comp = self.affected_component.strip().lower()
            raw = f"{self.engagement_id.strip().lower()}|{norm_asset}|{rule}|{comp}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        if self.cvss == "N/A" and self.cvss_score > 0:
            self.cvss = f"{self.cvss_score:.1f} ({self.cvss_vector})" if self.cvss_vector else f"{self.cvss_score:.1f}"
        if not self.actual_observed_output and self.evidence:
            self.actual_observed_output = self.evidence[:400]
        if not self.reproduction_steps and self.poc:
            self.reproduction_steps = [self.poc]


class AlertRecord(BaseModel):
    """M02/M11/M24/M25 wireless anomaly or rogue AP alert."""

    alert_id: str
    engagement_id: str
    alert_type: str
    severity: Severity
    classification: Literal["observed_anomaly", "suspicious", "confirmed_rogue", "policy_drift", "threat_pattern"] = "observed_anomaly"
    affected_asset: str
    mac_bssid: str = ""
    site_id: str = "SITE-PRIMARY"
    suppressed: bool = False
    message: str
    evidence: str = ""
    created_at: str = Field(default_factory=utc_now_iso)


class RemediationRecord(BaseModel):
    """Remediation & retest tracking entity."""

    retest_id: str = Field(default_factory=lambda: f"RET-{uuid.uuid4().hex[:8].upper()}")
    engagement_id: str
    finding_id: str
    status: RetestStatus = RetestStatus.OPEN
    assigned_to: str = ""
    notes: str = ""
    retested_by: str = ""
    updated_at: str = Field(default_factory=utc_now_iso)


class ReviewerDecision(BaseModel):
    """Human reviewer false-positive marking or confidence/severity override."""

    engagement_id: str
    finding_id: str
    reviewer: str
    decision: Literal["false_positive", "confirm", "severity_override", "risk_accepted"]
    new_severity: Severity | None = None
    reason: str
    approved_at: str = Field(default_factory=utc_now_iso)


class RBACOperator(BaseModel):
    """Role-based access control operator record with optional PBKDF2-SHA256 credential hash."""

    username: str
    role: OperatorRole
    display_name: str = ""
    credential_hash: str = ""
    active: bool = True
    created_at: str = Field(default_factory=utc_now_iso)


class SensorRecord(BaseModel):
    """M25 distributed wireless assessment sensor."""

    sensor_id: str
    site_id: str
    site_name: str
    hostname: str = ""
    os_platform: str = ""
    endpoint_url: str = ""
    api_token_hash: str = ""
    status: Literal["online", "offline", "degraded"] = "online"
    capabilities: dict[str, Any] = Field(default_factory=dict)
    last_heartbeat: str = Field(default_factory=utc_now_iso)


class SpatialSurveyPoint(BaseModel):
    """M12/M17 floorplan spatial RSSI survey measurement point."""

    x: float
    y: float
    rssi_dbm: int
    zone: str = ""
    band: Band = Band.BAND_5GHZ
    channel: int = 0
    ssid: str = ""
    bssid: str = ""
    observed_at: str = Field(default_factory=utc_now_iso)


class AuditLogEntry(BaseModel):
    """M15 tamper-evident hash-chained audit log entry."""

    engagement_id: str = ""
    actor: str = "TIRwifi"
    operator_role: str = "assessor"
    action: str
    module_id: str = ""
    target: str = ""
    status: str = "OK"
    details: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    prev_hash: str = ""
    entry_hash: str = ""
    timestamp: str = Field(default_factory=utc_now_iso)


class SignedEvidenceManifest(BaseModel):
    """Ed25519 cryptographically signed evidence & findings manifest."""

    manifest_id: str
    engagement_id: str
    signer: str
    public_key_pem: str
    evidence_hashes: dict[str, str]
    findings_digest: str
    canonical_payload_sha256: str
    signature_b64: str
    created_at: str = Field(default_factory=utc_now_iso)


class CoverageAreaRecord(BaseModel):
    """M34 explicit assessment coverage telemetry per functional domain."""

    area: str
    assets_found: int = 0
    assets_discovered: int = 0
    assets_in_scope: int = 0
    assets_eligible: int = 0
    assets_tested: int = 0
    assets_assessed_ok: int = 0
    assets_skipped: int = 0
    assets_blocked: int = 0
    assets_unsupported: int = 0
    coverage_pct: float = 0.0
    status: ModuleExecutionStatus = ModuleExecutionStatus.NOT_TESTED
    missing_inputs: list[str] = Field(default_factory=list)
    notes: str = ""


class AssetFingerprintRecord(BaseModel):
    """M32 multi-attribute device identification record."""

    engagement_id: str = ""
    fingerprint_id: str
    observed_mac: str
    mac_randomized: bool = False
    device_category: Literal["access_point", "client_station", "iot_device", "bluetooth_peripheral", "unknown"] = "unknown"
    manufacturer: str = "Unknown"
    model_hint: str = "Unknown"
    os_hint: str = "Unknown"
    identity_confidence: float = 0.0
    attributes_observed: list[str] = Field(default_factory=list)
    observed_at: str = Field(default_factory=utc_now_iso)


class NetworkProfileRecord(BaseModel):
    """Reusable network profile storing non-secret topology/scope & vault credential references."""

    profile_id: str
    profile_name: str
    engagement_id: str = ""
    scope_type: Literal["corporate", "guest", "provisional", "lab"] = "provisional"
    ssid: str = ""
    bssid_patterns: list[str] = Field(default_factory=list)
    gateway_ips: list[str] = Field(default_factory=list)
    subnets_cidr: list[str] = Field(default_factory=list)
    dns_suffixes: list[str] = Field(default_factory=list)
    network_signature: str = ""
    authorized_ssids: list[str] = Field(default_factory=list)
    corporate_ssids: list[str] = Field(default_factory=list)
    guest_ssids: list[str] = Field(default_factory=list)
    approved_aps: list[ApprovedAPEntry] = Field(default_factory=list)
    vlan_cidrs: list[str] = Field(default_factory=list)
    vlan_targets: list[str] = Field(default_factory=list)
    preferred_adapter: str = ""
    controller_vendor: str = ""
    controller_url: str = ""
    nac_vendor: str = ""
    nac_url: str = ""
    preferred_access_mode: AssessmentAccessMode | None = None
    authorization_verified: bool = False
    authorization_ref: str = ""
    # Vault keys ONLY (never plaintext secrets!)
    vault_secret_refs: list[str] = Field(default_factory=list)
    notes: str = ""
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class ModuleApplicabilityRecord(BaseModel):
    """Intelligent preflight eligibility entry determining runnable vs gated modules."""

    module_id: str
    module_name: str
    selected: bool = True
    required_access_mode: AssessmentAccessMode = AssessmentAccessMode.MODE_1_PASSIVE
    predicted_status: ModuleExecutionStatus = ModuleExecutionStatus.COMPLETED
    reason: str = ""
    missing_conditions: list[str] = Field(default_factory=list)


class PreflightPlanRecord(BaseModel):
    """Structured preflight assessment startup result & dynamic execution plan."""

    network_detected: bool = False
    profile_matched: bool = False
    profile_id: str = ""
    profile_name: str = ""
    engagement_id: str = ""
    selected_access_mode: AssessmentAccessMode = AssessmentAccessMode.MODE_1_PASSIVE
    access_mode_reason: str = ""
    authorization_verified: bool = False
    controller_reachable: bool = False
    vault_credentials_available: list[str] = Field(default_factory=list)
    host_context: dict[str, Any] = Field(default_factory=dict)
    hardware_capabilities: dict[str, Any] = Field(default_factory=dict)
    selected_modules: list[ModuleApplicabilityRecord] = Field(default_factory=list)
    skipped_or_blocked_modules: list[ModuleApplicabilityRecord] = Field(default_factory=list)
    startup_sequence: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    generated_at: str = Field(default_factory=utc_now_iso)


class NetworkChangeEvent(BaseModel):
    """Continuity & network transition event triggered when host changes SSID/BSSID/gateway/interface."""

    changed: bool = False
    previous_signature: str = ""
    current_signature: str = ""
    changes: list[str] = Field(default_factory=list)
    previous_ssid: str = ""
    current_ssid: str = ""
    previous_bssid: str = ""
    current_bssid: str = ""
    action_taken: Literal["continue", "pause_and_revalidate", "abort_active_tests"] = "continue"
    detected_at: str = Field(default_factory=utc_now_iso)


class ModuleExecutionResult(BaseModel):
    """Standardized output contract returned by every module M01..M44."""

    module_id: str
    module_name: str
    engagement_id: str = ""
    status: ModuleExecutionStatus | str = ModuleExecutionStatus.COMPLETED
    detection_tiers_used: list[DetectionMethod] = Field(default_factory=list)
    capability_status: CapabilityStatus = CapabilityStatus.SUPPORTED
    hardware_or_source_used: str = ""
    unsupported_capabilities: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    assets_discovered: int = 0
    assets_in_scope: int = 0
    assets_eligible: int = 0
    assets_tested: int = 0
    assets_assessed_ok: int = 0
    assets_skipped: int = 0
    assets_blocked: int = 0
    assets_unsupported: int = 0
    missing_inputs: list[str] = Field(default_factory=list)
    coverage_pct: float = 0.0
    execution_reason: str = ""
    findings: list[Finding] = Field(default_factory=list)
    access_points: list[AccessPointRecord] = Field(default_factory=list)
    wireless_networks: list[WirelessNetworkSummary] = Field(default_factory=list)
    wireless_clients: list[WirelessClientRecord] = Field(default_factory=list)
    bluetooth_devices: list[BluetoothDeviceRecord] = Field(default_factory=list)
    rf_observations: list[RFSpectrumObservation] = Field(default_factory=list)
    network_services: list[NetworkServiceRecord] = Field(default_factory=list)
    alerts: list[AlertRecord] = Field(default_factory=list)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    artifacts: dict[str, Any] = Field(default_factory=dict)
    summary: str = ""
    duration_ms: int = 0

    @model_validator(mode="after")
    def _reconcile_execution_counters(self) -> ModuleExecutionResult:
        """Guarantee mathematical consistency across discovered/scope/tested/coverage and status."""
        if isinstance(self.status, str):
            self.status = self._normalize_exec_status(self.status)
        if self.assets_discovered == 0 and self.assets_in_scope > 0:
            self.assets_discovered = self.assets_in_scope
        if self.assets_blocked > 0 and self.assets_tested == 0 and self.status == ModuleExecutionStatus.COMPLETED:
            self.status = ModuleExecutionStatus.BLOCKED
        if self.assets_tested == 0 and self.status == ModuleExecutionStatus.COMPLETED:
            if self.module_id in {"M14", "M15", "M34", "M35", "M44"}:
                if self.assets_in_scope == 0:
                    self.assets_in_scope = max(1, len(self.findings) + len(self.evidence_items))
                    self.assets_discovered = max(self.assets_discovered, self.assets_in_scope)
                self.assets_eligible = self.assets_in_scope
                self.assets_tested = self.assets_in_scope
                self.assets_assessed_ok = self.assets_in_scope
            else:
                self.status = (
                    ModuleExecutionStatus.NOT_TESTED
                    if self.assets_in_scope > 0
                    else ModuleExecutionStatus.NOT_APPLICABLE
                )
        if self.assets_eligible == 0 and self.assets_in_scope > 0 and self.status not in (
            ModuleExecutionStatus.NOT_TESTED,
            ModuleExecutionStatus.NOT_APPLICABLE,
            ModuleExecutionStatus.BLOCKED,
            ModuleExecutionStatus.UNSUPPORTED,
            ModuleExecutionStatus.FAILED,
        ):
            self.assets_eligible = max(self.assets_tested, self.assets_in_scope - self.assets_blocked - self.assets_unsupported)
        if self.assets_assessed_ok == 0 and self.assets_tested > 0 and self.status in (
            ModuleExecutionStatus.COMPLETED,
            ModuleExecutionStatus.PARTIAL,
        ):
            self.assets_assessed_ok = self.assets_tested
        if self.assets_skipped == 0 and self.assets_in_scope > (
            self.assets_tested + self.assets_blocked + self.assets_unsupported
        ):
            self.assets_skipped = max(
                0,
                self.assets_in_scope - self.assets_tested - self.assets_blocked - self.assets_unsupported,
            )
        if self.assets_in_scope > 0:
            self.coverage_pct = round(min(100.0, (self.assets_tested / self.assets_in_scope) * 100.0), 1)
        else:
            self.coverage_pct = 0.0
        return self

    @field_validator("status", mode="before")
    @classmethod
    def _normalize_exec_status(cls, value: Any) -> ModuleExecutionStatus:
        if isinstance(value, ModuleExecutionStatus):
            return value
        text = str(value or "COMPLETED").strip().upper()
        legacy = {
            "COMPLETED": ModuleExecutionStatus.COMPLETED,
            "PARTIAL": ModuleExecutionStatus.PARTIAL,
            "SKIPPED": ModuleExecutionStatus.NOT_TESTED,
            "NOT_TESTED": ModuleExecutionStatus.NOT_TESTED,
            "NOT_APPLICABLE": ModuleExecutionStatus.NOT_APPLICABLE,
            "BLOCKED": ModuleExecutionStatus.BLOCKED,
            "ABORTED": ModuleExecutionStatus.BLOCKED,
            "ERROR": ModuleExecutionStatus.FAILED,
            "FAILED": ModuleExecutionStatus.FAILED,
            "UNSUPPORTED": ModuleExecutionStatus.UNSUPPORTED,
        }
        return legacy.get(text, ModuleExecutionStatus.COMPLETED)
