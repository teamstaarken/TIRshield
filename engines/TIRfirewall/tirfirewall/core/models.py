"""Common normalized firewall data model (lossless across vendors).

All assessment engines operate primarily on `NormalizedFirewallConfig`.
Vendor-specific attributes are preserved inside `vendor_extensions` without
discarding information during normalization.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from tirfirewall.core.constants import (
    AssessmentProfile,
    AssetClass,
    BaselineProfile,
    NatPolicyOrder,
    ZoneCategory,
)


class AssetContext(BaseModel):
    """Business context & asset classification (Section 3.3)."""

    owner: str | None = None
    asset_class: AssetClass = AssetClass.PRODUCTION_SERVER
    business_criticality: str = "high"  # critical | high | medium | low
    data_sensitivity: str = "confidential"  # restricted | confidential | internal | public
    internet_exposed: bool = False
    business_justification: str | None = None
    baseline_profile: BaselineProfile = BaselineProfile.ENTERPRISE_PERIMETER
    cert_in_scope: bool | None = None  # None = scope determination required (never blanket-assumed!)


class ParserCoverageReport(BaseModel):
    """Semantic parser coverage & completeness report (Gap 1)."""

    total_sections_discovered: int = 0
    parsed_sections: list[str] = Field(default_factory=list)
    partial_sections: list[str] = Field(default_factory=list)
    unsupported_sections: list[str] = Field(default_factory=list)
    failed_sections: list[str] = Field(default_factory=list)
    unresolved_references: list[str] = Field(default_factory=list)
    duplicate_or_conflicting_objects: list[str] = Field(default_factory=list)
    affected_security_domains: list[str] = Field(default_factory=list)
    parser_confidence_percent: float = 0.0
    schema_version_detected: str | None = None


class SecretIndicator(BaseModel):
    """Non-reversible metadata computed in-memory BEFORE secret redaction.

    Allows cryptographic and password-strength checks without ever storing,
    logging, or displaying actual secrets.
    """

    field_name: str
    context: str
    present: bool = True
    is_encrypted_or_hashed: bool = False
    hash_scheme: str = "unknown"  # e.g. pbkdf2, sha512crypt, bcrypt, md5, type7, plaintext
    is_weak_scheme: bool = False
    is_default_credential: bool = False
    reuse_digest: str | None = None  # Salted non-reversible digest for detecting secret reuse across objects
    length_bucket: str = "unknown"  # empty | short(<8) | medium(8-11) | strong(12-19) | very_strong(20+)
    entropy_class: str = "unknown"  # low | medium | high | unknown


class AssetInfo(BaseModel):
    """Normalized firewall/WAF/cloud-firewall asset identification."""

    asset_id: str
    vendor: str
    platform: str
    model: str | None = None
    hostname: str = "unknown-device"
    management_ip: str | None = None
    firmware_version: str | None = None
    build_number: str | None = None
    serial_number: str | None = None
    hotfix_or_take: str | None = None
    os_family: str | None = None
    assessment_profile: AssessmentProfile = AssessmentProfile.NETWORK_FIREWALL
    environment: str = "production"
    criticality: str = "high"  # critical | high | medium | low
    region_or_site: str | None = None
    uptime_days: float | None = None
    config_timestamp: datetime | None = None
    nat_policy_order: NatPolicyOrder = NatPolicyOrder.UNKNOWN
    is_virtual: bool = False
    is_cloud: bool = False
    cpe: str | None = None
    context: AssetContext = Field(default_factory=AssetContext)


class NetworkInterface(BaseModel):
    """Normalized interface or VLAN logical interface."""

    name: str
    alias: str | None = None
    zone: str | None = None
    ip_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    vlan_id: int | None = None
    parent_interface: str | None = None
    allowed_access: list[str] = Field(default_factory=list)  # https, ssh, ping, http, telnet, snmp, ...
    trusted_hosts: list[str] = Field(default_factory=list)
    anti_spoofing_enabled: bool | None = None
    urpf_mode: str | None = None
    status: str = "up"
    role: str | None = None  # wan, lan, dmz, mgmt, ha, trunk
    is_management: bool = False
    security_level: int | None = None
    trunk_allowed_vlans: list[str] = Field(default_factory=list)
    native_vlan: int | None = None
    description: str | None = None
    vendor_extensions: dict[str, Any] = Field(default_factory=dict)


class SecurityZone(BaseModel):
    """Normalized security zone."""

    name: str
    category: ZoneCategory = ZoneCategory.UNKNOWN
    interfaces: list[str] = Field(default_factory=list)
    default_intrazone_action: str | None = None  # allow | deny | unknown
    default_interzone_action: str | None = None
    description: str | None = None


class AddressObject(BaseModel):
    """Normalized address object or group."""

    name: str
    obj_type: str = "ip"  # ip | subnet | range | fqdn | wildcard | group | geography | dynamic | any
    values: list[str] = Field(default_factory=list)  # CIDRs, IPs, ranges, FQDNs
    members: list[str] = Field(default_factory=list)  # For groups
    comment: str | None = None
    ip_version: int | None = None  # 4 | 6 | None


class ServiceObject(BaseModel):
    """Normalized service object or group."""

    name: str
    obj_type: str = "service"  # service | group | any | app
    protocol: str | None = None  # tcp | udp | icmp | icmpv6 | ip | sctp | any
    dst_ports: list[str] = Field(default_factory=list)  # e.g. ["443", "8000-8080"]
    src_ports: list[str] = Field(default_factory=list)
    members: list[str] = Field(default_factory=list)
    comment: str | None = None


class FirewallRule(BaseModel):
    """Normalized firewall security policy rule."""

    rule_id: str
    name: str = ""
    policy_table: str = "default"
    order: int = 0
    direction: str = "any"  # inbound | outbound | internal | interzone | floating | any
    ip_version: str = "ipv4"  # ipv4 | ipv6 | dual
    source_zones: list[str] = Field(default_factory=list)
    destination_zones: list[str] = Field(default_factory=list)
    source_addresses: list[str] = Field(default_factory=list)
    destination_addresses: list[str] = Field(default_factory=list)
    source_negated: bool = False
    destination_negated: bool = False
    services: list[str] = Field(default_factory=list)
    applications: list[str] = Field(default_factory=list)
    service_negated: bool = False
    action: str = "allow"  # allow | deny | drop | reject | reset
    enabled: bool = True
    logging_enabled: bool | None = None
    log_setting: str | None = None  # all | utm | start | end | deny | none | unknown
    log_at_session_start: bool | None = None
    nat_enabled: bool = False
    nat_type: str | None = None
    hit_count: int | None = None
    hit_count_available: bool = False
    observation_window_days: float | None = None
    schedule: str | None = None
    expires_at: datetime | None = None
    owner: str | None = None
    ticket_ref: str | None = None
    comment: str | None = None
    security_profiles: dict[str, str] = Field(default_factory=dict)  # av, ips, webfilter, ssl_inspection, app_control
    ssl_inspection_enabled: bool | None = None
    is_implicit_default: bool = False
    is_emergency: bool = False
    is_exception: bool = False
    stateful: bool = True
    user_identities: list[str] = Field(default_factory=list)
    geo_sources: list[str] = Field(default_factory=list)
    geo_destinations: list[str] = Field(default_factory=list)
    policy_scope: str = "local"  # local | global | central
    vdom_or_vsys: str | None = None
    vpn_tunnel_ref: str | None = None
    rule_age_days: int | None = None
    last_modified: str | None = None
    source_line: int | None = None
    raw_snippet: str = ""  # ALWAYS redacted before persistence
    vendor_extensions: dict[str, Any] = Field(default_factory=dict)


class NatRule(BaseModel):
    """Normalized NAT / VIP / IP Pool rule."""

    rule_id: str
    name: str = ""
    nat_type: str = "unknown"  # dnat | snat | masquerade | static | twice | vip | pool | no_nat
    order: int = 0
    enabled: bool = True
    source_zones: list[str] = Field(default_factory=list)
    destination_zones: list[str] = Field(default_factory=list)
    original_source: list[str] = Field(default_factory=list)
    original_destination: list[str] = Field(default_factory=list)
    original_service: list[str] = Field(default_factory=list)
    translated_source: list[str] = Field(default_factory=list)
    translated_destination: list[str] = Field(default_factory=list)
    translated_service: list[str] = Field(default_factory=list)
    comment: str | None = None
    source_line: int | None = None
    raw_snippet: str = ""
    vendor_extensions: dict[str, Any] = Field(default_factory=dict)


class RouteEntry(BaseModel):
    """Normalized static/connected route."""

    destination: str
    gateway: str | None = None
    interface: str | None = None
    zone: str | None = None
    distance: int | None = None
    route_type: str = "static"
    enabled: bool = True


class AdminAccount(BaseModel):
    """Normalized administrative user account (secrets NEVER stored)."""

    username: str
    role: str = "unknown"
    is_super_admin: bool = False
    auth_type: str = "local"  # local | ldap | radius | tacacs | saml | sso | certificate
    mfa_enabled: bool | None = None
    trusted_hosts: list[str] = Field(default_factory=list)
    is_default_account: bool = False
    is_break_glass: bool = False
    enabled: bool = True
    password_indicator: SecretIndicator | None = None
    api_key_present: bool = False
    api_key_restricted_ips: list[str] = Field(default_factory=list)
    last_login: datetime | None = None
    last_login_available: bool = False
    is_shared_account: bool = False
    password_expiry_enabled: bool | None = None
    api_permissions: list[str] = Field(default_factory=list)
    source_line: int | None = None


class AdminSecurityConfig(BaseModel):
    """Global administrative access & hardening settings."""

    accounts: list[AdminAccount] = Field(default_factory=list)
    management_interfaces: list[str] = Field(default_factory=list)
    insecure_services_enabled: list[str] = Field(default_factory=list)  # http, telnet, snmpv1, snmpv2c, ftp, tftp
    https_enabled: bool | None = None
    https_min_tls: str | None = None
    ssh_enabled: bool | None = None
    ssh_version: str | None = None
    ssh_weak_ciphers: list[str] = Field(default_factory=list)
    ssh_weak_kex: list[str] = Field(default_factory=list)
    ssh_weak_macs: list[str] = Field(default_factory=list)
    ssh_root_login: bool | None = None
    idle_timeout_minutes: int | None = None
    lockout_enabled: bool | None = None
    lockout_threshold: int | None = None
    lockout_duration_seconds: int | None = None
    password_policy_enabled: bool | None = None
    password_min_length: int | None = None
    password_complexity: bool | None = None
    mfa_global_enabled: bool | None = None
    central_auth_configured: bool | None = None
    central_auth_methods: list[str] = Field(default_factory=list)
    rbac_configured: bool | None = None
    login_banner_configured: bool | None = None
    snmp_enabled: bool | None = None
    snmp_versions: list[str] = Field(default_factory=list)  # v1, v2c, v3-noauth, v3-authnopriv, v3-authpriv
    snmp_community_indicators: list[SecretIndicator] = Field(default_factory=list)
    snmp_trusted_hosts: list[str] = Field(default_factory=list)
    console_timeout_minutes: int | None = None
    commit_comment_required: bool | None = None
    secret_indicators: list[SecretIndicator] = Field(default_factory=list)


class VpnTunnel(BaseModel):
    """Normalized IPsec site-to-site or remote-access VPN tunnel."""

    name: str
    vpn_type: str = "ipsec_s2s"  # ipsec_s2s | ipsec_ra | ssl_vpn | openvpn | wireguard
    ike_version: str | None = None  # ikev1 | ikev2 | both | unknown
    ike_mode: str | None = None  # main | aggressive | n/a
    auth_method: str | None = None  # psk | certificate | eap | xauth | saml
    phase1_encryption: list[str] = Field(default_factory=list)
    phase1_integrity: list[str] = Field(default_factory=list)
    phase1_dh_groups: list[str] = Field(default_factory=list)
    phase1_lifetime_seconds: int | None = None
    phase2_encryption: list[str] = Field(default_factory=list)
    phase2_integrity: list[str] = Field(default_factory=list)
    pfs_enabled: bool | None = None
    pfs_dh_groups: list[str] = Field(default_factory=list)
    phase2_lifetime_seconds: int | None = None
    dpd_enabled: bool | None = None
    anti_replay_enabled: bool | None = None
    remote_peer: str | None = None
    local_subnets: list[str] = Field(default_factory=list)
    remote_subnets: list[str] = Field(default_factory=list)
    split_tunnel_enabled: bool | None = None
    split_tunnel_routes: list[str] = Field(default_factory=list)
    mfa_enabled: bool | None = None
    min_tls_version: str | None = None
    weak_ciphers: list[str] = Field(default_factory=list)
    certificate_name: str | None = None
    certificate_expired: bool | None = None
    certificate_self_signed: bool | None = None
    certificate_key_bits: int | None = None
    certificate_sig_alg: str | None = None
    logging_enabled: bool | None = None
    psk_indicator: SecretIndicator | None = None
    enabled: bool = True
    interface: str | None = None
    allowed_users_or_groups: list[str] = Field(default_factory=list)
    reachable_internal_networks: list[str] = Field(default_factory=list)
    crl_ocsp_configured: bool | None = None
    vpn_to_vpn_allowed: bool | None = None
    phase1_phase2_mismatch: bool | None = None
    pqc_ppk_configured: bool | None = None  # RFC 8784 Post-quantum Pre-shared Key
    pqc_hybrid_kem: str | None = None  # e.g., ML-KEM-768 / Kyber hybrid
    source_line: int | None = None


class LoggingConfig(BaseModel):
    """Normalized logging, SIEM, and time synchronization configuration."""

    traffic_logging_enabled: bool | None = None
    admin_logging_enabled: bool | None = None
    security_event_logging_enabled: bool | None = None
    deny_logging_enabled: bool | None = None
    implicit_deny_logging_enabled: bool | None = None
    session_start_end_logging: bool | None = None
    vpn_logging_enabled: bool | None = None
    log_forwarding_enabled: bool | None = None
    siem_destinations: list[str] = Field(default_factory=list)
    siem_transport: list[str] = Field(default_factory=list)  # tls, tcp, udp, https, proprietary
    siem_delivery_verified: bool | None = None  # MUST remain None unless externally verified!
    siem_delivery_verification_evidence: str | None = None
    local_disk_logging: bool | None = None
    log_retention_days: int | None = None
    log_overflow_action: str | None = None  # overwrite | stop | drop | alert
    ntp_configured: bool | None = None
    ntp_servers: list[str] = Field(default_factory=list)
    ntp_authenticated: bool | None = None
    timezone: str | None = None
    alerting_configured: bool | None = None
    alert_destinations: list[str] = Field(default_factory=list)
    log_source_identified: bool | None = None
    delivery_ack_configured: bool | None = None
    failed_log_alerting: bool | None = None
    log_integrity_protection: bool | None = None
    log_access_restricted: bool | None = None
    cert_in_scope_applicable: bool | None = None  # Explicit scope; never blanket-applied!


class HaBackupConfig(BaseModel):
    """Normalized high-availability and configuration backup posture."""

    ha_enabled: bool | None = None
    ha_mode: str | None = None  # active_passive | active_active | cluster | carp | vrrp | standalone
    ha_group_name: str | None = None
    ha_members: list[str] = Field(default_factory=list)
    ha_firmware_consistent: bool | None = None
    heartbeat_interfaces: list[str] = Field(default_factory=list)
    dedicated_heartbeat: bool | None = None
    ha_encrypted: bool | None = None
    ha_authenticated: bool | None = None
    session_sync_enabled: bool | None = None
    failover_monitoring_enabled: bool | None = None
    monitored_interfaces: list[str] = Field(default_factory=list)
    override_preempt_enabled: bool | None = None
    split_brain_protection: bool | None = None
    sync_status: str | None = None
    backup_configured: bool | None = None
    backup_scheduled: bool | None = None
    backup_frequency: str | None = None
    backup_encrypted: bool | None = None
    backup_protocol: str | None = None  # scp, sftp, https, ftp, tftp, local
    backup_destinations: list[str] = Field(default_factory=list)
    backup_access_restricted: bool | None = None
    recovery_doc_available: bool | None = None
    config_autosave_enabled: bool | None = None
    backup_integrity_verified: bool | None = None
    backup_version_tracking: bool | None = None
    ha_peer_consistent: bool | None = None
    ha_failover_state: str | None = None


class WafVirtualServer(BaseModel):
    """F5 BIG-IP Advanced WAF virtual server."""

    name: str
    destination: str
    port: int | None = None
    protocol: str = "tcp"
    pool: str | None = None
    waf_policy: str | None = None
    ssl_profile_client: str | None = None
    min_tls_version: str | None = None
    http_profile: str | None = None
    logging_profiles: list[str] = Field(default_factory=list)
    dos_profile: str | None = None
    bot_profile: str | None = None
    enabled: bool = True


class WafPolicy(BaseModel):
    """F5 BIG-IP Advanced WAF security policy."""

    name: str
    enforcement_mode: str = "unknown"  # blocking | transparent | unknown
    signature_staging_enabled: bool | None = None
    signature_sets: list[str] = Field(default_factory=list)
    signature_last_updated: str | None = None
    learning_mode: str | None = None  # automatic | manual | disabled
    bot_defense_enabled: bool | None = None
    dos_protection_enabled: bool | None = None
    csrf_protection_enabled: bool | None = None
    cookie_encryption_enabled: bool | None = None
    data_guard_enabled: bool | None = None
    allowed_methods: list[str] = Field(default_factory=list)
    blocked_violations: list[str] = Field(default_factory=list)
    disabled_violations: list[str] = Field(default_factory=list)
    logging_enabled: bool | None = None
    enabled: bool = True


class WafConfig(BaseModel):
    """Normalized WAF-specific profile (used by F5 BIG-IP Advanced WAF)."""

    virtual_servers: list[WafVirtualServer] = Field(default_factory=list)
    policies: list[WafPolicy] = Field(default_factory=list)
    logging_profiles: list[str] = Field(default_factory=list)
    asm_enabled: bool | None = None
    signature_auto_update: bool | None = None


class CloudConfig(BaseModel):
    """Normalized cloud-native firewall configuration metadata."""

    provider: str  # aws | azure | gcp | cloudflare | vmware_nsx
    account_or_subscription: str | None = None
    region: str | None = None
    firewall_name: str = ""
    resource_arn_or_id: str | None = None
    stateless_default_actions: list[str] = Field(default_factory=list)
    stateless_fragment_default_actions: list[str] = Field(default_factory=list)
    stateful_rule_order: str | None = None  # STRICT_ORDER | DEFAULT_ACTION_ORDER
    logging_destinations: list[str] = Field(default_factory=list)
    log_types_enabled: list[str] = Field(default_factory=list)  # FLOW | ALERT | TLS
    encryption_at_rest_kms: bool | None = None
    customer_managed_key: bool | None = None
    delete_protection_enabled: bool | None = None
    subnet_change_protection: bool | None = None
    az_count: int | None = None
    idps_mode: str | None = None  # Off | Alert | Deny
    tls_inspection_enabled: bool | None = None
    dns_proxy_enabled: bool | None = None
    threat_intel_mode: str | None = None  # Off | Alert | Deny
    forced_tunneling_enabled: bool | None = None
    iam_wildcard_principals: list[str] = Field(default_factory=list)
    public_exposure_flags: list[str] = Field(default_factory=list)
    applied_to_scope: list[str] = Field(default_factory=list)
    routing_summary: list[str] = Field(default_factory=list)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedFirewallConfig(BaseModel):
    """Canonical vendor-independent representation consumed by all assessment engines."""

    schema_version: str = "1.0.0"
    asset: AssetInfo
    source_filename: str = ""
    source_format: str = "unknown"
    raw_sha256: str = ""
    redacted_sha256: str = ""
    secrets_redacted_count: int = 0
    redaction_categories: dict[str, int] = Field(default_factory=dict)
    interfaces: list[NetworkInterface] = Field(default_factory=list)
    zones: list[SecurityZone] = Field(default_factory=list)
    address_objects: dict[str, AddressObject] = Field(default_factory=dict)
    service_objects: dict[str, ServiceObject] = Field(default_factory=dict)
    rules: list[FirewallRule] = Field(default_factory=list)
    nat_rules: list[NatRule] = Field(default_factory=list)
    routes: list[RouteEntry] = Field(default_factory=list)
    admin: AdminSecurityConfig = Field(default_factory=AdminSecurityConfig)
    vpn_tunnels: list[VpnTunnel] = Field(default_factory=list)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    ha_backup: HaBackupConfig = Field(default_factory=HaBackupConfig)
    waf: WafConfig | None = None
    cloud: CloudConfig | None = None
    features_enabled: list[str] = Field(default_factory=list)
    ipv6_enabled_on_interfaces: bool = False
    parse_warnings: list[str] = Field(default_factory=list)
    unparsed_sections: list[str] = Field(default_factory=list)
    completeness_score: float = 0.0
    parser_coverage: ParserCoverageReport = Field(default_factory=ParserCoverageReport)
    vendor_extensions: dict[str, Any] = Field(default_factory=dict)
