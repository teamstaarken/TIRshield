"""Canonical constants, module registry (M01-M24), enums, and security port tables."""

from __future__ import annotations

from enum import Enum

# Canonical M01-M24 module registry (resolves SOW Section 3.1 vs Section 5 collision)
MODULE_REGISTRY: dict[str, dict[str, str]] = {
    "M01": {"name": "Core Platform", "sow_ref": "3.1, 5 (M01)"},
    "M02": {"name": "Engagement Manager", "sow_ref": "3.1, 5 (M02)"},
    "M03": {"name": "Vendor Detection", "sow_ref": "3.1, 5 (M03)"},
    "M04": {"name": "Vendor Adapter Framework", "sow_ref": "3.1, 4.3"},
    "M05": {"name": "Configuration Ingestion", "sow_ref": "3.1, 5 (M01-M03)"},
    "M06": {"name": "Rulebase Analysis & Optimization", "sow_ref": "3.1, 5 (M04-M05)"},
    "M07": {"name": "CIS Benchmark Engine", "sow_ref": "3.1, 6"},
    "M08": {"name": "Administrative Security", "sow_ref": "3.1, 5 (M06)"},
    "M09": {"name": "VPN Security Engine", "sow_ref": "3.1, 5 (M07)"},
    "M10": {"name": "Segmentation Engine", "sow_ref": "3.1, 5 (M08)"},
    "M11": {"name": "Logging & Monitoring", "sow_ref": "3.1, 5 (M09)"},
    "M12": {"name": "Firmware Intelligence", "sow_ref": "3.1, 5 (M10)"},
    "M13": {"name": "Vulnerability Intelligence", "sow_ref": "3.1, 5 (M10), 7"},
    "M14": {"name": "HA & Backup Assessment", "sow_ref": "3.1, 5 (M11)"},
    "M15": {"name": "Risk & Correlation Engine", "sow_ref": "3.1, 8"},
    "M16": {"name": "Evidence Management", "sow_ref": "3.1, 9"},
    "M17": {"name": "Remediation Engine", "sow_ref": "3.1, 11"},
    "M18": {"name": "Retest Engine", "sow_ref": "3.1, 11"},
    "M19": {"name": "Reporting Engine", "sow_ref": "3.1, 10"},
    "M20": {"name": "Dashboard & History", "sow_ref": "3.1, 12.6"},
    "M21": {"name": "Cloud Firewall Engine", "sow_ref": "3.1, 4.2"},
    "M22": {"name": "Manual Assessment Engine", "sow_ref": "3.1, 5"},
    "M23": {"name": "API & Integration", "sow_ref": "3.1, 12.5"},
    "M24": {"name": "Security & Audit Controls", "sow_ref": "3.1, 15.3"},
    "M25": {"name": "Configuration Readiness Engine", "sow_ref": "Gap 1, 3.1"},
    "M26": {"name": "NAT Security Engine", "sow_ref": "Gap 3"},
    "M27": {"name": "Identity & Access Correlation", "sow_ref": "Gap 8"},
    "M28": {"name": "Attack Surface Engine", "sow_ref": "Sec 5 (M28)"},
    "M29": {"name": "Policy Simulation Engine", "sow_ref": "Sec 5 (M29)"},
    "M30": {"name": "Security Baseline Engine", "sow_ref": "3.4, Sec 5 (M30)"},
    "M31": {"name": "Finding Correlation Engine", "sow_ref": "3.2, Sec 5 (M31)"},
    "M32": {"name": "Assessment Quality Engine", "sow_ref": "Gap 15, Sec 5 (M32)"},
    "M33": {"name": "Network Path Verification", "sow_ref": "Gap 4, Sec 5 (M33)"},
    "M34": {"name": "Recovery Readiness Engine", "sow_ref": "Gap 12, Sec 5 (M34)"},
    "M35": {"name": "Guided Assessment Engine", "sow_ref": "3.5, Sec 5 (M35)"},
    "M36": {"name": "Unified Policy Repository", "sow_ref": "FireMon Parity (M36)"},
    "M37": {"name": "Secure Device Collection", "sow_ref": "FireMon Parity (M37)"},
    "M38": {"name": "Configuration Change Monitoring", "sow_ref": "FireMon Parity (M38)"},
    "M39": {"name": "Normalized Policy Intelligence", "sow_ref": "FireMon Parity (M39)"},
    "M40": {"name": "Advanced Policy Search", "sow_ref": "FireMon Parity (M40)"},
    "M41": {"name": "Rule Ownership Intelligence", "sow_ref": "FireMon Parity (M41)"},
    "M42": {"name": "Rule Recertification", "sow_ref": "FireMon Parity (M42)"},
    "M43": {"name": "Policy Optimization Workbench", "sow_ref": "FireMon Parity (M43)"},
    "M44": {"name": "Pre-change Risk Analysis", "sow_ref": "FireMon Parity (M44)"},
    "M45": {"name": "Enterprise Workflow Integration (ITSM)", "sow_ref": "FireMon Parity (M45)"},
    "M46": {"name": "Dynamic Network Topology", "sow_ref": "Tufin Parity (M46)"},
    "M47": {"name": "Multi-Hop Path Analysis", "sow_ref": "Tufin Parity (M47)"},
    "M48": {"name": "Routing and NAT Intelligence", "sow_ref": "Tufin Parity (M48)"},
    "M49": {"name": "Application Connectivity Mapping", "sow_ref": "Tufin Parity (M49)"},
    "M50": {"name": "Unified Segmentation Matrix", "sow_ref": "Tufin Parity (M50)"},
    "M51": {"name": "Network Access Request Management", "sow_ref": "Tufin Parity (M51)"},
    "M52": {"name": "Policy Change Designer", "sow_ref": "Tufin Parity (M52)"},
    "M53": {"name": "Network Change Verification", "sow_ref": "Tufin Parity (M53)"},
    "M54": {"name": "Hybrid Network Coverage", "sow_ref": "Tufin Parity (M54)"},
    "M55": {"name": "Continuous Security Assurance", "sow_ref": "Tufin Parity (M55)"},
    "M56": {"name": "Default Configuration Intelligence & Semantic Validation", "sow_ref": "Nipper P0 (M56)"},
    "M57": {"name": "Expanded Vendor Hardening & Benchmark Coverage", "sow_ref": "Nipper P0 (M57)"},
    "M58": {"name": "Control-Level Pass/Fail Evidence & Coverage Accuracy", "sow_ref": "Nipper P0 (M58)"},
    "M59": {"name": "Vendor-Specific Remediation Library", "sow_ref": "Nipper P0 (M59)"},
}


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
        }[self]


class ControlStatus(str, Enum):
    """Compliance benchmark control outcome (strictly distinct from FindingStatus)."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    NOT_APPLICABLE = "NOT APPLICABLE"
    NOT_ASSESSED = "NOT ASSESSED"
    MANUAL_REVIEW = "MANUAL REVIEW"


class FindingStatus(str, Enum):
    """Unified finding lifecycle status (resolves SOW 10.2 vs 11 mismatch)."""

    IDENTIFIED = "Identified"
    OPEN = "Open"
    REMEDIATION_ASSIGNED = "Remediation Assigned"
    IN_PROGRESS = "In Progress"
    READY_FOR_RETEST = "Ready for Retest"
    CLOSED = "Closed"
    PARTIALLY_CLOSED = "Partially Closed"
    REOPENED = "Reopened"
    FALSE_POSITIVE = "False Positive"
    ACCEPTED_RISK = "Accepted Risk"
    DEFERRED = "Deferred"
    NOT_APPLICABLE = "Not Applicable"


class ValidationStatus(str, Enum):
    UNVERIFIED = "Unverified"
    CONFIRMED = "Confirmed"
    NEEDS_REVIEW = "Needs Analyst Review"
    REJECTED = "Rejected"


class RetestStatus(str, Enum):
    NOT_RETESTED = "Not Retested"
    RESOLVED = "Resolved"
    PARTIALLY_RESOLVED = "Partially Resolved"
    STILL_OPEN = "Still Open"
    REOPENED = "Reopened"
    CANNOT_VERIFY = "Cannot Verify"


class VulnerabilityApplicability(str, Enum):
    """Exact 7-state vulnerability applicability taxonomy (Gap 6)."""

    CONFIRMED_AFFECTED = "Confirmed Affected"
    POTENTIALLY_AFFECTED = "Potentially Affected"
    NOT_AFFECTED = "Not Affected"
    FIXED_BY_VENDOR_PATCH = "Fixed by Vendor Patch"
    END_OF_SUPPORT = "End of Support"
    UNKNOWN_APPLICABILITY = "Unknown Applicability"
    INTELLIGENCE_UNAVAILABLE = "Intelligence Unavailable"
    # Backwards-compatible aliases
    CONFIRMED_APPLICABLE = "Confirmed Affected"
    POTENTIALLY_APPLICABLE = "Potentially Affected"
    NOT_APPLICABLE = "Not Affected"
    INSUFFICIENT_INFO = "Unknown Applicability"


class RuleUsageStatus(str, Enum):
    CONFIRMED_UNUSED = "Confirmed Unused"
    POTENTIALLY_UNUSED = "Potentially Unused"
    ACTIVE = "Active"
    NO_HIT_DATA = "No Hit-Counter Data Available"
    UNKNOWN = "Unknown Usage Status"


class PathConfidence(str, Enum):
    THEORETICAL_POLICY = "theoretical_path"
    CONFIG_VALIDATED = "configuration_validated_path"
    ROUTING_CONSTRAINED = "configuration_validated_path"
    VERIFIED_REACHABLE = "reachability_verified_path"


class DriftClassification(str, Enum):
    SECURITY_IMPROVING = "Security Improving"
    SECURITY_DEGRADING = "Security Degrading"
    OPERATIONAL_CHANGE = "Operational Change"
    INFORMATIONAL_CHANGE = "Informational Change"
    UNKNOWN_IMPACT = "Unknown Impact"


class AssetClass(str, Enum):
    CRITICAL_INFRASTRUCTURE = "critical_infrastructure"
    PRODUCTION_SERVER = "production_server"
    DATABASE = "database"
    USER_NETWORK = "user_network"
    DMZ = "dmz"
    GUEST = "guest"
    MANAGEMENT = "management"
    DEVELOPMENT = "development"


class BaselineProfile(str, Enum):
    ENTERPRISE_PERIMETER = "enterprise_perimeter"
    DATA_CENTER = "data_center"
    BRANCH_OFFICE = "branch_office"
    INTERNAL_SEGMENTATION = "internal_segmentation"
    CLOUD_PERIMETER = "cloud_perimeter"
    REMOTE_ACCESS_VPN = "remote_access_vpn"
    WAF = "waf"


class SimulationOutcome(str, Enum):
    ALLOWED = "Allowed"
    DENIED = "Denied"
    NAT_TRANSLATED = "NAT Translated"
    CONDITIONAL = "Conditional"
    INDETERMINATE = "Indeterminate"


class AssessmentRunState(str, Enum):
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    INTERRUPTED = "interrupted"
    FAILED = "failed"


class NatPolicyOrder(str, Enum):
    PRE_NAT_DEST = "pre_nat_dest"
    POST_NAT_DEST = "post_nat_dest"
    MAPPED_VS_REAL = "mapped_vs_real"
    UNKNOWN = "unknown"


class AdapterSupportTier(str, Enum):
    PRODUCTION = "production_ready"
    BETA = "beta_parser"
    CATALOG_STUB = "catalog_manual_only"


class AssessmentProfile(str, Enum):
    NETWORK_FIREWALL = "network_firewall"
    WAF = "waf"
    CLOUD_FIREWALL = "cloud_firewall"
    HYBRID = "hybrid"


class RiskDomain(str, Enum):
    CONFIGURATION = "Configuration Risk"
    VULNERABILITY = "Vulnerability Risk"
    RULEBASE = "Rulebase Exposure"
    CRYPTOGRAPHY = "Cryptographic Weakness"
    SEGMENTATION = "Segmentation Exposure"
    LOGGING = "Monitoring & Audit Gap"
    RESILIENCE = "Availability & Resilience"
    WAF = "Web Application Protection"
    CLOUD = "Cloud Security Exposure"


class ZoneCategory(str, Enum):
    UNTRUST = "untrust"
    DMZ = "dmz"
    INTERNAL = "internal"
    MANAGEMENT = "management"
    GUEST = "guest"
    CRITICAL = "critical"
    OT = "ot"
    VPN = "vpn"
    CLOUD = "cloud"
    UNKNOWN = "unknown"


# High-risk / management / insecure service port dictionaries (deterministic rulebase intelligence)
MANAGEMENT_PORTS: dict[int, str] = {
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    161: "SNMP",
    162: "SNMP-Trap",
    443: "HTTPS",
    514: "Syslog",
    1723: "PPTP",
    3389: "RDP",
    4444: "Admin/Alt-Mgmt",
    5900: "VNC",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    8080: "HTTP-Alt",
    8291: "MikroTik-Winbox",
    8443: "HTTPS-Alt/Mgmt",
    8728: "RouterOS-API",
    8729: "RouterOS-API-SSL",
    10000: "Webmin",
    10443: "SSL-VPN/Mgmt",
}

INSECURE_PLAINTEXT_PORTS: dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    23: "Telnet",
    69: "TFTP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    161: "SNMPv1/v2c",
    389: "LDAP",
    512: "rexec",
    513: "rlogin",
    514: "rsh/Syslog-UDP",
    1433: "MSSQL",
    1521: "Oracle-DB",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

RISKY_EGRESS_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    139: "NetBIOS-SSN",
    389: "LDAP",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    4444: "Common-C2/Metasploit",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    6667: "IRC",
    6697: "IRC-TLS",
}

RISKY_DATABASE_PORTS: dict[int, str] = {
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

WEAK_CIPHERS: set[str] = {
    "des",
    "des-cbc",
    "3des",
    "3des-cbc",
    "triple-des",
    "rc4",
    "blowfish",
    "cast128",
    "null",
    "none",
    "aes128-cbc",  # flagged as legacy/suboptimal only in strict profiles; handled distinctly
}

BROKEN_CIPHERS: set[str] = {"des", "des-cbc", "3des", "3des-cbc", "triple-des", "rc4", "blowfish", "null", "none"}
WEAK_HASHES: set[str] = {"md5", "sha1", "sha-1", "hmac-md5", "hmac-sha1", "none", "null"}
WEAK_DH_GROUPS: set[str] = {"1", "2", "5", "22", "23", "24", "group1", "group2", "group5", "dh1", "dh2", "dh5"}
LEGACY_DH_GROUPS: set[str] = {"14", "group14", "dh14"}
WEAK_HASH_SCHEMES: set[str] = {"plaintext", "type7", "md5", "md5crypt", "des", "cisco_type7", "reversible"}

ANY_TOKENS: set[str] = {
    "any",
    "all",
    "0.0.0.0/0",
    "::/0",
    "0.0.0.0 0.0.0.0",
    "any-ipv4",
    "any-ipv6",
    "any4",
    "any6",
    "internet",
    "*",
}

UNTRUST_ZONE_HINTS: tuple[str, ...] = (
    "wan",
    "untrust",
    "outside",
    "ext",
    "external",
    "internet",
    "public",
    "inet",
    "edge",
    "pppoe",
)

DMZ_ZONE_HINTS: tuple[str, ...] = ("dmz", "perimeter", "proxy", "waf", "public-app", "ext-app")
MGMT_ZONE_HINTS: tuple[str, ...] = ("mgmt", "management", "oam", "oob", "admin", "ha", "sync")
GUEST_ZONE_HINTS: tuple[str, ...] = ("guest", "visitor", "wifi-guest", "byod", "hotspot", "public-wifi")
CRITICAL_ZONE_HINTS: tuple[str, ...] = (
    "db",
    "database",
    "pci",
    "cde",
    "cardholder",
    "core",
    "prod",
    "production",
    "finance",
    "hr",
    "ad",
    "dc",
    "domain",
    "vault",
    "secret",
    "critical",
    "server",
)
OT_ZONE_HINTS: tuple[str, ...] = ("ot", "ics", "scada", "plc", "iot", "industrial", "bms", "cctv")
VPN_ZONE_HINTS: tuple[str, ...] = ("vpn", "sslvpn", "ipsec", "remote", "ra", "globalprotect", "tunnel")

# CERT-In Directions (28 April 2022) minimum log retention in days
CERT_IN_MIN_LOG_RETENTION_DAYS = 180
