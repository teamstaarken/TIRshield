"""Canonical enumerations for TIRinfra."""

from __future__ import annotations

from enum import StrEnum


class DeviceCategory(StrEnum):
    ROUTER = "router"
    SWITCH = "switch"
    FIREWALL = "firewall"
    WIRELESS_AP = "wireless_ap"
    PRINTER = "printer"
    IP_CAMERA = "ip_camera"
    NVR_DVR = "nvr_dvr"
    BIOMETRIC = "biometric"
    ACCESS_CONTROL = "access_control"
    SMART_IOT = "smart_iot"
    NAS_STORAGE = "nas_storage"
    UPS_POWER = "ups_power"
    VIDEO_CONF = "video_conf"
    BMC_OOB = "bmc_oob"
    HYPERVISOR = "hypervisor"
    VPN_GATEWAY = "vpn_gateway"
    SERVER = "server"
    WORKSTATION = "workstation"
    OT_ICS = "ot_ics"
    UNKNOWN = "unknown"


class ExecutionProfile(StrEnum):
    PASSIVE = "passive"
    DISCOVERY = "discovery"
    SAFE = "safe"
    AUTHENTICATED = "authenticated"
    CONTROLLED_VALIDATION = "controlled_validation"
    CUSTOM = "custom"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Criticality(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ZoneType(StrEnum):
    INTERNET = "internet"
    DMZ = "dmz"
    GUEST = "guest"
    USER_CORP = "user_corp"
    PRINTER = "printer"
    CCTV = "cctv"
    BIOMETRIC = "biometric"
    IOT = "iot"
    SERVER = "server"
    MANAGEMENT = "management"
    OT = "ot"
    RESTRICTED = "restricted"
    UNKNOWN = "unknown"


class ConfidenceTier(StrEnum):
    """Strict 5-tier intelligence & finding classification (SOW M10)."""

    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    VERSION_INDICATION = "version_indication"
    CONFIGURATION_WEAKNESS = "configuration_weakness"
    UNVERIFIED_MATCH = "unverified_match"


class ValidationStatus(StrEnum):
    VALIDATED = "validated"
    OBSERVED = "observed"
    CONFIG_DERIVED = "config_derived"
    VERSION_MATCH = "version_match"
    THEORETICAL = "theoretical"
    UNVERIFIED = "unverified"


class FindingStatus(StrEnum):
    OPEN = "Open"
    UNDER_REVIEW = "Under Review"
    IN_PROGRESS = "In Progress"
    REMEDIATED = "Remediated"
    RETEST_REQUIRED = "Retest Required"
    CLOSED = "Closed"
    RISK_ACCEPTED = "Risk Accepted"
    FALSE_POSITIVE = "False Positive"


class SkipReason(StrEnum):
    EXCLUDED_BY_SCOPE = "excluded_by_scope"
    AUTHORIZATION_MISSING = "authorization_missing"
    OUTSIDE_TIME_WINDOW = "outside_time_window"
    SAFETY_BLOCKED = "safety_blocked"
    OT_PROTECTED = "ot_protected"
    PASSIVE_MODE = "passive_mode"
    AUTH_REQUIRED = "auth_required"
    APPROVAL_REQUIRED = "approval_required"
    MAINTENANCE_WINDOW_REQUIRED = "maintenance_window_required"
    UNSUPPORTED_PROFILE = "unsupported_profile"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    UNREACHABLE = "unreachable"
    CIRCUIT_BREAKER_OPEN = "circuit_breaker_open"


class CheckpointStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"
    ABORTED = "aborted"


class AttackPathStatus(StrEnum):
    THEORETICAL = "theoretical"
    VALIDATED = "validated"


class UserRole(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    LEAD = "lead"
    ADMIN = "admin"


# Hard safety policy actions that are unconditionally prohibited.
PROHIBITED_SAFETY_ACTIONS: frozenset[str] = frozenset(
    {
        "unlock_door",
        "lock_door",
        "modify_biometric_template",
        "delete_biometric_template",
        "modify_attendance_record",
        "disable_reader",
        "reboot_device",
        "extract_live_video",
        "delete_recording",
        "download_print_document",
        "password_spray",
        "brute_force",
        "auto_exploit",
        "destructive_write",
        "active_routing_inject",
        "active_ot_probe",
        "raw_bus_probe_wiegand",
        "raw_bus_probe_rs485",
    }
)

# Ports indicating OT / ICS / BMS / Medical life-safety equipment (auto-tagged passive-only).
OT_SAFETY_PORTS: dict[int, str] = {
    102: "S7comm / ISO-TSAP",
    502: "Modbus TCP",
    104: "DICOM Medical Imaging",
    2404: "IEC 60870-5-104",
    2575: "HL7 Medical",
    4840: "OPC UA",
    20000: "DNP3",
    44818: "EtherNet/IP",
    47808: "BACnet",
}

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_SCOPE_ERROR = 2
EXIT_SAFETY_BLOCK = 3
EXIT_POLICY_THRESHOLD = 4
