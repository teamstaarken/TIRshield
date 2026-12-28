"""Segmentation policy loader (YAML) with enterprise default zone rules (M11)."""

from __future__ import annotations

from pathlib import Path

import yaml

from tirinfra.core.enums import Severity, ZoneType
from tirinfra.core.models import SegmentationPolicyRule


def default_segmentation_policy() -> list[SegmentationPolicyRule]:
    """Sensible default enterprise isolation expectations when no client YAML is supplied."""
    return [
        SegmentationPolicyRule(
            rule_id="SEG-001",
            src_zone=ZoneType.GUEST,
            dst_zone=ZoneType.MANAGEMENT,
            action="deny",
            severity=Severity.CRITICAL,
            description="Guest networks must never reach infrastructure management planes.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-002",
            src_zone=ZoneType.GUEST,
            dst_zone=ZoneType.PRINTER,
            action="deny",
            severity=Severity.HIGH,
            description="Printers must not be reachable from guest Wi-Fi/VLANs.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-003",
            src_zone=ZoneType.GUEST,
            dst_zone=ZoneType.CCTV,
            action="deny",
            severity=Severity.CRITICAL,
            description="CCTV cameras/NVRs must be isolated from guest networks.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-004",
            src_zone=ZoneType.GUEST,
            dst_zone=ZoneType.BIOMETRIC,
            action="deny",
            severity=Severity.CRITICAL,
            description="Biometric and physical access systems must never be reachable from guest networks.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-005",
            src_zone=ZoneType.USER_CORP,
            dst_zone=ZoneType.CCTV,
            action="deny",
            severity=Severity.HIGH,
            description="Corporate user subnets should not directly reach IP cameras/NVRs; broker via NVR viewer VLAN.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-006",
            src_zone=ZoneType.USER_CORP,
            dst_zone=ZoneType.BIOMETRIC,
            action="deny",
            severity=Severity.CRITICAL,
            description="Biometric terminals and access controllers must be isolated from general user VLANs.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-007",
            src_zone=ZoneType.USER_CORP,
            dst_zone=ZoneType.MANAGEMENT,
            action="deny",
            severity=Severity.CRITICAL,
            description="Infrastructure management planes (SSH/SNMP/BMC/firewall UI) must restrict access to dedicated admin jump zone.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-008",
            src_zone=ZoneType.USER_CORP,
            dst_zone=ZoneType.OT,
            action="deny",
            severity=Severity.CRITICAL,
            description="OT/ICS/BMS systems must remain strictly isolated from corporate user networks.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-009",
            src_zone=ZoneType.IOT,
            dst_zone=ZoneType.SERVER,
            action="deny",
            severity=Severity.HIGH,
            description="Smart office IoT devices must not reach core server networks directly.",
        ),
        SegmentationPolicyRule(
            rule_id="SEG-010",
            src_zone=ZoneType.IOT,
            dst_zone=ZoneType.BIOMETRIC,
            action="deny",
            severity=Severity.CRITICAL,
            description="IoT networks must not communicate with biometric or physical access systems.",
        ),
    ]


def load_segmentation_policy(path: Path | None) -> list[SegmentationPolicyRule]:
    if path is None:
        return default_segmentation_policy()
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError("Segmentation policy YAML must contain a 'rules' list.")
    return [SegmentationPolicyRule.model_validate(item) for item in raw["rules"]]
