"""Network Segmentation & Inter-VLAN Exposure Analysis Engine (M11).

Only reports a segmentation failure when supported by observed connectivity flows
or explicit asset placement/configuration evidence.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from tirinfra.core.enums import DeviceCategory, Severity, ZoneType
from tirinfra.core.models import (
    AssetRecord,
    ObservedFlow,
    SegmentationPolicyRule,
    SegmentationViolation,
)
from tirinfra.core.security import sha256_text


@dataclass
class SegmentationAnalysis:
    vlan_exposure_matrix: dict[str, dict[str, Any]] = field(default_factory=dict)
    inter_vlan_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    zone_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    violations: list[SegmentationViolation] = field(default_factory=list)
    recommended_acls: list[str] = field(default_factory=list)
    critical_exposures: list[str] = field(default_factory=list)


_SENSITIVE_CATEGORIES = {
    DeviceCategory.FIREWALL,
    DeviceCategory.ROUTER,
    DeviceCategory.SWITCH,
    DeviceCategory.IP_CAMERA,
    DeviceCategory.NVR_DVR,
    DeviceCategory.BIOMETRIC,
    DeviceCategory.ACCESS_CONTROL,
    DeviceCategory.BMC_OOB,
    DeviceCategory.HYPERVISOR,
    DeviceCategory.OT_ICS,
}


def analyze_segmentation(
    assets: list[AssetRecord],
    flows: list[ObservedFlow],
    policy_rules: list[SegmentationPolicyRule],
) -> SegmentationAnalysis:
    """Build VLAN exposure matrix, inter-VLAN flow matrix, and ACL remediation plan."""
    by_ip = {a.ip: a for a in assets}
    vlan_matrix: dict[str, dict[str, Any]] = {}
    inter_vlan: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    zone_matrix: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    critical_exposures: list[str] = []

    for asset in assets:
        vlan_key = asset.vlan or "UNASSIGNED"
        entry = vlan_matrix.setdefault(
            vlan_key,
            {
                "vlan": vlan_key,
                "zone": asset.zone.value,
                "asset_count": 0,
                "categories": defaultdict(int),
                "sensitive_assets": 0,
                "exposed_mgmt_ports": 0,
            },
        )
        entry["asset_count"] += 1
        entry["categories"][asset.device_category.value] += 1
        if asset.device_category in _SENSITIVE_CATEGORIES:
            entry["sensitive_assets"] += 1
            if asset.zone in {ZoneType.GUEST, ZoneType.USER_CORP, ZoneType.IOT}:
                critical_exposures.append(
                    f"{asset.device_category.value} '{asset.hostname or asset.ip}' ({asset.ip}) placed directly in {asset.zone.value} VLAN {vlan_key}"
                )
        mgmt_ports = {22, 23, 80, 161, 443, 623, 3389, 4370, 4444, 5900, 8000, 8006, 8443, 10443, 37777}
        entry["exposed_mgmt_ports"] += sum(1 for s in asset.services if s.port in mgmt_ports)

    for entry in vlan_matrix.values():
        entry["categories"] = dict(entry["categories"])

    violations: list[SegmentationViolation] = []
    seen_viol: set[str] = set()
    acls: list[str] = []

    for flow in flows:
        if flow.action not in {"allow", "permit", "accept"}:
            continue
        src_asset = by_ip.get(flow.src_ip)
        dst_asset = by_ip.get(flow.dst_ip)
        src_zone = flow.src_zone if flow.src_zone != ZoneType.UNKNOWN else (src_asset.zone if src_asset else ZoneType.UNKNOWN)
        dst_zone = flow.dst_zone if flow.dst_zone != ZoneType.UNKNOWN else (dst_asset.zone if dst_asset else ZoneType.UNKNOWN)
        src_vlan = flow.src_vlan or (src_asset.vlan if src_asset else "") or "UNKNOWN"
        dst_vlan = flow.dst_vlan or (dst_asset.vlan if dst_asset else "") or "UNKNOWN"

        inter_vlan[src_vlan][dst_vlan] += flow.packet_count
        zone_matrix[src_zone.value][dst_zone.value] += flow.packet_count

        for rule in policy_rules:
            if rule.action not in {"deny", "mgmt_only"}:
                continue
            if rule.src_zone != src_zone or rule.dst_zone != dst_zone:
                continue
            if rule.allowed_ports and flow.dst_port in rule.allowed_ports:
                continue
            vid = f"SEG-{sha256_text(f'{rule.rule_id}|{flow.src_ip}|{flow.dst_ip}|{flow.dst_port}')[:8].upper()}"
            if vid in seen_viol:
                continue
            seen_viol.add(vid)
            acl = (
                f"DENY {flow.protocol.upper()} src-zone={src_zone.value} ({src_vlan}) -> "
                f"dst={flow.dst_ip}:{flow.dst_port} dst-zone={dst_zone.value} ({dst_vlan})  # {rule.rule_id}"
            )
            acls.append(acl)
            violations.append(
                SegmentationViolation(
                    violation_id=vid,
                    rule_id=rule.rule_id,
                    src_ip=flow.src_ip,
                    src_zone=src_zone,
                    src_vlan=src_vlan,
                    dst_ip=flow.dst_ip,
                    dst_zone=dst_zone,
                    dst_vlan=dst_vlan,
                    dst_port=flow.dst_port,
                    protocol=flow.protocol,
                    severity=rule.severity,
                    evidence=(
                        f"Observed allowed flow ({flow.packet_count} pkt(s), source={flow.source}): "
                        f"{flow.src_ip} [{src_zone.value}] -> {flow.dst_ip}:{flow.dst_port}/{flow.protocol} [{dst_zone.value}]. "
                        f"Violates {rule.rule_id}: {rule.description}"
                    ),
                    recommended_acl=acl,
                )
            )

    # Sort critical/high violations first
    sev_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
    violations.sort(key=lambda v: (sev_order.get(v.severity, 9), v.dst_zone.value, v.dst_ip))

    return SegmentationAnalysis(
        vlan_exposure_matrix=vlan_matrix,
        inter_vlan_matrix={k: dict(v) for k, v in inter_vlan.items()},
        zone_matrix={k: dict(v) for k, v in zone_matrix.items()},
        violations=violations,
        recommended_acls=list(dict.fromkeys(acls)),
        critical_exposures=critical_exposures,
    )
