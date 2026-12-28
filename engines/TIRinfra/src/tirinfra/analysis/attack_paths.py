"""Evidence-based Infrastructure Risk & Attack Path Correlation Engine (M13).

Uses NetworkX directed graphs to link observed segmentation reachability edges,
shared weaknesses, and asset criticality into attack-path hypotheses.
Explicitly distinguishes `theoretical` vs `validated` paths.
Never auto-executes attack paths against production devices.
"""

from __future__ import annotations

from collections import defaultdict

import networkx as nx

from tirinfra.analysis.risk import score_to_severity
from tirinfra.core.enums import (
    AttackPathStatus,
    Criticality,
    DeviceCategory,
    Severity,
    ValidationStatus,
    ZoneType,
)
from tirinfra.core.models import (
    AssetRecord,
    AttackPath,
    AttackPathNode,
    FindingRecord,
    SegmentationViolation,
)
from tirinfra.core.security import sha256_text

_HIGH_VALUE_TARGETS = {
    DeviceCategory.FIREWALL,
    DeviceCategory.ROUTER,
    DeviceCategory.SWITCH,
    DeviceCategory.BIOMETRIC,
    DeviceCategory.ACCESS_CONTROL,
    DeviceCategory.NVR_DVR,
    DeviceCategory.BMC_OOB,
    DeviceCategory.HYPERVISOR,
    DeviceCategory.NAS_STORAGE,
    DeviceCategory.OT_ICS,
}


def _to_node(asset: AssetRecord) -> AttackPathNode:
    return AttackPathNode(
        asset_id=asset.asset_id,
        label=asset.hostname or asset.ip,
        ip=asset.ip,
        category=asset.device_category,
        zone=asset.zone,
        criticality=asset.criticality,
    )


def analyze_attack_paths(
    assets: list[AssetRecord],
    findings: list[FindingRecord],
    violations: list[SegmentationViolation],
) -> list[AttackPath]:
    """Synthesize multi-device and single-asset escalation chains with clear evidence basis."""
    if not assets:
        return []

    by_id = {a.asset_id: a for a in assets}
    by_ip = {a.ip: a for a in assets}
    findings_by_asset: dict[str, list[FindingRecord]] = defaultdict(list)
    for f in findings:
        if f.status.value not in {"Closed", "False Positive"}:
            findings_by_asset[f.asset_id].append(f)

    graph = nx.DiGraph()
    for a in assets:
        graph.add_node(a.asset_id)
    for v in violations:
        src = by_ip.get(v.src_ip)
        dst = by_ip.get(v.dst_ip)
        if src and dst and src.asset_id != dst.asset_id:
            graph.add_edge(src.asset_id, dst.asset_id, violation=v)

    paths: list[AttackPath] = []
    seen_ids: set[str] = set()

    # 1. Cross-asset reachability + vulnerability chains (observed flow edge -> vulnerable target)
    for src_id, dst_id, edge_data in graph.edges(data=True):
        src = by_id[src_id]
        dst = by_id[dst_id]
        viol: SegmentationViolation = edge_data["violation"]
        dst_findings = sorted(findings_by_asset.get(dst_id, []), key=lambda x: x.risk_score, reverse=True)
        if not dst_findings:
            continue
        top_f = dst_findings[:3]
        has_validated = any(f.validation_status == ValidationStatus.VALIDATED for f in top_f)
        status = AttackPathStatus.VALIDATED if has_validated else AttackPathStatus.THEORETICAL
        risk = round(min(10.0, max(f.risk_score for f in top_f) + (0.6 if dst.device_category in _HIGH_VALUE_TARGETS else 0.2)), 2)
        pid = f"AP-{sha256_text(f'{src_id}|{dst_id}|{viol.rule_id}')[:8].upper()}"
        if pid in seen_ids:
            continue
        seen_ids.add(pid)
        paths.append(
            AttackPath(
                path_id=pid,
                title=f"{src.zone.value.upper()} Exposure -> {dst.device_category.value.upper()} ({dst.hostname or dst.ip})",
                status=status,
                risk_score=risk,
                severity=score_to_severity(risk),
                entry_asset_id=src_id,
                target_asset_id=dst_id,
                hops=[_to_node(src), _to_node(dst)],
                steps=[
                    f"1. Observed allowed flow ({viol.rule_id}): {src.ip} [{src.zone.value}] reaches {dst.ip}:{viol.dst_port}/{viol.protocol} [{dst.zone.value}].",
                    f"2. Target exposes weakness: {top_f[0].title} ({top_f[0].severity.value}, {top_f[0].confidence_tier.value}).",
                    f"3. Potential business impact on {dst.device_category.value} asset (criticality: {dst.criticality.value}).",
                ],
                related_findings=[f.finding_id for f in top_f],
                business_impact=top_f[0].business_impact or f"Unauthorized compromise of {dst.device_category.value} infrastructure.",
                evidence_basis=(
                    f"Segmentation violation {viol.violation_id} (observed flow) + "
                    f"{len(top_f)} open finding(s); path NOT automatically executed."
                ),
                remediation_priority=f"Block {src.zone.value}->{dst.zone.value} ACL and remediate {top_f[0].finding_id}.",
            )
        )

    # 2. Direct exposed high-value asset chains (SOW M13 printer/camera/biometric/mgmt chains)
    for asset in assets:
        if asset.device_category not in _HIGH_VALUE_TARGETS and asset.device_category != DeviceCategory.PRINTER:
            continue
        af = sorted(findings_by_asset.get(asset.asset_id, []), key=lambda x: x.risk_score, reverse=True)
        high_af = [f for f in af if f.severity in {Severity.CRITICAL, Severity.HIGH}]
        if len(high_af) < 2 and asset.zone not in {ZoneType.GUEST, ZoneType.USER_CORP, ZoneType.IOT}:
            continue
        if not high_af:
            continue
        pid = f"AP-{sha256_text(f'direct|{asset.asset_id}|{high_af[0].rule_id}')[:8].upper()}"
        if pid in seen_ids:
            continue
        seen_ids.add(pid)
        risk = round(min(10.0, high_af[0].risk_score + (0.4 if len(high_af) >= 2 else 0.0)), 2)
        impact_map = {
            DeviceCategory.PRINTER: "Potential access to stored documents, scan-to-email SMTP/LDAP credentials, and pivot risk.",
            DeviceCategory.IP_CAMERA: "Potential surveillance compromise, unauthorized viewing, or embedded botnet pivot.",
            DeviceCategory.NVR_DVR: "Potential loss of surveillance recordings and multi-camera control plane compromise.",
            DeviceCategory.BIOMETRIC: "Potential tampering with attendance records, employee PII, or physical door access.",
            DeviceCategory.ACCESS_CONTROL: "Potential disruption or unauthorized manipulation of physical security access controls.",
            DeviceCategory.FIREWALL: "Potential perimeter bypass, VPN compromise, or network-wide outage.",
            DeviceCategory.ROUTER: "Potential routing hijacking, traffic interception, or core outage.",
            DeviceCategory.SWITCH: "Potential VLAN hopping, traffic sniffing, or enterprise LAN disruption.",
            DeviceCategory.BMC_OOB: "Potential bare-metal server takeover, BIOS tampering, or destructive power control.",
            DeviceCategory.HYPERVISOR: "Potential encryption/destruction of all hosted virtual machines.",
        }
        paths.append(
            AttackPath(
                path_id=pid,
                title=f"Direct Risk Chain: {asset.device_category.value.upper()} ({asset.hostname or asset.ip})",
                status=AttackPathStatus.THEORETICAL,
                risk_score=risk,
                severity=score_to_severity(risk),
                entry_asset_id=asset.asset_id,
                target_asset_id=asset.asset_id,
                hops=[_to_node(asset)],
                steps=[
                    f"1. Asset sits in zone '{asset.zone.value}' (criticality: {asset.criticality.value}).",
                    *[f"{idx + 2}. {f.title} [{f.confidence_tier.value}]" for idx, f in enumerate(high_af[:3])],
                ],
                related_findings=[f.finding_id for f in high_af[:3]],
                business_impact=impact_map.get(asset.device_category, "Infrastructure compromise risk."),
                evidence_basis="Correlated from multiple findings on single asset (theoretical; not exploited).",
                remediation_priority=f"Prioritize patching/hardening and VLAN isolation for {asset.ip}.",
            )
        )

    # Also detect shared-weakness systemic risk (e.g., >= 3 assets sharing the same critical rule)
    rule_assets: dict[str, list[AssetRecord]] = defaultdict(list)
    for f in findings:
        if f.severity in {Severity.CRITICAL, Severity.HIGH} and f.status.value not in {"Closed", "False Positive"}:
            a = by_id.get(f.asset_id)
            if a and a not in rule_assets[f.rule_id]:
                rule_assets[f.rule_id].append(a)
    for rid, alist in rule_assets.items():
        if len(alist) >= 3 and any(a.criticality in {Criticality.CRITICAL, Criticality.HIGH} for a in alist):
            pid = f"AP-SHARED-{sha256_text(rid)[:6].upper()}"
            paths.append(
                AttackPath(
                    path_id=pid,
                    title=f"Systemic Shared Weakness: {rid} ({len(alist)} assets)",
                    status=AttackPathStatus.THEORETICAL,
                    risk_score=8.2,
                    severity=Severity.HIGH,
                    entry_asset_id=alist[0].asset_id,
                    target_asset_id=alist[-1].asset_id,
                    hops=[_to_node(a) for a in alist[:5]],
                    steps=[
                        f"1. Common weakness '{rid}' appears across {len(alist)} infrastructure assets.",
                        "2. Enables repeatable lateral compromise or wide-area disruption.",
                    ],
                    business_impact="Amplified blast radius across multiple infrastructure components.",
                    evidence_basis="Shared finding correlation across fleet inventory (theoretical).",
                    remediation_priority=f"Deploy fleet-wide hardening/template fix for {rid}.",
                )
            )

    paths.sort(key=lambda p: p.risk_score, reverse=True)
    return paths
