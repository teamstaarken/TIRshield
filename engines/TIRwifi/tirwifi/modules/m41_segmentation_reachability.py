"""M41: Wireless Network Segmentation & Reachability Engine (unifying M06, M31 & service allowlists)."""

from __future__ import annotations

import time
from typing import Any

from ..core.lifecycle import FindingLifecycleEngine
from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    ModuleExecutionResult,
    ModuleExecutionStatus,
)
from .base import BaseWirelessModule
from .m06_vlan_isolation import VLANIsolationModule
from .m31_segmentation import AdvancedSegmentationModule


class SegmentationReachabilityModule(BaseWirelessModule):
    """M41: Evaluates guest-to-corp, peer-to-peer, IoT-to-corp, mgmt, IPv4/IPv6, DNS/DHCP & service allowlists."""

    module_id = "M41"
    module_name = "Wireless Network Segmentation & Reachability Engine"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        target_hosts: list[str] | None = None,
        gateway_ip: str = "",
        internal_dns_names: list[str] | None = None,
        peer_guest_ip: str = "",
        controller_snapshot: dict[str, Any] | None = None,
        access_points: list[AccessPointRecord] | None = None,
        approved_service_ports: dict[str, list[int]] | None = None,
        zone_targets: dict[str, list[str]] | None = None,
        vpn_targets: list[str] | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        m31 = AdvancedSegmentationModule(self.storage, self.compliance).run(
            engagement,
            controller_snapshot=controller_snapshot,
            zone_targets=zone_targets,
            vpn_targets=vpn_targets,
            active_confirmed=active_confirmed,
        )

        m06: ModuleExecutionResult | None = None
        if target_hosts or gateway_ip or internal_dns_names or peer_guest_ip:
            m06 = VLANIsolationModule(self.storage, self.compliance).run(
                engagement,
                target_hosts=target_hosts,
                gateway_ip=gateway_ip,
                internal_dns_names=internal_dns_names,
                peer_guest_ip=peer_guest_ip,
                controller_snapshot=controller_snapshot,
                access_points=access_points,
                active_confirmed=active_confirmed,
            )

        raw_findings = list(m31.findings) + (list(m06.findings) if m06 else [])
        # Filter expected approved service-level allowlist reachability if configured
        allowlist = {str(ip): set(ports) for ip, ports in (approved_service_ports or {}).items()}
        kept_findings = []
        suppressed_approved: list[str] = []
        for f in raw_findings:
            allowed_ports = allowlist.get(f.ip_address)
            if allowed_ports and any(f":{p}" in f.evidence or f" {p}" in f.evidence for p in allowed_ports):
                suppressed_approved.append(f.check_id)
                continue
            kept_findings.append(f)

        merged = FindingLifecycleEngine.deduplicate_and_assign_ids(kept_findings)
        for f in merged:
            f.module_id = self.module_id

        scope_total = (m31.assets_in_scope or 0) + (m06.assets_in_scope if m06 else 0)
        tested_total = (m31.assets_tested or 0) + (m06.assets_tested if m06 else 0)
        blocked_total = (m06.assets_blocked if m06 else 0) + (m31.assets_blocked or 0)

        if m06 and m06.status == ModuleExecutionStatus.BLOCKED and tested_total == 0:
            status = ModuleExecutionStatus.BLOCKED
        elif tested_total == 0:
            status = ModuleExecutionStatus.NOT_TESTED
            scope_total = max(1, len(engagement.corporate_test_targets or []) + len(engagement.authorized_cidrs or []))
        elif (m06 and m06.assets_tested > 0) and (m31.assets_tested > 0 or not controller_snapshot):
            status = ModuleExecutionStatus.COMPLETED
        else:
            status = ModuleExecutionStatus.PARTIAL

        missing: list[str] = []
        if m06 is None:
            missing.append("Guest-context execution & reachable corporate test targets")
        if not controller_snapshot:
            missing.append("Controller/firewall zone segmentation policy export")

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="segmentation_reachability_audit",
            title="M41 Wireless Segmentation & Approved Service Reachability Audit",
            content={
                "zone_controls_tested": m31.assets_tested,
                "active_vlan_hosts_tested": m06.assets_tested if m06 else 0,
                "approved_service_allowlist_hits": suppressed_approved,
                "findings_count": len(merged),
            },
            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION if m06 else DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E3 if m06 else EvidenceLevel.E2,
            filename_hint="m41_segmentation_reachability.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=status,
            assets_discovered=scope_total,
            assets_in_scope=scope_total,
            assets_eligible=tested_total,
            assets_tested=tested_total,
            assets_assessed_ok=tested_total,
            assets_blocked=blocked_total,
            assets_skipped=max(0, scope_total - tested_total - blocked_total),
            coverage_pct=round((tested_total / max(1, scope_total)) * 100.0, 1) if scope_total else 0.0,
            missing_inputs=missing,
            detection_tiers_used=[DetectionMethod.AUTHENTICATED_CONNECTION] if m06 else [DetectionMethod.CONFIG_INSPECTION],
            findings=merged,
            evidence_items=[ev],
            artifacts={"suppressed_approved_services": suppressed_approved},
            summary=f"Segmentation/reachability evaluated {tested_total}/{scope_total} zone/host target(s); raised {len(merged)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "segmentation_reachability_assess", details=res.summary)
        return res
