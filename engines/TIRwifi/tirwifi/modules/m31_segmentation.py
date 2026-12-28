"""M31: Advanced Network Segmentation Validation (Multi-Zone, DNS/DHCP, IPv4/IPv6, VPN)."""

from __future__ import annotations

import ipaddress
import time
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber, get_local_network_context
from .base import BaseWirelessModule


class AdvancedSegmentationModule(BaseWirelessModule):
    """M31: Evaluates inter-SSID, inter-VLAN, mgmt, IoT, DNS/DHCP, IPv4/IPv6, and wireless-to-VPN segmentation."""

    module_id = "M31"
    module_name = "Advanced Network Segmentation Validation"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        segmentation_policy: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        zone_targets: dict[str, list[str]] | None = None,
        vpn_targets: list[str] | None = None,
        active_confirmed: bool = False,
        prober_override: BoundedNetworkProber | None = None,
        local_context_override: dict[str, Any] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        pol: dict[str, Any] = dict(segmentation_policy or (controller_snapshot or {}).get("segmentation_policy", {}) or {})
        findings: list[Finding] = []
        tiers: list[DetectionMethod] = []

        # 1. Policy / ACL Matrix Audit across trust zones
        zone_checks = [
            ("corp_to_guest_isolated", "Corporate-to-Guest Segmentation Disabled / Permissive", Severity.LOW, "CWE-284"),
            ("guest_to_corp_isolated", "Guest-to-Corporate Firewall Isolation Disabled", Severity.HIGH, "CWE-284"),
            ("client_to_client_isolated", "Wireless Client-to-Client (Peer) Isolation Disabled", Severity.MEDIUM, "CWE-284"),
            ("inter_ssid_isolated", "Inter-SSID Bridging / Lateral Traffic Not Blocked", Severity.HIGH, "CWE-284"),
            ("inter_vlan_acl_enforced", "Permissive Inter-VLAN Routing Without Explicit ACL Allowlist", Severity.HIGH, "CWE-284"),
            ("mgmt_vlan_isolated", "Wireless Management VLAN Accessible From User Segments", Severity.HIGH, "CWE-284"),
            ("iot_vlan_isolated", "IoT Wireless Segment Lacks Strict Micro-Segmentation ACLs", Severity.HIGH, "CWE-284"),
            ("ipv6_acl_parity", "IPv6 Firewall ACLs Lack Parity With IPv4 Segmentation Rules", Severity.MEDIUM, "CWE-284"),
            ("dns_dhcp_segmented", "Guest/IoT Zones Share Internal Corporate DNS/DHCP Planes", Severity.MEDIUM, "CWE-200"),
            ("vpn_split_zone_blocked", "Untrusted Wireless Segment Can Reach Corporate VPN Concentrator Subnets", Severity.HIGH, "CWE-284"),
        ]
        if pol:
            tiers.append(DetectionMethod.CONFIG_INSPECTION)
            for key, title, sev, cwe in zone_checks:
                if pol.get(key) is False:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id=f"M31-{key.upper()}",
                            title=title,
                            affected_asset=f"Segmentation Zone Policy: {key}",
                            affected_component=key,
                            evidence=f"segmentation_policy['{key}']=False.",
                            description="Trust-zone segmentation control is disabled or permissive across wireless/wired VLAN boundaries.",
                            impact="Permits unauthorized lateral movement across guest, IoT, corporate, VPN, DNS/DHCP, or management segments.",
                            poc=f"Inspect switch/firewall ACL matrix and wireless zone policy for '{key}'.",
                            remediation="Enforce deny-by-default inter-zone ACLs with explicit minimal DNS/DHCP/HTTPS exceptions and IPv4/IPv6 rule parity.",
                            severity_override=sev,
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N" if sev == Severity.HIGH else "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                            cwe=cwe,
                            category=FindingCategory.SECURITY_VULNERABILITY,
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                            evidence_level=EvidenceLevel.E2,
                        )
                    )

        # 2. Gated Active Multi-Zone / VPN Reachability Validation (with Corporate SSID Context Guard)
        probe_summary: dict[str, Any] = {}
        if zone_targets or vpn_targets:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            guard.assert_test_permitted("vlan_isolation")
            tiers.append(DetectionMethod.AUTHENTICATED_CONNECTION)
            prober = prober_override or BoundedNetworkProber(guard)
            local_ctx = local_context_override if local_context_override is not None else get_local_network_context()
            connected_ssid = str(local_ctx.get("connected_ssid") or "").strip()
            corp_set = {s.strip().lower() for s in engagement.corporate_ssids if s.strip()}
            guest_set = {s.strip().lower() for s in engagement.guest_ssids if s.strip()}

            all_spec = [t for lst in (zone_targets or {}).values() for t in lst] + list(vpn_targets or [])

            def _is_lb(spec: str) -> bool:
                host = spec.rsplit(":", 1)[0].strip("[]") if ":" in spec and spec.count(":") == 1 else spec.strip("[]")
                try:
                    return host.lower() == "localhost" or ipaddress.ip_address(host).is_loopback
                except ValueError:
                    return False

            has_non_lb = any(not _is_lb(s) for s in all_spec)
            on_corp = bool(connected_ssid and connected_ssid.lower() in corp_set and connected_ssid.lower() not in guest_set)

            for zone_name, hosts in (zone_targets or {}).items():
                reached: list[str] = []
                for h_spec in hosts:
                    host, _, ps = h_spec.partition(":")
                    port = int(ps) if ps.isdigit() else 443
                    if prober.probe_tcp_port(host, port).get("reachable"):
                        reached.append(f"{host}:{port}")
                probe_summary[zone_name] = reached
                if reached and not (on_corp and has_non_lb and "guest" in zone_name.lower()):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id=f"M31-ACTIVE-{zone_name.upper()}-REACHABLE",
                            title=f"Active Segmentation Breach: Wireless Client Reached Zone '{zone_name}'",
                            affected_asset=f"Zone '{zone_name}' -> {reached[0]}",
                            ip_address=reached[0].split(":")[0],
                            affected_component=f"Inter-Zone Boundary ({zone_name})",
                            evidence=f"Bounded TCP probe from context (SSID='{connected_ssid or 'N/A'}') reached {reached}.",
                            description=f"Active connectivity succeeded across '{zone_name}' boundary where isolation was expected.",
                            impact="Direct cross-zone network traversal across segmented infrastructure.",
                            poc=f"Verify TCP reachability to {reached} from unauthorized wireless segment.",
                            remediation=f"Enforce strict ingress firewall deny policy blocking '{zone_name}' destination prefixes.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                            cwe="CWE-284",
                            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                            evidence_level=EvidenceLevel.E3,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )
                elif reached and on_corp and has_non_lb and "guest" in zone_name.lower():
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M31-CONTEXT-NON-GUEST",
                            title=f"Zone Test Inconclusive — Connected to Corporate SSID '{connected_ssid}'",
                            affected_asset=f"SSID Context: {connected_ssid}",
                            affected_component="Test SSID Context",
                            evidence=f"Connected SSID '{connected_ssid}' is corporate; guest-zone probe {reached} deferred.",
                            description="Guest isolation probes require guest SSID association.",
                            impact="Unable to confirm guest-zone isolation from corporate SSID.",
                            poc="Switch adapter to Guest SSID and re-run M31.",
                            remediation="Connect test client to Guest SSID before validating guest segmentation.",
                            severity_override=Severity.INFORMATIONAL,
                            category=FindingCategory.INFORMATIONAL,
                            validation_status=ValidationStatus.UNABLE_TO_DETERMINE,
                            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                        )
                    )

            vpn_reached: list[str] = []
            for vt in vpn_targets or []:
                host, _, ps = vt.partition(":")
                port = int(ps) if ps.isdigit() else 443
                if prober.probe_tcp_port(host, port).get("reachable"):
                    vpn_reached.append(f"{host}:{port}")
            if vpn_reached:
                probe_summary["vpn_targets"] = vpn_reached
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M31-WIRELESS-TO-VPN-REACHABLE",
                        title="Wireless Segment Permits Direct Reachability Into VPN / Remote Concentrator Subnets",
                        affected_asset=f"VPN Subnet -> {vpn_reached[0]}",
                        ip_address=vpn_reached[0].split(":")[0],
                        affected_component="Wireless-to-VPN Segmentation",
                        evidence=f"Probed VPN internal endpoints reachable: {vpn_reached}.",
                        description="Wireless segments bypass intended DMZ/VPN zoning and can directly probe VPN endpoints.",
                        impact="Permits lateral pivoting toward remote-access VPN concentrators and pooled client subnets.",
                        poc=f"Verify TCP reachability from wireless WLAN to VPN endpoint {vpn_reached[0]}.",
                        remediation="Isolate VPN concentrator internal subnets behind firewall ACLs blocking untrusted WLANs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                        cwe="CWE-284",
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                        evidence_level=EvidenceLevel.E3,
                    )
                )

        scope_total = (10 if pol else 0) + sum(len(v) for v in (zone_targets or {}).values()) + len(vpn_targets or [])
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="advanced_segmentation_audit",
            title="M31 Multi-Zone Network Segmentation Assessment",
            content={"policy_checked": bool(pol), "active_probes": probe_summary, "findings": len(findings)},
            detection_method=tiers[0] if tiers else DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m31_segmentation.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.NOT_APPLICABLE if scope_total == 0 else ModuleExecutionStatus.COMPLETED,
            assets_discovered=scope_total,
            assets_in_scope=scope_total,
            assets_eligible=scope_total,
            assets_tested=scope_total,
            assets_assessed_ok=scope_total,
            coverage_pct=100.0 if scope_total else 0.0,
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value) or [DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={"active_probes": probe_summary},
            summary=f"Evaluated {scope_total} segmentation zone control(s)/target(s); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "advanced_segmentation_assess", details=res.summary)
        return res
