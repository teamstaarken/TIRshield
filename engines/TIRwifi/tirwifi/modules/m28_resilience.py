"""M28: Wireless Network Resilience & Availability Assessment (architecture + gated maintenance-window probes)."""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from ..core.models import (
    AccessPointRecord,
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
from ..hardware.network_probe import BoundedNetworkProber
from .base import BaseWirelessModule


class WirelessResilienceModule(BaseWirelessModule):
    """M28: Evaluates AP/controller/RADIUS/DHCP/DNS redundancy, failover segmentation, backups & WIPS continuity."""

    module_id = "M28"
    module_name = "Wireless Network Resilience & Availability Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        services_telemetry: dict[str, Any] | None = None,
        ha_peer_targets: list[str] | None = None,
        active_confirmed: bool = False,
        prober_override: BoundedNetworkProber | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        tiers: list[DetectionMethod] = []

        ctrl = dict(controller_snapshot or {})
        mgmt = dict(ctrl.get("management_config", {}))
        res_cfg = dict(ctrl.get("resilience_config", {}))
        svcs = dict(services_telemetry or {})

        # Maintenance-window & safety gate for optional active HA failover peer reachability tests
        ha_probe_results: list[dict[str, Any]] = []
        if ha_peer_targets:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            guard.assert_test_permitted("resilience_active_test")
            tiers.append(DetectionMethod.AUTHENTICATED_CONNECTION)
            prober = prober_override or BoundedNetworkProber(guard)
            for peer in ha_peer_targets:
                host, _, port_s = peer.partition(":")
                port = int(port_s) if port_s.isdigit() else 443
                pr = prober.probe_tcp_port(host, port)
                ha_probe_results.append({"target": peer, **pr})
                if not pr.get("reachable"):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M28-HA-PEER-UNREACHABLE",
                            title=f"Standby / HA Wireless Failover Peer Unreachable During Maintenance Check ({peer})",
                            affected_asset=f"HA Peer {peer}",
                            ip_address=host,
                            affected_component="Controller/RADIUS HA Peer Reachability",
                            evidence=f"Active maintenance-window probe to failover target {peer} failed ({pr.get('error', 'unreachable')}).",
                            description="Secondary failover peer is unreachable and would fail to sustain operations during primary node failure.",
                            impact="Unplanned outage of corporate wireless authentication or CAPWAP control plane.",
                            poc=f"Verify HA peer health from management segment against {peer}.",
                            remediation="Restore HA peer heartbeat/sync connectivity and re-test failover state within maintenance window.",
                            severity_override=Severity.HIGH,
                            category=FindingCategory.OPERATIONAL_WEAKNESS,
                            cwe="CWE-693",
                            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                            evidence_level=EvidenceLevel.E3,
                        )
                    )

        # 1. AP Radio Redundancy per Corporate SSID
        # Requires controller managed-AP inventory (single passive station scan cannot prove lack of enterprise redundancy)
        corp_by_ssid: dict[str, set[str]] = defaultdict(set)
        for ap in aps:
            if ap.network_role == "corporate" or ap.ssid in engagement.corporate_ssids:
                corp_by_ssid[ap.ssid].add(ap.bssid[:14].upper())

        if ctrl and ctrl.get("managed_aps"):
            for m_ap in ctrl.get("managed_aps", []):
                if isinstance(m_ap, dict) and m_ap.get("ssid") and m_ap.get("bssid"):
                    s = str(m_ap["ssid"])
                    if s in corp_by_ssid or s in (engagement.corporate_ssids or []):
                        corp_by_ssid[s].add(str(m_ap["bssid"])[:14].upper())
            for ssid, phys_radios in corp_by_ssid.items():
                if len(phys_radios) == 1:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M28-AP-SINGLE-POINT-OF-FAILURE",
                            title=f"Single Physical AP Provisioned in Controller Inventory for Corporate SSID '{ssid}'",
                            affected_asset=f"SSID: {ssid}",
                            affected_component="AP Spatial Coverage Redundancy",
                            evidence=f"Controller managed-AP inventory shows only 1 physical AP radio prefix ({next(iter(phys_radios))}) assigned to corporate SSID '{ssid}'.",
                            description="Controller inventory indicates single-AP coverage for corporate SSID, providing zero N+1 RF failover if that AP or switch PoE port fails.",
                            impact="Localized wireless connectivity outage affecting business operations.",
                            poc="Review multi-AP RF coverage map per floor/zone in WLC.",
                            remediation="Deploy overlapping N+1 AP coverage per corporate floor with RRM power failover.",
                            severity_override=Severity.LOW,
                            category=FindingCategory.OPERATIONAL_WEAKNESS,
                            cwe="CWE-693",
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )

        # 2. Controller, RADIUS, DHCP, DNS Redundancy & Config Backups
        if ctrl:
            tiers.append(DetectionMethod.CONFIG_INSPECTION)
            if mgmt.get("ha_enabled") is False or res_cfg.get("controller_ha_enabled") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M28-CONTROLLER-NO-HA",
                        title="Wireless Controller Lacks Stateful HA / N+1 Failover Configuration",
                        affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Controller",
                        affected_component="WLC High Availability",
                        evidence="controller ha_enabled=False in configuration snapshot.",
                        description="Absence of HA SSO or N+1 backup controller leaves the wireless control plane as a single point of failure.",
                        impact="Controller failure takes down enterprise WLAN authentication and management.",
                        poc="Inspect WLC redundancy/HA stateful switchover configuration.",
                        remediation="Configure WLC HA SSO pair or N+1 secondary controller with sub-second failover.",
                        severity_override=Severity.MEDIUM,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        cwe="CWE-693",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if res_cfg.get("flexconnect_local_switching_acl") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M28-FAILOVER-SEGMENTATION-LOSS",
                        title="Remote AP Standalone Failover Fails to Enforce Guest/Corporate ACL Segmentation",
                        affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Standalone/FlexConnect Policy",
                        affected_component="Fail-Closed VLAN / ACL Survivability",
                        evidence="flexconnect_local_switching_acl=False during WAN/controller outage fallback.",
                        description="When APs enter standalone survival mode during controller outage, guest/IoT ACLs may fail open.",
                        impact="Cross-VLAN isolation breach during controller or WAN link disruption.",
                        poc="Verify local switching ACL persistence on standalone/FlexConnect AP profiles.",
                        remediation="Pre-provision local standby ACLs on remote/branch APs ensuring fail-closed segmentation.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:L/A:N",
                        cwe="CWE-636",
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if mgmt.get("backup_configured") is False or (
                res_cfg.get("backup_age_days") is not None and int(res_cfg["backup_age_days"]) > 30
            ):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M28-BACKUP-RECOVERY-GAP",
                        title="Wireless Controller Automated Encrypted Configuration Backup Missing or Stale",
                        affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Backup Policy",
                        affected_component="Configuration Backup & Recovery",
                        evidence=f"backup_configured={mgmt.get('backup_configured')}, backup_age_days={res_cfg.get('backup_age_days')}.",
                        description="Lack of recent encrypted backups delays recovery after hardware failure or security incident.",
                        impact="Extended wireless downtime and configuration drift risk during recovery.",
                        poc="Audit scheduled controller backup history and restore runbook.",
                        remediation="Automate encrypted configuration backups (SCP/SFTP) off-box at least weekly.",
                        severity_override=Severity.MEDIUM,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        cwe="CWE-693",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if mgmt.get("wips_enabled") is False or mgmt.get("syslog_enabled") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M28-MONITORING-CONTINUITY-GAP",
                        title="Wireless Monitoring / WIPS Telemetry Continuity Disabled",
                        affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Monitoring",
                        affected_component="WIPS & SIEM Telemetry Continuity",
                        evidence=f"wips_enabled={mgmt.get('wips_enabled')}, syslog_enabled={mgmt.get('syslog_enabled')}.",
                        description="Disabling WIPS or central syslog prevents detection of RF disruptions or failover anomalies.",
                        impact="Blindness to rogue infrastructure or active availability attacks.",
                        poc="Verify WIPS sensor mode and syslog forwarding health.",
                        remediation="Enable continuous WIPS monitoring and redundant syslog/SIEM forwarding.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        cwe="CWE-778",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        # DHCP & DNS Dependency Redundancy
        dhcp_list = svcs.get("dhcp_servers") or res_cfg.get("dhcp_servers")
        dns_list = svcs.get("dns_servers") or res_cfg.get("dns_servers")
        if isinstance(dhcp_list, list) and len(dhcp_list) == 1:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M28-DHCP-SINGLE-DEPENDENCY",
                    title="Single DHCP Server Dependency for Wireless Subnets",
                    affected_asset=f"DHCP {dhcp_list[0]}",
                    ip_address=str(dhcp_list[0]),
                    affected_component="DHCP Failover Architecture",
                    evidence=f"Only 1 DHCP server observed/configured: {dhcp_list}.",
                    description="Wireless clients fail IP acquisition when a solitary DHCP service fails.",
                    impact="New wireless associations fail during DHCP outages.",
                    poc="Review ip helper-address / DHCP failover configuration.",
                    remediation="Configure DHCP failover pair or redundant relay targets per wireless VLAN.",
                    severity_override=Severity.LOW,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    cwe="CWE-693",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )
        if isinstance(dns_list, list) and len(dns_list) == 1:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M28-DNS-SINGLE-DEPENDENCY",
                    title="Single DNS Resolver Dependency Assigned to Wireless Clients",
                    affected_asset=f"DNS {dns_list[0]}",
                    ip_address=str(dns_list[0]),
                    affected_component="DNS High Availability",
                    evidence=f"Only 1 DNS server provisioned for wireless clients: {dns_list}.",
                    description="Single recursive DNS target causes total wireless service degradation during resolver maintenance.",
                    impact="Breaks captive portals, EAP CRL/OCSP checks, and client connectivity.",
                    poc="Verify DHCP Option 6 DNS server count.",
                    remediation="Provision at least two geographically or infrastructurally redundant DNS resolvers.",
                    severity_override=Severity.LOW,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    cwe="CWE-693",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        scope_cnt = len(corp_by_ssid) + (1 if ctrl else 0) + len(ha_probe_results)
        tested_cnt = scope_cnt if (ctrl or ha_probe_results) else 0
        mod_stat = (
            ModuleExecutionStatus.NOT_APPLICABLE
            if scope_cnt == 0
            else (ModuleExecutionStatus.COMPLETED if ctrl else (ModuleExecutionStatus.PARTIAL if ha_probe_results else ModuleExecutionStatus.NOT_TESTED))
        )
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="resilience_assessment",
            title="M28 Wireless Network Resilience & Availability Audit",
            content={
                "corp_ssids": len(corp_by_ssid),
                "controller_audited": bool(ctrl),
                "ha_probes": ha_probe_results,
                "findings": len(findings),
            },
            detection_method=tiers[0] if tiers else DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m28_resilience.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=mod_stat,
            assets_discovered=max(len(aps), scope_cnt),
            assets_in_scope=scope_cnt,
            assets_eligible=tested_cnt,
            assets_tested=tested_cnt,
            assets_assessed_ok=tested_cnt,
            assets_skipped=max(0, scope_cnt - tested_cnt),
            coverage_pct=round((tested_cnt / scope_cnt) * 100.0, 1) if scope_cnt else 0.0,
            missing_inputs=[] if ctrl else ["Controller HA config, backup policy, and multi-AP redundancy inventory"],
            execution_reason=(
                "Evaluated controller/HA resilience controls."
                if tested_cnt
                else "AP/controller redundancy cannot be verified from a single stationary OS scan without controller/multi-AP survey telemetry."
            ),
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value) or [DetectionMethod.PASSIVE_OS_SCAN],
            findings=findings,
            evidence_items=[ev],
            artifacts={"ha_probes": ha_probe_results},
            summary=f"Assessed wireless HA, failover, backups & redundancy ({scope_cnt} domain(s)); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "resilience_assess", details=res.summary)
        return res
