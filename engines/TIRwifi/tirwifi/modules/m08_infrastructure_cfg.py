"""M8: Wi-Fi Configuration & Infrastructure Security."""

from __future__ import annotations

import time
from typing import Any

from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber
from .base import BaseWirelessModule


class InfrastructureConfigModule(BaseWirelessModule):
    """M8: Evaluates AP/controller configuration security, management plane exposure, logging, and SNMP/HTTP/Telnet."""

    module_id = "M08"
    module_name = "Wi-Fi Configuration & Infrastructure Security"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        management_hosts: list[str] | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        tiers: list[DetectionMethod] = []

        if controller_snapshot:
            tiers.append(DetectionMethod.CONFIG_INSPECTION)
            vendor = controller_snapshot.get("controller_vendor", "Controller")
            product = controller_snapshot.get("controller_product", "WLC")
            cfg = controller_snapshot.get("management_config", {})
            asset = f"{vendor} {product}"

            if cfg.get("http_admin_enabled"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M08-HTTP-ADMIN",
                        title="Unencrypted HTTP Management Interface Enabled on Wireless Controller",
                        affected_asset=asset,
                        vendor_model=asset,
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence="Controller management_config reports http_admin_enabled=true.",
                        description="Administrative web access over plaintext HTTP exposes session tokens and credentials.",
                        impact="Administrative credential compromise and full wireless infrastructure takeover.",
                        poc="Review controller HTTP/HTTPS management configuration.",
                        remediation="Disable HTTP management permanently; enforce HTTPS (TLS 1.2/1.3) on OOB management VLAN.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-319",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if cfg.get("telnet_enabled"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M08-TELNET-ADMIN",
                        title="Legacy Telnet Remote Administration Enabled on Wireless Infrastructure",
                        affected_asset=asset,
                        vendor_model=asset,
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence="Controller management_config reports telnet_enabled=true.",
                        description="Cleartext Telnet remote management allows credential sniffing on transit segments.",
                        impact="Full administrative compromise of wireless controller/APs.",
                        poc="Verify controller CLI remote access settings.",
                        remediation="Disable Telnet and enforce SSHv2 restricted to bastion management IPs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-319",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if cfg.get("snmp_v1_v2c_enabled"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M08-SNMP-LEGACY",
                        title="Legacy SNMPv1/v2c Enabled Without Cryptographic Authentication",
                        affected_asset=asset,
                        vendor_model=asset,
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence="Controller management_config shows snmp_v1_v2c_enabled=true.",
                        description="SNMPv1/v2c transmits community strings in plaintext and lacks strong encryption/auth.",
                        impact="Configuration/topology disclosure or unauthorized MIB modification if RW enabled.",
                        poc="Inspect controller SNMP profile settings.",
                        remediation="Disable SNMPv1/v2c and configure SNMPv3 authPriv (SHA-256 + AES-128) with NMS ACLs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-319",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if cfg.get("default_credentials_present"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M08-DEFAULT-MGMT-CRED",
                        title="Default or Unchanged Management Account Indicator in Controller Config",
                        affected_asset=asset,
                        vendor_model=asset,
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence="Authorized configuration audit flagged default_credentials_present=true (credential redacted).",
                        description="Wireless infrastructure configuration retains factory-default administrative credentials or weak local policy.",
                        impact="Trivial administrative compromise from management or exposed wireless segments.",
                        poc="Audit exported controller local admin accounts against baseline hardening checklist.",
                        remediation="Disable default accounts, rotate local break-glass passwords, and enforce TACACS+/RADIUS RBAC.",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        cwe="CWE-798",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if cfg.get("management_vlan_isolated") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M08-MGMT-VLAN-SHARED",
                        title="Wireless Management Plane Not Segmented From User/Data VLANs",
                        affected_asset=asset,
                        vendor_model=asset,
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence="Controller config shows management_vlan_isolated=false.",
                        description="AP/controller management interfaces are reachable on general corporate or guest subnets.",
                        impact="Exposes administrative control plane directly to wireless client attack surface.",
                        poc="Review management VLAN ID vs wireless user VLANs in controller config.",
                        remediation="Place AP/controller management interfaces in a dedicated out-of-band management VLAN with strict firewall ACLs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-284",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if cfg.get("syslog_enabled") is False or cfg.get("ntp_enabled") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M08-LOGGING-NTP-GAP",
                        title="Wireless Infrastructure Centralized Logging or NTP Sync Not Configured",
                        affected_asset=asset,
                        vendor_model=asset,
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence=f"syslog_enabled={cfg.get('syslog_enabled')}, ntp_enabled={cfg.get('ntp_enabled')}.",
                        description="Missing remote syslog forwarding or synchronized NTP impairs forensic auditability and regulatory compliance (e.g., CERT-In 180-day log requirements).",
                        impact="Delayed incident detection and unreliable forensic timelines.",
                        poc="Review controller logging and NTP configuration blocks.",
                        remediation="Configure synchronized NTP servers and TLS/reliable syslog forwarding to centralized SIEM.",
                        severity_override=Severity.LOW,
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:N",
                        cwe="CWE-778",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

        # Optional active management plane port reachability check
        if management_hosts:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            prober = BoundedNetworkProber(guard)
            tiers.append(DetectionMethod.AUTHENTICATED_CONNECTION)
            for host in management_hosts:
                open_insecure = [p for p in (23, 80) if prober.probe_tcp_port(host, p).get("reachable")]
                if open_insecure:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M08-MGMT-INSECURE-PORT",
                            title=f"Insecure Cleartext Management Port(s) {open_insecure} Reachable on {host}",
                            affected_asset=f"Mgmt Host {host}",
                            ip_address=host,
                            evidence=f"Authorized TCP connect succeeded on cleartext management port(s) {open_insecure}.",
                            description="Wireless infrastructure host exposes unencrypted HTTP/Telnet administrative services.",
                            impact="Allows credential/session interception across the reachable segment.",
                            poc=f"Verify port reachability to {host} ports {open_insecure}.",
                            remediation="Disable ports 23/80 and enforce HTTPS/SSHv2 behind management ACLs.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            cwe="CWE-319",
                            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="infrastructure_config_audit",
            title="Wi-Fi Infrastructure Configuration Audit",
            content={"aps_reviewed": len(aps), "controller_present": bool(controller_snapshot), "findings": len(findings)},
            detection_method=tiers[0] if tiers else DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m08_infrastructure_cfg.json",
        )

        has_ctrl = bool(controller_snapshot)
        mgmt_cnt = len(management_hosts or [])
        infra_scope = max(len(aps), 1 if has_ctrl else 0) + mgmt_cnt
        infra_tested = (max(len(aps), 1) if has_ctrl else 0) + mgmt_cnt
        infra_status = (
            "COMPLETED"
            if has_ctrl
            else ("PARTIAL" if mgmt_cnt > 0 else ("NOT_TESTED" if infra_scope > 0 else "NOT_APPLICABLE"))
        )
        infra_missing = [] if has_ctrl else ["Wireless controller/AP configuration snapshot", "Management host SSH/HTTPS API access"]
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=infra_status,
            assets_discovered=len(aps) + mgmt_cnt,
            assets_in_scope=infra_scope,
            assets_eligible=infra_tested,
            assets_tested=infra_tested,
            assets_assessed_ok=infra_tested,
            assets_skipped=max(0, infra_scope - infra_tested),
            coverage_pct=round((infra_tested / infra_scope) * 100.0, 1) if infra_scope > 0 else 0.0,
            missing_inputs=infra_missing,
            execution_reason=(
                "Evaluated controller management configuration snapshot."
                if has_ctrl
                else "No controller/AP configuration snapshot supplied; management audit not tested."
            ),
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value) if tiers else [DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            summary=f"Completed wireless infrastructure config audit; generated {len(findings)} finding(s)." if infra_tested else f"Infrastructure config audit deferred ({infra_scope} asset(s) discovered, 0 controller snapshots).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "infra_config_assess", details=result.summary)
        return result
