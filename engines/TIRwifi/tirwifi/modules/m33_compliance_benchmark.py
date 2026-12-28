"""M33: Wireless Security Configuration Compliance Benchmark (built-in + custom org YAML/JSON baselines)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import yaml

from ..core.models import (
    AccessPointRecord,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    PMFStatus,
    Severity,
    ValidationStatus,
)
from .base import BaseWirelessModule


class ComplianceBenchmarkModule(BaseWirelessModule):
    """M33: Quantitative enterprise/WPA3/EAP/BT/mgmt/logging/controller/firmware/custom baseline benchmarking."""

    module_id = "M33"
    module_name = "Wireless Security Configuration Compliance Benchmark"

    @staticmethod
    def load_custom_benchmark(path: Path | None) -> dict[str, Any]:
        if path is None:
            return {}
        raw_text = Path(path).read_text(encoding="utf-8")
        if Path(path).suffix.lower() in (".yaml", ".yml"):
            return dict(yaml.safe_load(raw_text) or {})
        return dict(json.loads(raw_text))

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        custom_benchmark_path: Path | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        bts = list(bluetooth_devices or (self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else []))
        ctrl = dict(controller_snapshot or {})
        mgmt = dict(ctrl.get("management_config", {}))
        custom = self.load_custom_benchmark(custom_benchmark_path)

        findings: list[Finding] = []
        checks_passed: list[str] = []
        checks_failed: list[str] = []
        checks_not_tested: list[str] = []

        # Built-in baseline defaults merged with custom org rules
        req_pmf = bool(custom.get("require_pmf", True))
        req_wpa3_corp = bool(custom.get("require_wpa3_corporate", False))
        req_8021x_corp = bool(custom.get("require_8021x_corporate", True))
        min_fw = str(custom.get("min_controller_firmware", "") or "")
        req_syslog = bool(custom.get("require_syslog", True))
        req_http_off = bool(custom.get("forbid_http_admin", True))

        corp_aps = [a for a in aps if a.network_role == "corporate" or a.ssid in engagement.corporate_ssids]

        # 1. WPA3 / 802.1X Enterprise & PMF Baselines
        if corp_aps:
            non_pmf = [a for a in corp_aps if req_pmf and a.pmf_status == PMFStatus.DISABLED]
            if non_pmf:
                checks_failed.append("enterprise_pmf_baseline")
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M33-BASELINE-PMF",
                        title=f"Compliance Benchmark Gap: 802.11w PMF Disabled on Corporate WLAN ({len(non_pmf)} APs)",
                        affected_asset=", ".join(a.ssid for a in non_pmf[:3]),
                        mac_bssid=", ".join(a.bssid for a in non_pmf[:4]),
                        affected_component="WPA3 / 802.11w PMF Baseline",
                        evidence=f"Corporate BSSID(s) with PMF=Disabled: {[a.bssid for a in non_pmf[:4]]}.",
                        description="Enterprise Wi-Fi benchmark requires Management Frame Protection (802.11w) Capable/Required.",
                        impact="Permits spoofed deauthentication/disassociation and transition downgrades.",
                        poc="Verify RSN PMF flags across corporate BSSIDs.",
                        remediation="Enable 802.11w PMF (Required for WPA3, Capable for legacy migration) on corporate profiles.",
                        severity_override=Severity.MEDIUM,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-345",
                        detection_method=non_pmf[0].detection_method,
                    )
                )
            else:
                checks_passed.append("enterprise_pmf_baseline")

            non_eap = [a for a in corp_aps if req_8021x_corp and ("ENTERPRISE" not in a.security_mode.upper() and "802.1X" not in a.security_mode.upper())]
            if non_eap:
                checks_failed.append("wpa_enterprise_baseline")
                explicit_org_policy = bool(custom_benchmark_path or (ctrl and ctrl.get("wlan_profiles")))
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M33-BASELINE-8021X",
                        title=f"Configuration / Policy Gap: Corporate SSID '{non_eap[0].ssid}' Uses PSK Instead of 802.1X Enterprise",
                        affected_asset=non_eap[0].ssid,
                        mac_bssid=non_eap[0].bssid,
                        affected_component="Enterprise 802.1X Authentication Baseline",
                        evidence=f"Corporate AP {non_eap[0].bssid} advertises '{non_eap[0].security_mode}' instead of WPA2/WPA3-Enterprise.",
                        description="Corporate SSID uses shared PSK authentication rather than per-user/device 802.1X; whether this violates organizational security policy depends on the approved wireless baseline.",
                        impact="Shared pre-shared keys prevent individual credential revocation and central AAA auditing if 802.1X is mandated by org standard.",
                        poc="Inspect RSN AKM suites on corporate SSIDs.",
                        remediation="Confirm organizational wireless authentication policy; migrate to WPA2/WPA3-Enterprise (802.1X + EAP-TLS) if required.",
                        severity_override=Severity.MEDIUM if explicit_org_policy else Severity.LOW,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        finding_classification=FindingClassification.CONFIGURATION_GAP,
                        cwe="CWE-287",
                        detection_method=non_eap[0].detection_method,
                        validation_status=ValidationStatus.CONFIRMED if explicit_org_policy else ValidationStatus.SUSPECTED,
                        confidence="Medium" if explicit_org_policy else "Low",
                        limitations="" if explicit_org_policy else "Passive OS scan alone cannot verify whether PSK is approved by an interim organizational policy/exception without controller config or custom benchmark.",
                    )
                )
            else:
                checks_passed.append("wpa_enterprise_baseline")

            if req_wpa3_corp:
                no_wpa3 = [a for a in corp_aps if "WPA3" not in a.security_mode.upper()]
                if no_wpa3:
                    checks_failed.append("wpa3_corporate_baseline")
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M33-BASELINE-WPA3",
                            title=f"Custom/WPA3 Benchmark Gap: Corporate SSID Not Enforcing WPA3 ({no_wpa3[0].ssid})",
                            affected_asset=no_wpa3[0].ssid,
                            affected_component="WPA3 Mandate Baseline",
                            evidence=f"{len(no_wpa3)} corporate AP radio(s) operate without WPA3 ('{no_wpa3[0].security_mode}').",
                            description="Organization WPA3 baseline requires WPA3-SAE/Enterprise across corporate WLANs.",
                            impact="Increased exposure to legacy WPA2 offline/key-reinstallation attack classes.",
                            poc="Verify WPA3 AKM enforcement per corporate profile.",
                            remediation="Upgrade client fleet and enforce WPA3-Enterprise / WPA3-SAE.",
                            severity_override=Severity.LOW,
                            category=FindingCategory.SECURITY_MISCONFIGURATION,
                            cwe="CWE-327",
                            detection_method=no_wpa3[0].detection_method,
                        )
                    )
                else:
                    checks_passed.append("wpa3_corporate_baseline")
        else:
            checks_not_tested.extend(["enterprise_pmf_baseline", "wpa_enterprise_baseline"])

        # 2. AP Management, Logging & Controller Security Baselines
        if ctrl:
            if req_http_off and mgmt.get("http_admin_enabled") is True:
                checks_failed.append("ap_mgmt_http_disabled")
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M33-BASELINE-HTTP-ADMIN",
                        title="Compliance Benchmark Gap: Cleartext Controller HTTP Administration Enabled",
                        affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Admin",
                        affected_component="Controller & AP Management Baseline",
                        evidence="management_config.http_admin_enabled=True.",
                        description="Management baseline prohibits unencrypted HTTP administration interfaces.",
                        impact="Exposes administrative sessions to cleartext interception.",
                        poc="Audit HTTP management listener status.",
                        remediation="Disable HTTP management and mandate HTTPS TLS 1.2+/SSHv2 on OOB management VLAN.",
                        severity_override=Severity.HIGH,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-319",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )
            else:
                checks_passed.append("ap_mgmt_http_disabled")

            if req_syslog and mgmt.get("syslog_enabled") is False:
                checks_failed.append("wireless_logging_baseline")
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M33-BASELINE-LOGGING",
                        title="Compliance Benchmark Gap: Centralized Wireless Syslog / Audit Forwarding Disabled",
                        affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Logging",
                        affected_component="Wireless Logging Baseline",
                        evidence="management_config.syslog_enabled=False.",
                        description="Wireless logging baseline requires real-time forwarding of auth, WIPS & admin audit logs to SIEM.",
                        impact="Fails CERT-In/PCI-DSS/ISO 27001 log retention requirements.",
                        poc="Audit syslog configuration.",
                        remediation="Enable redundant TLS/UDP syslog forwarding with synchronized NTP.",
                        severity_override=Severity.MEDIUM,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-778",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )
            else:
                checks_passed.append("wireless_logging_baseline")

            cur_fw = str(ctrl.get("firmware_version", "") or "")
            if min_fw and cur_fw:
                if tuple(int(x) for x in cur_fw.split(".") if x.isdigit()) < tuple(int(x) for x in min_fw.split(".") if x.isdigit()):
                    checks_failed.append("firmware_compliance_baseline")
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M33-BASELINE-FIRMWARE",
                            title=f"Firmware Compliance Benchmark Gap: Running '{cur_fw}' < Approved Minimum '{min_fw}'",
                            affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Firmware",
                            affected_component="Firmware Compliance Baseline",
                            evidence=f"Running firmware='{cur_fw}', benchmark minimum='{min_fw}'.",
                            description="Controller firmware lags behind organization's minimum security patch baseline.",
                            impact="Exposure to known vulnerabilities addressed in newer releases.",
                            poc="Compare controller version against minimum baseline policy.",
                            remediation=f"Upgrade controller firmware to at least version '{min_fw}'.",
                            severity_override=Severity.MEDIUM,
                            category=FindingCategory.SECURITY_MISCONFIGURATION,
                            cwe="CWE-1104",
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                            evidence_level=EvidenceLevel.E2,
                        )
                    )
                else:
                    checks_passed.append("firmware_compliance_baseline")
        else:
            checks_not_tested.extend(["ap_mgmt_http_disabled", "wireless_logging_baseline"])

        # 3. Bluetooth Security Baseline
        if bts:
            legacy_bt = [b for b in bts if "legacy" in b.pairing_mode.lower()]
            if legacy_bt:
                checks_failed.append("bluetooth_secure_connections_baseline")
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M33-BASELINE-BLUETOOTH",
                        title=f"Bluetooth Baseline Gap: Legacy Pairing Mode Detected on {len(legacy_bt)} Device(s)",
                        affected_asset=legacy_bt[0].device_name or legacy_bt[0].address,
                        mac_bssid=legacy_bt[0].address,
                        affected_component="Bluetooth Security Baseline",
                        evidence=f"Devices failing Secure Connections baseline: {[b.address for b in legacy_bt[:4]]}.",
                        description="Enterprise Bluetooth security baseline requires Secure Simple Pairing / LE Secure Connections.",
                        impact="Legacy pairing exposure on corporate peripherals.",
                        poc="Review Bluetooth pairing capability attributes.",
                        remediation="Decommission or restrict legacy-pairing Bluetooth devices per endpoint policy.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-287",
                        detection_method=legacy_bt[0].detection_method,
                    )
                )
            else:
                checks_passed.append("bluetooth_secure_connections_baseline")
        else:
            checks_not_tested.append("bluetooth_secure_connections_baseline")

        evaluated = len(checks_passed) + len(checks_failed)
        score_pct = round((len(checks_passed) / evaluated) * 100.0, 1) if evaluated else 0.0
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="compliance_benchmark_scorecard",
            title="M33 Wireless Configuration Compliance Benchmark",
            content={
                "passed": checks_passed,
                "failed": checks_failed,
                "not_tested": checks_not_tested,
                "compliance_score_pct": score_pct,
                "custom_benchmark_used": str(custom_benchmark_path) if custom_benchmark_path else "built-in",
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m33_compliance_benchmark.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=(
                ModuleExecutionStatus.NOT_APPLICABLE
                if evaluated == 0
                else (ModuleExecutionStatus.PARTIAL if checks_not_tested else ModuleExecutionStatus.COMPLETED)
            ),
            assets_discovered=evaluated + len(checks_not_tested),
            assets_in_scope=evaluated + len(checks_not_tested),
            assets_eligible=evaluated,
            assets_tested=evaluated,
            assets_assessed_ok=evaluated,
            assets_skipped=len(checks_not_tested),
            missing_inputs=list(checks_not_tested),
            coverage_pct=round((evaluated / max(1, evaluated + len(checks_not_tested))) * 100.0, 1),
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={
                "passed": checks_passed,
                "failed": checks_failed,
                "not_tested": checks_not_tested,
                "compliance_score_pct": score_pct,
            },
            summary=f"Evaluated {evaluated} compliance baseline control(s) ({score_pct}% pass); raised {len(findings)} gap finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "compliance_benchmark", details=res.summary)
        return res
