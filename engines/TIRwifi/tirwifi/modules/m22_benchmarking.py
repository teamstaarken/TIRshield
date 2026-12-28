"""M22: Wireless Infrastructure Configuration Benchmarking (7 enterprise vendors + baseline drift)."""

from __future__ import annotations

import time
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
)
from ..intel.cve_manager import parse_version_tuple
from .base import BaseWirelessModule

VENDOR_BASELINES: dict[str, dict[str, Any]] = {
    "cisco": {"min_firmware": "17.9.5", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": True},
    "aruba": {"min_firmware": "8.10.0.10", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": True},
    "fortinet": {"min_firmware": "7.2.8", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": True},
    "juniper mist": {"min_firmware": "0.14", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": True},
    "unifi": {"min_firmware": "8.0.28", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": False},
    "ruckus": {"min_firmware": "6.1.2", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": True},
    "omada": {"min_firmware": "5.13.0", "require_pmf": True, "require_ssh_only": True, "require_snmpv3": True, "require_wips": False},
}


class InfrastructureBenchmarkModule(BaseWirelessModule):
    """M22: Evaluates controller/AP exports against CIS/vendor hardening benchmarks and detects drift."""

    module_id = "M22"
    module_name = "Wireless Infrastructure Configuration Benchmarking"

    @staticmethod
    def resolve_vendor_key(vendor_name: str) -> str:
        low = vendor_name.strip().lower()
        for key in VENDOR_BASELINES:
            if key in low or low in key:
                return key
        if "ubiquiti" in low:
            return "unifi"
        if "tp-link" in low:
            return "omada"
        if "hpe" in low:
            return "aruba"
        if "juniper" in low or "mist" in low:
            return "juniper mist"
        return "generic"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        controller_snapshot: dict[str, Any] | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        if not controller_snapshot:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                engagement_id=engagement.engagement_id,
                status="NOT_TESTED",
                assets_discovered=0,
                assets_in_scope=1,
                assets_eligible=0,
                assets_tested=0,
                assets_skipped=1,
                coverage_pct=0.0,
                missing_inputs=["Controller/AP configuration snapshot"],
                execution_reason="No controller snapshot supplied for infrastructure benchmark.",
                summary="Infrastructure benchmark not tested (no controller snapshot supplied).",
            )

        vendor = str(controller_snapshot.get("controller_vendor", "Generic"))
        product = str(controller_snapshot.get("controller_product", "WLC"))
        fw = str(controller_snapshot.get("firmware_version", "Unknown"))
        cfg = dict(controller_snapshot.get("management_config", {}))
        v_key = self.resolve_vendor_key(vendor)
        asset = f"{vendor} {product}"
        baseline_rules = VENDOR_BASELINES.get(v_key, {})

        checks: list[tuple[str, bool, str, Severity]] = [
            ("TLS/HTTPS-Only Admin", not bool(cfg.get("http_admin_enabled", False)), "Disable plaintext HTTP admin", Severity.HIGH),
            ("SSH-Only CLI (No Telnet)", not bool(cfg.get("telnet_enabled", False)) if baseline_rules.get("require_ssh_only", True) else True, "Disable Telnet; enforce SSHv2", Severity.HIGH),
            ("SNMPv3 AuthPriv Enforced", not bool(cfg.get("snmp_v1_v2c_enabled", False)) if baseline_rules.get("require_snmpv3", True) else True, "Disable SNMPv1/v2c; enforce SNMPv3", Severity.MEDIUM),
            ("OOB Management VLAN Isolated", cfg.get("management_vlan_isolated") is not False, "Segment management plane into OOB VLAN", Severity.MEDIUM),
            ("Centralized Syslog Enabled", cfg.get("syslog_enabled") is not False, "Enable TLS/reliable SIEM syslog forwarding", Severity.LOW),
            ("Synchronized NTP Enabled", cfg.get("ntp_enabled") is not False, "Configure authenticated NTP time sync", Severity.LOW),
            ("No Default Admin Credentials", not bool(cfg.get("default_credentials_present", False)), "Remove/rotate factory default credentials", Severity.CRITICAL),
            ("Rogue AP WIPS Detection Active", (cfg.get("wips_enabled", True) is not False) if baseline_rules.get("require_wips", False) else True, "Enable controller rogue AP & WIPS monitoring", Severity.MEDIUM),
        ]

        # Enforce vendor minimum firmware baseline when firmware version is reported
        min_fw = str(baseline_rules.get("min_firmware", "")).strip()
        if min_fw and fw and fw.lower() != "unknown":
            fw_t = parse_version_tuple(fw)
            min_t = parse_version_tuple(min_fw)
            if fw_t and min_t:
                width = max(len(fw_t), len(min_t))
                fw_ok = (fw_t + (0,) * (width - len(fw_t))) >= (min_t + (0,) * (width - len(min_t)))
                checks.append(
                    (
                        f"Minimum Firmware >= {min_fw}",
                        fw_ok,
                        f"Upgrade {vendor} {product} firmware from {fw} to >= {min_fw}",
                        Severity.HIGH,
                    )
                )

        passed = sum(1 for _, ok, _, _ in checks if ok)
        score_pct = round((passed / len(checks)) * 100.0, 1)
        findings: list[Finding] = []
        failed_names = [name for name, ok, _, _ in checks if not ok]

        if failed_names:
            max_sev = max((sev for _, ok, _, sev in checks if not ok), key=lambda s: ["Informational", "Low", "Medium", "High", "Critical"].index(s.value))
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id=f"M22-BENCHMARK-{v_key.upper().replace(' ', '_')}",
                    title=f"Wireless Infrastructure Benchmark Score {score_pct}% ({len(failed_names)} Failed Controls) on {asset}",
                    affected_asset=asset,
                    vendor_model=f"{asset} (fw {fw})",
                    ip_address=str(cfg.get("mgmt_ip", "")),
                    evidence=f"Vendor benchmark='{v_key}'; passed {passed}/{len(checks)} baseline controls. Failed: {', '.join(failed_names)}.",
                    description="Controller/AP baseline configuration deviates from enterprise wireless hardening benchmarks.",
                    impact="Increases administrative control-plane and monitoring blind-spot exposure.",
                    poc="Compare exported controller configuration against vendor-neutral & CIS wireless benchmark.",
                    remediation="; ".join(rem for _, ok, rem, _ in checks if not ok),
                    severity_override=max_sev,
                    cwe="CWE-16",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # AirSnitch multi-layer isolation baseline verification when isolation telemetry/profiles are supplied
        iso_profiles = [
            p for p in controller_snapshot.get("wlan_profiles", []) if isinstance(p, dict) and p.get("client_isolation_enabled")
        ]
        if cfg.get("client_isolation_enabled") or iso_profiles:
            merged_iso = {**cfg, **(iso_profiles[0] if iso_profiles else {})}
            missing_airsnitch = [
                lbl
                for key, lbl in (
                    ("per_client_gtk_enabled", "Per-Client GTK Randomization/Isolation"),
                    ("l3_gateway_bounce_blocked", "L3 Gateway Bounce / Intra-VLAN Hairpin Block"),
                    ("pvlan_enforced", "Private VLAN (PVLAN) / Hard VLAN Segmentation"),
                    ("arp_dai_enabled", "Dynamic ARP Inspection (DAI)"),
                    ("ip_source_guard_enabled", "IP Source Guard / Anti-Port-Stealing Binding"),
                )
                if merged_iso.get(key) is False
            ]
            if missing_airsnitch:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M22-AIRSNITCH-ISOLATION-BASELINE",
                        title=f"Infrastructure Benchmark Gap: Client Isolation Lacks AirSnitch Defenses on {asset}",
                        affected_asset=asset,
                        vendor_model=f"{asset} (fw {fw})",
                        ip_address=str(cfg.get("mgmt_ip", "")),
                        evidence=f"AP client isolation enabled without: {', '.join(missing_airsnitch)}.",
                        description=(
                            "Benchmark inspection indicates the controller relies on Layer-2 AP peer isolation without defense-in-depth "
                            "countermeasures required to stop AirSnitch GTK abuse, L3 gateway bouncing, and L2 port stealing."
                        ),
                        impact="Guest or IoT wireless segments may suffer client-to-client MitM despite AP isolation being enabled.",
                        poc="Audit controller WLAN isolation profiles and switch DAI/PVLAN/IPSG policies.",
                        remediation="Deploy per-client GTK isolation, switch PVLANs, DAI + IP Source Guard, and L3 anti-hairpin ACLs.",
                        severity_override=Severity.HIGH,
                        cwe="CWE-284",
                        mitre_attack=["T1557"],
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        # Configuration Drift vs Previous Baseline
        drift_items: list[str] = []
        if baseline_snapshot:
            base_cfg = dict(baseline_snapshot.get("management_config", {}))
            for k in sorted(set(cfg) | set(base_cfg)):
                if cfg.get(k) != base_cfg.get(k):
                    drift_items.append(f"{k}: {base_cfg.get(k)} -> {cfg.get(k)}")
            if drift_items:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M22-CONFIG-DRIFT",
                        title=f"Wireless Infrastructure Configuration Drift Detected on {asset}",
                        affected_asset=asset,
                        vendor_model=asset,
                        evidence="Changed baseline keys: " + "; ".join(drift_items),
                        description="Controller management/security settings drifted relative to the approved golden configuration snapshot.",
                        impact="Unreviewed changes may re-introduce insecure management or RF policies.",
                        poc="Diff current controller export against approved golden baseline.",
                        remediation="Review change management records and restore approved golden configuration.",
                        severity_override=Severity.MEDIUM,
                        cwe="CWE-16",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="infrastructure_benchmark",
            title=f"M22 Benchmark Evaluation ({asset})",
            content={"vendor_profile": v_key, "score_pct": score_pct, "failed_controls": failed_names, "drift": drift_items},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m22_benchmark.json",
        )
        chk_cnt = max(1, len(checks))
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED",
            assets_discovered=chk_cnt,
            assets_in_scope=chk_cnt,
            assets_eligible=chk_cnt,
            assets_tested=chk_cnt,
            assets_assessed_ok=chk_cnt,
            coverage_pct=100.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={"vendor_profile": v_key, "score_pct": score_pct, "supported_vendors": list(VENDOR_BASELINES.keys()), "drift": drift_items},
            summary=f"Benchmarked {asset} ({v_key}): score {score_pct}% ({passed}/{len(checks)} controls passed); {len(drift_items)} drift item(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "infra_benchmark", details=result.summary)
        return result
