"""M29: Advanced Wireless Configuration Drift Detection (baseline AP/controller/encryption/VLAN/firmware diffs)."""

from __future__ import annotations

import time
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
)
from .base import BaseWirelessModule

_SEC_RANK = {
    "OPEN": 0,
    "WEP": 1,
    "WPA": 2,
    "WPA2-PERSONAL": 3,
    "WPA2/WPA3-TRANSITION": 4,
    "WPA2-ENTERPRISE": 5,
    "WPA3-PERSONAL": 6,
    "WPA3-ENTERPRISE": 7,
}


def _security_strength(sec: str) -> int:
    u = (sec or "").upper()
    if "WPA3" in u and "ENT" in u:
        return 7
    if "WPA3" in u or "SAE" in u:
        return 6
    if "WPA2" in u and ("ENT" in u or "802.1X" in u):
        return 5
    if "TRANSITION" in u:
        return 4
    if "WPA2" in u:
        return 3
    if "WPA" in u:
        return 2
    if "WEP" in u:
        return 1
    if "OPEN" in u:
        return 0
    return 3


class ConfigurationDriftModule(BaseWirelessModule):
    """M29: Compares current AP, controller, SSID, encryption, VLAN & firmware state against stored/supplied baselines."""

    module_id = "M29"
    module_name = "Advanced Wireless Configuration Drift Detection"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
        baseline_engagement_id: str | None = None,
        save_as_baseline: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        ctrl = dict(controller_snapshot or {})
        findings: list[Finding] = []
        drift_items: list[dict[str, Any]] = []

        # Resolve baseline from explicit parameter -> baseline engagement DB -> stored baseline snapshot
        resolved_base = dict(baseline_snapshot or {})
        if not resolved_base and self.storage is not None:
            if baseline_engagement_id:
                stored = self.storage.get_latest_config_baseline(baseline_engagement_id)
                if stored:
                    resolved_base = dict(stored["snapshot"])
            if not resolved_base:
                stored_self = self.storage.get_latest_config_baseline(engagement.engagement_id)
                if stored_self:
                    resolved_base = dict(stored_self["snapshot"])

        current_snapshot_bundle = {
            "controller_vendor": ctrl.get("controller_vendor", ""),
            "controller_product": ctrl.get("controller_product", ""),
            "firmware_version": ctrl.get("firmware_version", ""),
            "management_config": dict(ctrl.get("management_config", {})),
            "wlan_profiles": list(ctrl.get("wlan_profiles", [])),
            "access_points": [
                {
                    "bssid": a.bssid,
                    "ssid": a.ssid,
                    "channel": a.channel,
                    "security_mode": a.security_mode,
                    "network_role": a.network_role,
                    "vlan_id": a.metadata.get("vlan_id"),
                }
                for a in aps
            ],
        }

        if save_as_baseline and self.storage is not None:
            self.storage.save_config_baseline(engagement.engagement_id, "golden-baseline", current_snapshot_bundle)

        if not resolved_base:
            ev = self.create_evidence(
                engagement=engagement,
                evidence_type="config_drift_audit",
                title="M29 Configuration Drift Baseline Status",
                content={"baseline_saved": save_as_baseline, "status": "no_prior_baseline"},
                detection_method=DetectionMethod.CONFIG_INSPECTION,
                filename_hint="m29_config_drift.json",
            )
            res = ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                engagement_id=engagement.engagement_id,
                status=ModuleExecutionStatus.NOT_APPLICABLE if not save_as_baseline else ModuleExecutionStatus.COMPLETED,
                assets_in_scope=len(aps) + (1 if ctrl else 0),
                assets_tested=len(aps) if save_as_baseline else 0,
                coverage_pct=100.0 if save_as_baseline else 0.0,
                execution_reason="Baseline snapshot recorded." if save_as_baseline else "No historical or baseline snapshot supplied for drift diff.",
                detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
                evidence_items=[ev],
                summary="Baseline snapshot saved cleanly." if save_as_baseline else "No prior baseline snapshot available for M29 drift comparison.",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )
            self.persist_result(res)
            return res

        # 1. Encryption / Security Downgrade & WLAN Profile / VLAN Mapping Drift
        base_wlans = {str(p.get("ssid", "")): p for p in resolved_base.get("wlan_profiles", []) if isinstance(p, dict)}
        cur_wlans = {str(p.get("ssid", "")): p for p in ctrl.get("wlan_profiles", []) if isinstance(p, dict)}

        for ssid, bp in base_wlans.items():
            cp = cur_wlans.get(ssid)
            if not cp:
                drift_items.append({"domain": "ssid_inventory", "ssid": ssid, "change": "removed_from_active_config"})
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M29-SSID-BASELINE-REMOVAL",
                        title=f"Authorized WLAN SSID Removed Relative to Baseline ('{ssid}')",
                        affected_asset=f"WLAN Profile: {ssid}",
                        affected_component="SSID Policy Baseline",
                        evidence=f"Baseline WLAN profile '{ssid}' is missing from current controller configuration.",
                        description="Unauthorized or undocumented removal of corporate/guest SSIDs alters wireless architecture.",
                        impact="Service outage or unplanned traffic migration.",
                        poc="Diff controller WLAN profiles against baseline snapshot.",
                        remediation="Confirm change ticket or restore authorized WLAN profile configuration.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        cwe="CWE-16",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )
                continue

            b_sec = str(bp.get("security_mode", ""))
            c_sec = str(cp.get("security_mode", ""))
            if b_sec and c_sec and _security_strength(c_sec) < _security_strength(b_sec):
                drift_items.append({"domain": "encryption_downgrade", "ssid": ssid, "baseline": b_sec, "current": c_sec})
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M29-ENCRYPTION-DOWNGRADE",
                        title=f"Unauthorized Security Downgrade on '{ssid}' ({b_sec} -> {c_sec})",
                        affected_asset=f"WLAN Profile: {ssid}",
                        affected_component="WLAN Authentication / Encryption Policy",
                        evidence=f"WLAN '{ssid}' regressed from baseline security '{b_sec}' to '{c_sec}'.",
                        description="A configuration change weakened wireless authentication or encryption relative to the approved baseline.",
                        impact="Exposes enterprise sessions or PSKs to downgrade attacks and violates security policy.",
                        poc="Compare baseline and current WLAN authentication/cipher configuration.",
                        remediation=f"Restore '{b_sec}' encryption and enforce change-control configuration locks.",
                        severity_override=Severity.HIGH if _security_strength(c_sec) <= 3 else Severity.MEDIUM,
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                        cwe="CWE-327",
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if bp.get("vlan_id") is not None and cp.get("vlan_id") is not None and bp.get("vlan_id") != cp.get("vlan_id"):
                drift_items.append({"domain": "vlan_mapping", "ssid": ssid, "baseline": bp.get("vlan_id"), "current": cp.get("vlan_id")})
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M29-VLAN-DRIFT",
                        title=f"WLAN-to-VLAN Mapping Drift on '{ssid}' (VLAN {bp.get('vlan_id')} -> {cp.get('vlan_id')})",
                        affected_asset=f"WLAN Profile: {ssid}",
                        affected_component="SSID-to-VLAN Mapping",
                        evidence=f"SSID '{ssid}' VLAN shifted from {bp.get('vlan_id')} to {cp.get('vlan_id')}.",
                        description="Changing SSID-to-VLAN mappings can silently bridge guest/IoT stations onto internal corporate subnets.",
                        impact="Critical segmentation breach risk if untrusted SSID mapped onto trusted VLAN.",
                        poc="Compare VLAN IDs per SSID across baseline and current controller snapshots.",
                        remediation=f"Verify change ticket or restore authorized VLAN {bp.get('vlan_id')} for '{ssid}'.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                        cwe="CWE-284",
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        # 2. Administrative & Firmware Drift
        base_mgmt = dict(resolved_base.get("management_config", {}))
        cur_mgmt = dict(ctrl.get("management_config", {}))
        admin_changes: list[str] = []
        for k, b_val in base_mgmt.items():
            if k in cur_mgmt and cur_mgmt[k] != b_val:
                admin_changes.append(f"{k}: {b_val} -> {cur_mgmt[k]}")
        if admin_changes:
            drift_items.append({"domain": "management_plane", "changes": admin_changes})
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M29-ADMIN-CONFIG-DRIFT",
                    title="Administrative Controller Configuration Drift Detected",
                    affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Management Plane",
                    affected_component="Controller Administrative Policy",
                    evidence=f"Modified management parameters since baseline: {'; '.join(admin_changes)}.",
                    description="Controller administrative, logging, or security parameters diverged from the golden configuration.",
                    impact="May re-enable insecure protocols (HTTP/Telnet/SNMPv2) or weaken control-plane defenses.",
                    poc="Diff management_config keys against golden baseline.",
                    remediation="Review unauthorized admin edits via TACACS+/syslog audit trail and restore approved hardening baseline.",
                    severity_override=Severity.MEDIUM,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    cwe="CWE-16",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        base_fw = str(resolved_base.get("firmware_version", "") or "")
        cur_fw = str(ctrl.get("firmware_version", "") or "")
        if base_fw and cur_fw and base_fw != cur_fw:
            drift_items.append({"domain": "firmware_version", "baseline": base_fw, "current": cur_fw})
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M29-FIRMWARE-DRIFT",
                    title=f"Wireless Controller Firmware Changed Since Baseline ({base_fw} -> {cur_fw})",
                    affected_asset=f"{ctrl.get('controller_vendor', 'WLC')} Firmware",
                    affected_component="Controller Firmware Image",
                    evidence=f"Firmware shifted from baseline '{base_fw}' to '{cur_fw}'.",
                    description="Unrecorded firmware upgrades or rollbacks change CVE exposure and security feature defaults.",
                    impact="Potential re-introduction of patched vulnerabilities or broken baseline compliance.",
                    poc="Compare running firmware version against CMDB/golden baseline.",
                    remediation="Verify approved firmware change record and re-run M09 CVE baseline audit.",
                    severity_override=Severity.INFORMATIONAL,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    cwe="CWE-1104",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # 3. AP Radio Security / Channel Drift across BSSIDs
        base_aps = {str(a.get("bssid", "")).upper(): a for a in resolved_base.get("access_points", []) if a.get("bssid")}
        for ap in aps:
            ba = base_aps.get(ap.bssid.upper())
            if not ba:
                continue
            b_ap_sec = str(ba.get("security_mode", ""))
            if b_ap_sec and _security_strength(ap.security_mode) < _security_strength(b_ap_sec):
                drift_items.append({"domain": "ap_downgrade", "bssid": ap.bssid, "baseline": b_ap_sec, "current": ap.security_mode})
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M29-AP-SECURITY-DOWNGRADE",
                        title=f"AP Radio Encryption Downgraded Since Baseline on '{ap.ssid}' ({ap.bssid})",
                        affected_asset=f"{ap.ssid} ({ap.bssid})",
                        mac_bssid=ap.bssid,
                        affected_component="AP Radio RSN Configuration",
                        evidence=f"BSSID {ap.bssid} shifted from '{b_ap_sec}' to '{ap.security_mode}'.",
                        description="Live AP advertisement weakened relative to approved historical baseline.",
                        impact="Permits downgraded wireless connections or credential exposure.",
                        poc=f"Compare BSSID {ap.bssid} security against golden baseline.",
                        remediation="Restore approved WPA3/WPA2-Enterprise security policy across AP groups.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                        cwe="CWE-327",
                        detection_method=ap.detection_method,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="config_drift_audit",
            title="M29 Wireless Configuration Drift Detection Telemetry",
            content={"drift_items": drift_items, "findings": len(findings)},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m29_config_drift.json",
        )
        drift_scope = len(base_wlans) + len(base_aps) + (1 if base_mgmt else 0)
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED if drift_scope > 0 else ModuleExecutionStatus.NOT_TESTED,
            assets_discovered=drift_scope,
            assets_in_scope=drift_scope,
            assets_eligible=drift_scope,
            assets_tested=drift_scope,
            assets_assessed_ok=drift_scope,
            coverage_pct=100.0 if drift_scope > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={"drift_items": drift_items},
            summary=f"Compared against baseline configuration: detected {len(drift_items)} drift item(s) and {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "config_drift_assess", details=res.summary)
        return res
