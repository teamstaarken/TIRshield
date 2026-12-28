"""M42: Wireless Configuration Drift Detection (SSIDs, encryption, unauthorized APs, VLANs, auth, firmware & mgmt)."""

from __future__ import annotations

import time
from typing import Any

from ..core.lifecycle import FindingLifecycleEngine
from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
    ValidationStatus,
)
from .base import BaseWirelessModule
from .m29_config_drift import ConfigurationDriftModule


class WirelessConfigDriftModule(BaseWirelessModule):
    """M42: Full multi-attribute wireless baseline vs current state drift detector."""

    module_id = "M42"
    module_name = "Wireless Configuration Drift Detection"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
        baseline_engagement_id: str | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        ctrl = dict(controller_snapshot or {})
        base = dict(baseline_snapshot or {})
        if not base and self.storage is not None and baseline_engagement_id:
            rec = self.storage.get_latest_config_baseline(baseline_engagement_id)
            if rec:
                base = dict(rec["snapshot"])

        if not base:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                engagement_id=engagement.engagement_id,
                status=ModuleExecutionStatus.NOT_TESTED,
                assets_discovered=len(aps),
                assets_in_scope=max(1, len(aps)),
                assets_eligible=0,
                assets_tested=0,
                assets_skipped=max(1, len(aps)),
                coverage_pct=0.0,
                missing_inputs=["Approved golden wireless configuration baseline snapshot"],
                execution_reason="No baseline snapshot supplied to detect configuration drift.",
                summary="Configuration drift detection not tested (no golden baseline snapshot supplied).",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )

        m29 = ConfigurationDriftModule(self.storage, self.compliance).run(
            engagement,
            access_points=aps,
            controller_snapshot=ctrl,
            baseline_snapshot=base,
            baseline_engagement_id=baseline_engagement_id,
        )
        findings: list[Finding] = list(m29.findings)
        drift_summary: list[dict[str, Any]] = list(m29.artifacts.get("drift_items", []))

        # Check added/removed SSIDs, unauthorized AP additions, VLAN & firmware changes
        base_wlans = {str(w.get("ssid", "")): w for w in base.get("wlan_profiles", []) if isinstance(w, dict) and w.get("ssid")}
        cur_wlans = {str(w.get("ssid", "")): w for w in ctrl.get("wlan_profiles", []) if isinstance(w, dict) and w.get("ssid")}
        if base_wlans and cur_wlans:
            added_ssids = sorted(set(cur_wlans) - set(base_wlans))
            removed_ssids = sorted(set(base_wlans) - set(cur_wlans))
            if added_ssids or removed_ssids:
                drift_summary.append({"type": "ssid_inventory_drift", "added": added_ssids, "removed": removed_ssids})
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M42-DRIFT-SSID-INVENTORY",
                        title="Wireless SSID Inventory Drifted From Approved Baseline",
                        affected_asset=str(ctrl.get("controller_product", "WLAN Profiles")),
                        evidence=f"Added SSIDs={added_ssids}, Removed SSIDs={removed_ssids}.",
                        description="WLAN profile list changed relative to baseline (unauthorized SSID addition or service removal).",
                        impact="Potential shadow wireless network exposure or unintended outage.",
                        poc="Diff current WLAN SSID list against golden baseline.",
                        remediation="Confirm change ticket authorization or remove unapproved SSID profiles.",
                        severity_override=Severity.MEDIUM if added_ssids else Severity.LOW,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        finding_classification=FindingClassification.CONFIGURATION_GAP,
                        cwe="CWE-284",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )
            for s in sorted(set(base_wlans) & set(cur_wlans)):
                b_vlan = base_wlans[s].get("vlan_id")
                c_vlan = cur_wlans[s].get("vlan_id")
                if b_vlan is not None and c_vlan is not None and str(b_vlan) != str(c_vlan):
                    drift_summary.append({"type": "vlan_drift", "ssid": s, "baseline_vlan": b_vlan, "current_vlan": c_vlan})
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M42-DRIFT-VLAN-CHANGE",
                            title=f"VLAN Assignment Changed on SSID '{s}' (Baseline VLAN {b_vlan} -> Current {c_vlan})",
                            affected_asset=f"SSID: {s}",
                            evidence=f"Baseline VLAN={b_vlan}, Current VLAN={c_vlan}.",
                            description="SSID VLAN mapping drifted from approved segmentation architecture.",
                            impact="Risk of placing wireless clients on wrong trust/VLAN segment.",
                            poc="Compare WLAN interface/VLAN mapping in WLC config.",
                            remediation="Restore approved VLAN assignment or update segmentation baseline.",
                            severity_override=Severity.MEDIUM,
                            category=FindingCategory.SECURITY_MISCONFIGURATION,
                            finding_classification=FindingClassification.CONFIGURATION_GAP,
                            cwe="CWE-284",
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                            evidence_level=EvidenceLevel.E2,
                        )
                    )

        # Unauthorized AP additions relative to baseline APs
        base_bssids = {str(a.get("bssid", "")).upper() for a in base.get("access_points", []) if isinstance(a, dict) and a.get("bssid")}
        approved_bssids = {a.bssid.upper() for a in engagement.approved_aps if a.bssid}
        allowed_set = base_bssids | approved_bssids
        if allowed_set:
            new_unapproved_corp = [
                a for a in aps
                if a.bssid.upper() not in allowed_set
                and (a.network_role == "corporate" or a.ssid in engagement.corporate_ssids)
            ]
            if new_unapproved_corp:
                b_list = [a.bssid for a in new_unapproved_corp]
                drift_summary.append({"type": "unauthorized_ap_addition", "bssids": b_list})
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M42-DRIFT-UNAUTHORIZED-AP",
                        title=f"Unlisted Corporate-Named AP Additions Detected Since Baseline ({len(b_list)} BSSID(s))",
                        affected_asset=", ".join(b_list[:5]),
                        mac_bssid=b_list[0],
                        evidence=f"New corporate-named BSSIDs absent from baseline/approved list: {b_list}.",
                        description="New AP radios broadcasting protected corporate SSIDs appeared relative to baseline.",
                        impact="Potential unauthorized AP deployment or unrecorded hardware replacement.",
                        poc="Cross-check new BSSIDs against WLC asset CMDB & switchport MAC tables.",
                        remediation="Approve authorized replacements in CMDB/WLC or contain rogue APs.",
                        severity_override=Severity.MEDIUM,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        finding_classification=FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET,
                        cwe="CWE-290",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        validation_status=ValidationStatus.SUSPECTED,
                    )
                )

        # Firmware drift check
        b_fw = str(base.get("firmware_version", ""))
        c_fw = str(ctrl.get("firmware_version", ""))
        if b_fw and c_fw and b_fw != c_fw:
            drift_summary.append({"type": "firmware_change", "baseline": b_fw, "current": c_fw})
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M42-DRIFT-FIRMWARE-CHANGE",
                    title=f"Controller Firmware Version Changed ({b_fw} -> {c_fw})",
                    affected_asset=str(ctrl.get("controller_product", "Wireless Controller")),
                    evidence=f"Baseline firmware='{b_fw}', Current firmware='{c_fw}'.",
                    description="Controller firmware version diverged from approved baseline.",
                    impact="Requires CVE re-verification and change-control audit.",
                    poc="Compare `show version` / API version field against baseline.",
                    remediation="Confirm approved maintenance record and update CVE baseline.",
                    severity_override=Severity.LOW,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    finding_classification=FindingClassification.CONFIGURATION_GAP,
                    cwe="CWE-16",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        deduped = FindingLifecycleEngine.deduplicate_and_assign_ids(findings)
        for f in deduped:
            f.module_id = self.module_id

        scope_cnt = max(1, m29.assets_in_scope + len(added_ssids if base_wlans and cur_wlans else []) + (1 if b_fw or c_fw else 0))
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="comprehensive_config_drift",
            title="M42 Full Wireless Configuration Drift Detection Telemetry",
            content={"drift_items": drift_summary, "findings_count": len(deduped)},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m42_config_drift.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED,
            assets_discovered=scope_cnt,
            assets_in_scope=scope_cnt,
            assets_eligible=scope_cnt,
            assets_tested=scope_cnt,
            assets_assessed_ok=scope_cnt,
            coverage_pct=100.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=deduped,
            evidence_items=[ev],
            artifacts={"drift_items": drift_summary},
            summary=f"Evaluated full baseline drift across SSIDs/APs/VLANs/auth/firmware/mgmt: {len(drift_summary)} drift item(s), {len(deduped)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "wireless_drift_detect", details=res.summary)
        return res
