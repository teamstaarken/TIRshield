"""M02: Rogue Access Point Detection (corroboration-based confidence scoring; no OUI-only false positives)."""

from __future__ import annotations

import time
import uuid
from typing import Any

from ..core.models import (
    AccessPointRecord,
    AlertRecord,
    ApprovedAPEntry,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    RogueClassification,
    Severity,
    ValidationStatus,
)
from ..core.oui import normalize_mac
from .base import BaseWirelessModule


class RogueAPDetectionModule(BaseWirelessModule):
    """M02: Multi-source Rogue AP assessment requiring wired/controller/NAC corroboration before confirmation."""

    module_id = "M02"
    module_name = "Rogue Access Point Detection"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        dhcp_nac_corroborated_bssids: list[str] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))

        approved_list: list[ApprovedAPEntry] = list(engagement.approved_aps)
        controller_rogues: set[str] = set()
        if controller_snapshot:
            approved_list.extend(controller_snapshot.get("managed_aps", []))
            for r in controller_snapshot.get("controller_rogue_detections", []):
                mac = normalize_mac(str(r.get("bssid") or r.get("mac") or ""))
                if mac:
                    controller_rogues.add(mac)

        nac_corroborated = {normalize_mac(m) for m in (dhcp_nac_corroborated_bssids or []) if m.strip()}
        approved_by_bssid = {normalize_mac(a.bssid): a for a in approved_list if a.bssid}
        approved_ssids = {a.ssid for a in approved_list if a.ssid} | set(engagement.corporate_ssids) | set(engagement.guest_ssids)
        approved_vendors = {a.vendor.lower() for a in approved_list if a.vendor}

        findings: list[Finding] = []
        alerts: list[AlertRecord] = []

        for ap in aps:
            bssid = normalize_mac(ap.bssid)
            baseline = approved_by_bssid.get(bssid)
            ap.dhcp_nac_corroborated = ap.dhcp_nac_corroborated or (bssid in nac_corroborated)
            ap.controller_confirmed = ap.controller_confirmed or (bssid in controller_rogues)

            # Case 1: Confirmed Rogue ONLY with strong corroboration (controller rogue/wired match, LAN switchport, or DHCP/NAC match)
            corroboration_sources: list[str] = []
            if ap.controller_confirmed:
                corroboration_sources.append("authorized wireless controller rogue/wired-AP telemetry")
            if ap.lan_confirmed:
                corroboration_sources.append("wired LAN switchport/ARP correlation")
            if ap.dhcp_nac_corroborated:
                corroboration_sources.append("DHCP/NAC wired-attachment telemetry")

            if corroboration_sources:
                ap.rogue_classification = RogueClassification.CONFIRMED_ROGUE
                ap.rogue_confidence = 0.96 if len(corroboration_sources) >= 2 else 0.90
                ap.rogue_reason = (
                    f"Confirmed rogue via independent corroboration ({'; '.join(corroboration_sources)}). "
                    f"Confidence={int(ap.rogue_confidence * 100)}%."
                )
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M02-ROGUE-CONFIRMED",
                        title=f"Confirmed Rogue Access Point Corroborated: '{ap.ssid}' ({bssid})",
                        affected_asset=f"{ap.ssid} ({bssid})",
                        vendor_model=ap.oui_vendor,
                        mac_bssid=bssid,
                        evidence=f"BSSID {bssid} (Vendor: {ap.oui_vendor}, Ch: {ap.channel}, Security: {ap.security_mode}) — {ap.rogue_reason}",
                        description="An unauthorized wireless access point was corroborated across RF discovery and wired/controller/NAC telemetry.",
                        impact="Bypasses enterprise NAC/firewall controls, exposes internal LAN to unauthorized RF access, and enables interception.",
                        poc=f"Cross-correlate BSSID {bssid} against authorized WLC rogue table and switchport/DHCP/NAC records.",
                        remediation="Physically locate and disconnect the unauthorized AP switchport, enforce 802.1X switchport NAC, and activate WIPS containment.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                        cwe="CWE-284",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.CONFIRMED,
                        evidence_level=EvidenceLevel.E5,
                        hardware_or_source_used="RF Discovery + Controller/Wired/NAC Telemetry",
                    )
                )
                alerts.append(
                    AlertRecord(
                        alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                        engagement_id=engagement.engagement_id,
                        alert_type="confirmed_rogue_ap",
                        severity=Severity.CRITICAL,
                        classification="confirmed_rogue",
                        affected_asset=ap.ssid,
                        mac_bssid=bssid,
                        site_id=engagement.site_id,
                        message=ap.rogue_reason,
                        evidence=f"Vendor={ap.oui_vendor}, Ch={ap.channel}",
                    )
                )
                continue

            # Case 2: Approved BSSID -> check for unexpected configuration drift
            if baseline is not None:
                drift: list[str] = []
                if baseline.ssid and ap.ssid != baseline.ssid:
                    drift.append(f"SSID mismatch (expected '{baseline.ssid}', observed '{ap.ssid}')")
                if baseline.expected_security and baseline.expected_security.lower() not in ap.security_mode.lower():
                    drift.append(f"Security drift (expected '{baseline.expected_security}', observed '{ap.security_mode}')")
                if baseline.expected_channel and ap.channel != baseline.expected_channel:
                    drift.append(f"Channel shift (expected {baseline.expected_channel}, observed {ap.channel})")
                if drift:
                    ap.rogue_classification = RogueClassification.SUSPICIOUS
                    ap.rogue_confidence = 0.68
                    ap.rogue_reason = f"Baseline configuration drift: {'; '.join(drift)}."
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M02-BASELINE-DRIFT",
                            title=f"Unexpected Configuration Drift on Approved AP {bssid}",
                            affected_asset=f"{ap.ssid} ({bssid})",
                            vendor_model=ap.oui_vendor,
                            mac_bssid=bssid,
                            evidence=ap.rogue_reason,
                            description="An approved AP BSSID exhibits unexpected SSID, security mode, or channel changes relative to baseline.",
                            impact="May indicate unauthorized AP reconfiguration, BSSID spoofing, or controller drift.",
                            poc=f"Compare live observation for {bssid} with approved AP baseline entry.",
                            remediation="Verify AP configuration on the wireless controller and restore the approved profile.",
                            cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                            cwe="CWE-16",
                            detection_method=ap.detection_method,
                            validation_status=ValidationStatus.SUSPECTED,
                            evidence_level=EvidenceLevel.E1,
                            limitations="RF observation alone cannot confirm whether drift resulted from benign RRM/admin change or spoofing.",
                        )
                    )
                else:
                    ap.rogue_classification = RogueClassification.APPROVED
                    ap.rogue_confidence = 0.95
                    ap.rogue_reason = "Matches approved BSSID baseline."
                continue

            # Case 3: Unlisted BSSID / OUI mismatch broadcasting corporate/guest SSID
            # TECHNICAL CORRECTION: OUI & SSID mismatch alone is NEVER proof of Confirmed Rogue! Always SUSPICIOUS until wired/controller corroborated.
            if ap.ssid in approved_ssids and ap.ssid != "<hidden>":
                vendor_mismatch = bool(approved_vendors) and not any(
                    v in ap.oui_vendor.lower() or ap.oui_vendor.lower() in v for v in approved_vendors
                )
                ap.rogue_classification = RogueClassification.SUSPICIOUS
                ap.rogue_confidence = 0.72 if (ap.is_consumer_grade or vendor_mismatch) else 0.58
                ap.rogue_reason = (
                    f"Unlisted BSSID {bssid} ({ap.oui_vendor}) broadcasting protected SSID '{ap.ssid}' "
                    f"(VendorMismatch={vendor_mismatch}, ConsumerOUI={ap.is_consumer_grade}). "
                    "Classified as SUSPICIOUS because SSID/OUI mismatch alone does not prove wired LAN attachment without switch/controller/NAC corroboration."
                )
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M02-SUSPICIOUS-CORP-SSID",
                        title=f"Suspected Unauthorized Wireless Asset: Unlisted BSSID Broadcasting Protected SSID '{ap.ssid}' ({bssid})",
                        affected_asset=f"{ap.ssid} ({bssid})",
                        vendor_model=ap.oui_vendor,
                        mac_bssid=bssid,
                        evidence=ap.rogue_reason + f" Ch={ap.channel}, Security={ap.security_mode}.",
                        description="An unlisted BSSID broadcasts an organization SSID. Per strict evidence standards, this is a suspected unauthorized wireless asset (not confirmed rogue or vulnerability) pending controller, switch CAM/ARP, or NAC corroboration.",
                        impact="Potential unauthorized AP, unrecorded legitimate infrastructure BSSID, or wireless impersonation if confirmed out-of-policy.",
                        poc=f"Verify BSSID {bssid} against WLC managed-AP list, switch CAM/ARP tables, and NAC records.",
                        remediation="Verify AP ownership in WLC/CMDB; if unauthorized, locate via RSSI triangulation and disconnect switchport.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                        severity_override=Severity.MEDIUM,
                        cwe="CWE-290",
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        finding_classification=FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET,
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.SUSPECTED,
                        evidence_level=EvidenceLevel.E1,
                        limitations="Classified as Suspected Unauthorized Wireless Asset (not Confirmed Rogue or Security Vulnerability) because wired-LAN or controller corroboration was not observed.",
                    )
                )
                alerts.append(
                    AlertRecord(
                        alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                        engagement_id=engagement.engagement_id,
                        alert_type="suspicious_ssid_bssid",
                        severity=Severity.MEDIUM,
                        classification="suspicious",
                        affected_asset=ap.ssid,
                        mac_bssid=bssid,
                        site_id=engagement.site_id,
                        message=ap.rogue_reason,
                    )
                )
                continue

            # Case 4: Strong consumer hotspot in proximity (suspicious, requires physical/NAC verification)
            strong_signal = (ap.rssi_dbm is not None and ap.rssi_dbm >= -62) or (ap.signal_percent is not None and ap.signal_percent >= 75)
            suspicious_name = any(tok in ap.ssid.lower() for tok in ("corp", "internal", "admin", "exam", "office", "test", "printer"))
            if ap.is_consumer_grade and (strong_signal or suspicious_name):
                ap.rogue_classification = RogueClassification.SUSPICIOUS
                ap.rogue_confidence = 0.55
                ap.rogue_reason = (
                    f"Consumer/hotspot device ({ap.oui_vendor}) observed at RSSI={ap.rssi_dbm or ap.signal_percent}; "
                    "classified as Suspicious pending physical/NAC verification."
                )
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M02-SUSPICIOUS-HOTSPOT",
                        title=f"Suspicious Consumer AP / Hotspot In Proximity: '{ap.ssid}' ({bssid})",
                        affected_asset=f"{ap.ssid} ({bssid})",
                        vendor_model=ap.oui_vendor,
                        mac_bssid=bssid,
                        evidence=ap.rogue_reason,
                        description="A consumer-grade router or hotspot was observed near the target facility without wired LAN evidence.",
                        impact="Potential unauthorized personal hotspot or rogue bridge if plugged into internal Ethernet.",
                        poc=f"Verify physically around RSSI {ap.rssi_dbm} dBm and check NAC/switch ARP tables for MAC {bssid}.",
                        remediation="Conduct physical sweep within facility perimeter and enforce 802.1X wired NAC.",
                        severity_override=Severity.LOW,
                        cwe="CWE-284",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.SUSPECTED,
                        evidence_level=EvidenceLevel.E1,
                        limitations="Proximity RF signal alone does not establish wired corporate LAN attachment.",
                    )
                )
            else:
                ap.rogue_classification = RogueClassification.NEIGHBOR_UNKNOWN
                ap.rogue_confidence = 0.20
                ap.rogue_reason = "External/neighbor AP with no corporate SSID overlap or wired LAN corroboration."

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="rogue_ap_classification",
            title="Corroborated Rogue AP Assessment Summary",
            content={
                "confirmed_rogue": [{"bssid": a.bssid, "confidence": a.rogue_confidence, "reason": a.rogue_reason} for a in aps if a.rogue_classification == RogueClassification.CONFIRMED_ROGUE],
                "suspicious": [{"bssid": a.bssid, "confidence": a.rogue_confidence, "reason": a.rogue_reason} for a in aps if a.rogue_classification == RogueClassification.SUSPICIOUS],
                "approved": [a.bssid for a in aps if a.rogue_classification == RogueClassification.APPROVED],
                "neighbor_unknown": [a.bssid for a in aps if a.rogue_classification == RogueClassification.NEIGHBOR_UNKNOWN],
            },
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            evidence_level=EvidenceLevel.E5 if any(a.rogue_classification == RogueClassification.CONFIRMED_ROGUE for a in aps) else EvidenceLevel.E1,
            filename_hint="m02_rogue_ap.json",
        )

        ap_cnt = len(aps)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if ap_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=ap_cnt,
            assets_in_scope=ap_cnt,
            assets_eligible=ap_cnt,
            assets_tested=ap_cnt,
            assets_assessed_ok=ap_cnt,
            coverage_pct=100.0 if ap_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            access_points=aps,
            findings=findings,
            alerts=alerts,
            evidence_items=[ev],
            summary=(
                f"Assessed {len(aps)} AP(s): "
                f"{sum(1 for a in aps if a.rogue_classification == RogueClassification.CONFIRMED_ROGUE)} confirmed rogue, "
                f"{sum(1 for a in aps if a.rogue_classification == RogueClassification.SUSPICIOUS)} suspicious, "
                f"{sum(1 for a in aps if a.rogue_classification == RogueClassification.NEIGHBOR_UNKNOWN)} benign neighbor."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "rogue_ap_assess", details=result.summary)
        return result
