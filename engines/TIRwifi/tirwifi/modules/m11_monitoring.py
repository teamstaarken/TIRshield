"""M11: Wireless Network Monitoring & Anomaly Detection (event correlation, PMF context & alert suppression)."""

from __future__ import annotations

import time
import uuid
from collections import Counter
from typing import Any

from ..core.models import (
    AccessPointRecord,
    AlertRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingClassification,
    ModuleExecutionResult,
    PMFStatus,
    Severity,
    ValidationStatus,
)
from ..core.oui import normalize_mac
from .base import BaseWirelessModule


class WirelessMonitoringModule(BaseWirelessModule):
    """M11: Detects baseline drift, correlates deauth bursts with PMF/reason codes, and handles alert suppression."""

    module_id = "M11"
    module_name = "Wireless Network Monitoring & Anomaly Detection"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        current_aps: list[AccessPointRecord],
        baseline_aps: list[AccessPointRecord] | None = None,
        deauth_events: list[dict[str, Any]] | None = None,
        deauth_threshold: int = 10,
        suppress_duplicate_alerts: bool = True,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        prior = list(
            baseline_aps
            if baseline_aps is not None
            else (self.storage.list_access_points(engagement.engagement_id) if self.storage else [])
        )
        prior_by_bssid = {normalize_mac(ap.bssid): ap for ap in prior}
        cur_by_bssid = {normalize_mac(ap.bssid): ap for ap in current_aps}
        existing_alerts = self.storage.list_alerts(engagement.engagement_id) if self.storage else []
        recent_alert_keys = {(a.alert_type, a.mac_bssid) for a in existing_alerts}

        alerts: list[AlertRecord] = []
        findings: list[Finding] = []
        drift_summary: dict[str, Any] = {
            "new_bssids": [],
            "ssid_changes": [],
            "channel_changes": [],
            "encryption_changes": [],
        }

        def _make_alert(
            *,
            alert_type: str,
            severity: Severity,
            classification: str,
            affected_asset: str,
            mac_bssid: str,
            message: str,
        ) -> AlertRecord:
            suppressed = suppress_duplicate_alerts and (alert_type, mac_bssid) in recent_alert_keys
            recent_alert_keys.add((alert_type, mac_bssid))
            return AlertRecord(
                alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                engagement_id=engagement.engagement_id,
                alert_type=alert_type,
                severity=severity,
                classification=classification,  # type: ignore[arg-type]
                affected_asset=affected_asset,
                mac_bssid=mac_bssid,
                site_id=engagement.site_id,
                suppressed=suppressed,
                message=message,
            )

        for ap in current_aps:
            bssid = normalize_mac(ap.bssid)
            old = prior_by_bssid.get(bssid)
            if old is None:
                if prior:
                    drift_summary["new_bssids"].append({"bssid": bssid, "ssid": ap.ssid})
                    alerts.append(
                        _make_alert(
                            alert_type="new_bssid",
                            severity=Severity.MEDIUM if ap.ssid in engagement.corporate_ssids else Severity.INFORMATIONAL,
                            classification="policy_drift",
                            affected_asset=ap.ssid,
                            mac_bssid=bssid,
                            message=f"New BSSID {bssid} appeared broadcasting '{ap.ssid}' (absent from prior baseline).",
                        )
                    )
                continue

            if old.ssid != ap.ssid:
                drift_summary["ssid_changes"].append({"bssid": bssid, "old": old.ssid, "new": ap.ssid})
                alerts.append(
                    _make_alert(
                        alert_type="ssid_change",
                        severity=Severity.MEDIUM,
                        classification="observed_anomaly",
                        affected_asset=bssid,
                        mac_bssid=bssid,
                        message=f"BSSID {bssid} changed SSID '{old.ssid}' -> '{ap.ssid}'.",
                    )
                )

            if old.channel and ap.channel and old.channel != ap.channel:
                drift_summary["channel_changes"].append({"bssid": bssid, "old": old.channel, "new": ap.channel})
                alerts.append(
                    _make_alert(
                        alert_type="channel_change",
                        severity=Severity.LOW,
                        classification="observed_anomaly",
                        affected_asset=ap.ssid,
                        mac_bssid=bssid,
                        message=f"BSSID {bssid} ('{ap.ssid}') shifted channel {old.channel} -> {ap.channel}.",
                    )
                )

            if old.security_mode != ap.security_mode:
                drift_summary["encryption_changes"].append(
                    {"bssid": bssid, "ssid": ap.ssid, "old": old.security_mode, "new": ap.security_mode}
                )
                sev = Severity.HIGH if "Open" in ap.security_mode or "TKIP" in ap.security_mode else Severity.MEDIUM
                alerts.append(
                    _make_alert(
                        alert_type="encryption_change",
                        severity=sev,
                        classification="suspicious",
                        affected_asset=ap.ssid,
                        mac_bssid=bssid,
                        message=f"Security configuration changed on {bssid} ('{ap.ssid}'): {old.security_mode} -> {ap.security_mode}.",
                    )
                )
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M11-ENC-SHIFT",
                        title=f"Unexpected Security Mode Shift on '{ap.ssid}' ({bssid})",
                        affected_asset=f"{ap.ssid} ({bssid})",
                        mac_bssid=bssid,
                        evidence=f"Security shifted from '{old.security_mode}' to '{ap.security_mode}' compared to baseline.",
                        description="Access point security advertisement changed unexpectedly relative to stored baseline.",
                        impact="Encryption downgrade exposes clients to eavesdropping or indicates unauthorized reconfiguration.",
                        poc=f"Compare baseline vs current Beacon RSN parameters for {bssid}.",
                        remediation="Audit controller configuration history and verify AP integrity.",
                        severity_override=sev,
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-757",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.SUSPECTED,
                        finding_classification=FindingClassification.SUSPECTED_WEAKNESS,
                    )
                )

        # TECHNICAL CORRECTION: Deauth threshold breach is NEVER proof of an attack alone!
        # Correlate reason codes, broadcast targets, and PMF status; classify as observed_anomaly (Suspected).
        events = list(deauth_events or [])
        by_bssid = Counter(normalize_mac(str(e.get("bssid", ""))) for e in events if e.get("bssid"))
        for bssid, count in by_bssid.items():
            if count >= deauth_threshold:
                bssid_events = [e for e in events if normalize_mac(str(e.get("bssid", ""))) == bssid]
                broadcast_cnt = sum(1 for e in bssid_events if str(e.get("dst", "")).upper() == "FF:FF:FF:FF:FF:FF")
                ap_obj = cur_by_bssid.get(bssid)
                pmf_disabled = ap_obj is not None and ap_obj.pmf_status == PMFStatus.DISABLED

                alerts.append(
                    _make_alert(
                        alert_type="deauth_burst_anomaly",
                        severity=Severity.MEDIUM,
                        classification="observed_anomaly",
                        affected_asset=bssid,
                        mac_bssid=bssid,
                        message=(
                            f"Observed {count} disconnect frames on BSSID {bssid} (threshold={deauth_threshold}, "
                            f"broadcast={broadcast_cnt}, pmf_disabled={pmf_disabled}). "
                            "Classified as suspicious anomaly requiring WIPS/sequence correlation — not proof of attack."
                        ),
                    )
                )
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M11-DEAUTH-ANOMALY",
                        title=f"Suspicious Deauthentication/Disassociation Frame Burst Observed ({bssid})",
                        affected_asset=f"BSSID {bssid}",
                        mac_bssid=bssid,
                        evidence=(
                            f"Observed {count} deauth/disassoc frames exceeding threshold ({deauth_threshold}); "
                            f"broadcast_frames={broadcast_cnt}, pmf_disabled={pmf_disabled}. "
                            "Note: Frame volume alone is NOT proof of an attack without sequence-number/WIPS corroboration."
                        ),
                        description="Elevated volume of 802.11 disconnect management frames detected. Could reflect band-steering, AP reboot, or unauthenticated deauth spoofing.",
                        impact="Potential client disconnection disruption or forced roaming.",
                        poc=f"Correlate 802.11 Type 0 Subtype 10/12 sequence numbers, reason codes, and PMF state for {bssid}.",
                        remediation="Enable 802.11w PMF (Capable/Required) and correlate with WIPS/controller logs.",
                        severity_override=Severity.MEDIUM if pmf_disabled else Severity.LOW,
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
                        cwe="CWE-345",
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                        evidence_level=EvidenceLevel.E1,
                        validation_status=ValidationStatus.SUSPECTED,
                        finding_classification=FindingClassification.SUSPECTED_WEAKNESS,
                        confidence="Medium",
                        limitations="Threshold-based management-frame counts cannot alone prove spoofed injection without sequence/RSSI anomaly correlation.",
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="monitoring_anomalies",
            title="Wireless Monitoring, Correlation & Baseline Drift Telemetry",
            content={
                "drift": drift_summary,
                "total_deauth_events": len(events),
                "deauth_threshold": deauth_threshold,
                "alerts_count": len(alerts),
                "suppressed_alerts": sum(1 for a in alerts if a.suppressed),
            },
            detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE if events else DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m11_monitoring.json",
        )

        mon_cnt = len(current_aps) if current_aps else len(events)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if mon_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=len(current_aps),
            assets_in_scope=mon_cnt,
            assets_eligible=mon_cnt,
            assets_tested=mon_cnt,
            assets_assessed_ok=mon_cnt,
            coverage_pct=100.0 if mon_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_PACKET_CAPTURE if events else DetectionMethod.PASSIVE_OS_SCAN],
            findings=findings,
            alerts=alerts,
            evidence_items=[ev],
            artifacts={"drift": drift_summary, "deauth_counts": dict(by_bssid)},
            summary=f"Monitored {len(current_aps)} AP(s) and {len(events)} disconnect frame(s); generated {len(alerts)} alert(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "monitor_anomalies", details=result.summary)
        return result
