"""M16: Advanced 802.11 Protocol Security Assessment (802.11w/r/k/v/be, MLO, beacon manipulation, downgrades)."""

from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from ..core.models import (
    AccessPointRecord,
    Band,
    CapabilityStatus,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    PMFStatus,
    Severity,
    ValidationStatus,
)
from .base import BaseWirelessModule


class AdvancedProtocolModule(BaseWirelessModule):
    """M16: Evaluates 802.11w/r/k/v, Wi-Fi 6E/7 MLO, beacon anomalies, and protocol downgrade risks."""

    module_id = "M16"
    module_name = "Advanced 802.11 Protocol Security Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        beacon_anomalies: list[dict[str, Any]] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        has_monitor_capture: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        target_ssids = set(engagement.authorized_ssids + engagement.corporate_ssids + engagement.guest_ssids + engagement.authorized_targets)

        # 1. Beacon / Probe Manipulation Indicators (from PCAP parser)
        for anom in beacon_anomalies or []:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M16-BEACON-MANIPULATION",
                    title=f"Beacon Frame Channel/IE Anomaly Detected on '{anom.get('ssid')}' ({anom.get('bssid')})",
                    affected_asset=f"{anom.get('ssid')} ({anom.get('bssid')})",
                    mac_bssid=str(anom.get("bssid", "")),
                    evidence=f"Anomaly={anom.get('type')}: DS Parameter Channel={anom.get('ds_channel')}, Radiotap Channel={anom.get('radiotap_channel')}.",
                    description="Discrepancy between advertised 802.11 DS Parameter channel IE and observed RF center frequency can indicate rogue frame injection or AP misconfiguration.",
                    impact="Facilitates channel-based client confusion or rogue beacon spoofing.",
                    poc=f"Compare Radiotap Channel frequency against Beacon Tag 3 DS Parameter Set for {anom.get('bssid')}.",
                    remediation="Investigate RF source with WIPS and verify AP driver/beacon configuration.",
                    severity_override=Severity.MEDIUM,
                    cwe="CWE-345",
                    detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    validation_status=ValidationStatus.SUSPECTED,
                    evidence_level=EvidenceLevel.E1,
                )
            )

        by_ssid: dict[str, list[AccessPointRecord]] = defaultdict(list)
        for ap in aps:
            if "*" in target_ssids or not target_ssids or ap.ssid in target_ssids:
                by_ssid[ap.ssid].append(ap)

        for ssid, group in by_ssid.items():
            # 2. 802.11r Fast BSS Transition consistency & security check
            ft_states = {ap.ft_80211r_enabled for ap in group}
            if len(group) > 1 and len(ft_states) > 1:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M16-FT-INCONSISTENT",
                        title=f"Inconsistent 802.11r Fast BSS Transition Configuration Across '{ssid}' APs",
                        affected_asset=f"SSID: {ssid}",
                        mac_bssid=", ".join(a.bssid for a in group[:4]),
                        evidence=f"802.11r FT enabled on {[a.bssid for a in group if a.ft_80211r_enabled]} vs disabled on {[a.bssid for a in group if not a.ft_80211r_enabled]}.",
                        description="Mixed 802.11r FT advertisements across an ESSID can trigger client roaming failures or security fallback.",
                        impact="Degraded roaming security and potential downgrade during BSS transitions.",
                        poc=f"Compare Mobility Domain IE (Tag 54) and FT AKMs across '{ssid}' BSSIDs.",
                        remediation="Standardize 802.11r Mobility Domain and FT-SAE / FT-802.1X settings across all controller APs.",
                        severity_override=Severity.LOW,
                        cwe="CWE-16",
                        detection_method=group[0].detection_method,
                    )
                )

            for ap in group:
                asset = f"{ap.ssid} ({ap.bssid})"
                if ap.ft_80211r_enabled and "FT-PSK" in ap.akm_suites and ap.pmf_status == PMFStatus.DISABLED:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M16-FT-PSK-NO-PMF",
                            title=f"802.11r FT-PSK Operating Without 802.11w PMF on '{ap.ssid}'",
                            affected_asset=asset,
                            vendor_model=ap.oui_vendor,
                            mac_bssid=ap.bssid,
                            evidence=f"AKMs={ap.akm_suites}, FT-802.11r=True, PMF={ap.pmf_status.value}.",
                            description="802.11r Fast BSS Transition with PSK and disabled PMF increases susceptibility to roaming key reinstallation and spoofed transition attacks.",
                            impact="Weakened fast-roaming authentication integrity.",
                            poc=f"Inspect RSN AKM and Mobility Domain IEs on {ap.bssid}.",
                            remediation="Enable 802.11w PMF and migrate to FT-SAE or FT-802.1X.",
                            cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                            cwe="CWE-323",
                            detection_method=ap.detection_method,
                        )
                    )

                # 3. 802.11k Neighbor Report & 802.11v BTM without PMF
                if ap.bss_transition_80211v and ap.pmf_status == PMFStatus.DISABLED:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M16-80211V-NO-PMF",
                            title=f"802.11v BSS Transition Management Enabled Without PMF on '{ap.ssid}'",
                            affected_asset=asset,
                            vendor_model=ap.oui_vendor,
                            mac_bssid=ap.bssid,
                            evidence=f"Extended Capabilities bit 19 (802.11v BTM) active while PMF={ap.pmf_status.value}.",
                            description="802.11v BTM steering frames are unprotected Action frames unless 802.11w PMF is enabled.",
                            impact="Spoofed BTM Request frames may coerce clients to roam away from legitimate APs.",
                            poc=f"Inspect Tag 127 Extended Capabilities and RSN PMF flags on {ap.bssid}.",
                            remediation="Enable 802.11w PMF (Capable/Required) whenever 802.11v BTM is enabled.",
                            severity_override=Severity.LOW,
                            cwe="CWE-345",
                            detection_method=ap.detection_method,
                        )
                    )

                if ap.neighbor_report_80211k and ap.network_role == "guest" and "OPEN" in ap.security_mode.upper():
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M16-80211K-INFO-EXPOSURE",
                            title=f"802.11k Neighbor Report Active on Unencrypted Guest Network '{ap.ssid}'",
                            affected_asset=asset,
                            mac_bssid=ap.bssid,
                            evidence="Tag 70 RM Enabled Capabilities advertised on Open guest WLAN.",
                            description="802.11k exposes neighbor AP BSSID/channel topology to unauthenticated guest stations.",
                            impact="Minor RF infrastructure reconnaissance aid.",
                            poc=f"Inspect Beacon Tag 70 on {ap.bssid}.",
                            remediation="Evaluate disabling unnecessary 802.11k disclosures on untrusted open guest profiles.",
                            severity_override=Severity.INFORMATIONAL,
                            cwe="CWE-200",
                            detection_method=ap.detection_method,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )

                # 4. Wi-Fi 7 (802.11be) & MLO Security Assessment
                if (ap.mlo_80211be_enabled or "802.11be" in ap.wifi_standard) and (
                    ap.pmf_status != PMFStatus.REQUIRED or ("WPA3" not in ap.security_mode.upper() and "SAE" not in ap.security_mode.upper() and "OWE" not in ap.security_mode.upper())
                ):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M16-WIFI7-MLO-SECURITY",
                            title=f"Wi-Fi 7 / MLO Profile '{ap.ssid}' Missing Mandatory WPA3 & PMF Required",
                            affected_asset=asset,
                            vendor_model=ap.oui_vendor,
                            mac_bssid=ap.bssid,
                            evidence=f"Standard={ap.wifi_standard}, MLO={ap.mlo_80211be_enabled}, Security={ap.security_mode}, PMF={ap.pmf_status.value}.",
                            description="Wi-Fi 7 (802.11be) Multi-Link Operation relies on MLD-level WPA3/SAE/Enterprise key hierarchy and mandatory PMF.",
                            impact="Non-compliant Wi-Fi 7 security posture risking link-level downgrade across MLO links.",
                            poc=f"Verify EHT/MLO (Ext Tags 107/108) and RSN AKM/PMF policies on {ap.bssid}.",
                            remediation="Enforce WPA3-SAE/Enterprise (or OWE) with PMF Required across all MLO-affiliated links.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                            cwe="CWE-327",
                            detection_method=ap.detection_method,
                        )
                    )

            # 5. Cross-band 2.4/5 vs 6 GHz protocol downgrade risk
            has_6g = any(a.band == Band.BAND_6GHZ for a in group)
            has_legacy_band = any(a.band in (Band.BAND_2_4GHZ, Band.BAND_5GHZ) and "WPA3" not in a.security_mode.upper() for a in group)
            if has_6g and has_legacy_band:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M16-CROSSBAND-DOWNGRADE",
                        title=f"6 GHz ESS '{ssid}' Allows Non-WPA3 Downgrade on 2.4/5 GHz Sibling Radios",
                        affected_asset=f"ESSID: {ssid}",
                        mac_bssid=", ".join(a.bssid for a in group),
                        evidence=f"6 GHz radio enforces WPA3 while sibling 2.4/5 GHz radios advertise {[a.security_mode for a in group if a.band != Band.BAND_6GHZ]}.",
                        description="Multi-band clients roaming from 6 GHz to 2.4/5 GHz on the same SSID can be downgraded to WPA2-PSK/legacy security.",
                        impact="Bypasses 6 GHz WPA3 protections via cross-band downgrade.",
                        poc=f"Compare RSN AKMs across 2.4/5/6 GHz BSSIDs of '{ssid}'.",
                        remediation="Enforce uniform WPA3-only across 2.4/5/6 GHz or separate legacy SSIDs onto isolated IoT/legacy VLANs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-757",
                        detection_method=group[0].detection_method,
                    )
                )

        # 6. AirSnitch Multi-BSSID Co-Location & Shared GTK Architecture Assessment
        by_radio_prefix: dict[str, list[AccessPointRecord]] = defaultdict(list)
        for ap in aps:
            prefix = ap.bssid.upper()[:14]  # First 5 MAC octets typically map virtual BSSIDs on same physical AP radio
            if len(prefix) == 14:
                by_radio_prefix[prefix].append(ap)

        ctrl_cfg = (controller_snapshot or {}).get("management_config", {})
        pvlan_hardened = bool(ctrl_cfg.get("pvlan_enforced") and ctrl_cfg.get("per_client_gtk_enabled"))

        for prefix, vaps in sorted(by_radio_prefix.items()):
            roles = {a.network_role for a in vaps}
            ssids = sorted({a.ssid for a in vaps})
            has_untrusted = ("guest" in roles) or ("iot" in roles) or any("OPEN" in a.security_mode.upper() for a in vaps)
            has_corp = ("corporate" in roles) or any(a.ssid in engagement.corporate_ssids for a in vaps)
            if len(vaps) >= 2 and has_untrusted and has_corp and not pvlan_hardened:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M16-AIRSNITCH-COHOSTED-MBSSID",
                        title=f"AirSnitch Co-Hosted Multi-BSSID Surface Sharing Physical AP Prefix ({prefix}:xx)",
                        affected_asset=f"Physical AP Radio {prefix}:xx ({', '.join(ssids[:4])})",
                        mac_bssid=", ".join(a.bssid for a in vaps[:4]),
                        evidence=(
                            f"Physical AP BSSID prefix {prefix}:xx hosts both corporate ({[a.ssid for a in vaps if a.network_role == 'corporate' or a.ssid in engagement.corporate_ssids]}) "
                            f"and guest/IoT/open SSIDs ({[a.ssid for a in vaps if a.network_role in ('guest', 'iot') or 'OPEN' in a.security_mode.upper()]}) "
                            "without verified per-client GTK and PVLAN enforcement."
                        ),
                        description=(
                            "AirSnitch research shows that co-hosting guest/IoT and corporate BSSIDs on shared physical AP hardware can leak or cross bridges "
                            "when AP switching tables or client isolation rules fail to maintain strict multi-BSSID MAC and VLAN boundaries."
                        ),
                        impact="Increases cross-BSSID port-stealing or unauthorized L2/L3 lateral reachability from guest/IoT BSS to corporate BSS.",
                        poc=f"Verify strict VLAN pooling, DAI, IP Source Guard, and bridge table separation across all BSSIDs under prefix {prefix}:xx.",
                        remediation="Isolate guest/IoT BSSIDs onto separate VLANs with switch-enforced PVLANs/ACLs, enable anti-spoofing/DAI, or separate physical radios.",
                        severity_override=Severity.MEDIUM,
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:C/C:L/I:H/A:N",
                        cwe="CWE-284",
                        mitre_attack=["T1557"],
                        detection_method=vaps[0].detection_method,
                        validation_status=ValidationStatus.POTENTIALLY_AFFECTED,
                        confidence="Medium",
                        limitations="Co-hosted BSSIDs are safe only when strict L2/L3 VLAN separation, DAI, and per-client GTK isolation are verified downstream.",
                    )
                )

        # Shared GTK check against WLAN isolation profiles
        for prof in (controller_snapshot or {}).get("wlan_profiles", []):
            if isinstance(prof, dict) and prof.get("client_isolation_enabled") and prof.get("per_client_gtk_enabled") is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M16-AIRSNITCH-SHARED-GTK",
                        title=f"Client Isolation Relies on Shared BSSID GTK on WLAN Profile '{prof.get('ssid', 'WLAN')}'",
                        affected_asset=f"WLAN Profile: {prof.get('ssid', 'WLAN')}",
                        evidence=f"client_isolation_enabled=True with per_client_gtk_enabled=False on profile '{prof.get('ssid')}'.",
                        description=(
                            "When AP client isolation blocks unicast peer frames without unique per-client Group Temporal Keys (GTK), "
                            "authenticated stations share the BSSID GTK and can craft broadcast-encapsulated frames targeting peers (Hole-196 / AirSnitch)."
                        ),
                        impact="Permits authenticated guests or compromised devices to bypass AP client isolation via shared broadcast keys.",
                        poc="Audit WLAN profile GTK isolation / Passpoint DGAF settings.",
                        remediation="Enable per-client unique GTK / group key randomization where supported and backstop with PVLAN + L3 firewalling.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:N",
                        cwe="CWE-323",
                        mitre_attack=["T1557"],
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="advanced_80211_protocol_audit",
            title="M16 Advanced 802.11 Protocol Security Evidence",
            content={"ssids_evaluated": len(by_ssid), "beacon_anomalies": beacon_anomalies or [], "findings": len(findings)},
            detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE if has_monitor_capture else DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m16_protocol_security.json",
        )
        cap_stat = CapabilityStatus.SUPPORTED if has_monitor_capture else CapabilityStatus.PARTIAL
        lims = [] if has_monitor_capture else ["Full 802.11r/k/v/be IE and beacon manipulation inspection requires monitor-mode PCAP capture."]
        if not aps:
            mod_stat = ModuleExecutionStatus.NOT_APPLICABLE
            exec_reason = "No in-scope access points available for protocol analysis."
        elif not has_monitor_capture:
            mod_stat = ModuleExecutionStatus.PARTIAL
            exec_reason = f"OS scan IEs inspected across {len(by_ssid)} SSID(s); raw beacon/FT/EAPOL monitor capture unavailable."
        else:
            mod_stat = ModuleExecutionStatus.COMPLETED
            exec_reason = f"Full 802.11 protocol & capture IE evaluation across {len(by_ssid)} SSID(s)."

        proto_cnt = len(aps)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=mod_stat,
            assets_discovered=proto_cnt,
            assets_in_scope=proto_cnt,
            assets_eligible=proto_cnt,
            assets_tested=proto_cnt,
            assets_assessed_ok=proto_cnt,
            coverage_pct=100.0 if proto_cnt > 0 else 0.0,
            missing_inputs=lims,
            execution_reason=exec_reason,
            detection_tiers_used=[DetectionMethod.PASSIVE_PACKET_CAPTURE if has_monitor_capture else DetectionMethod.PASSIVE_OS_SCAN],
            capability_status=cap_stat,
            limitations=lims,
            findings=findings,
            evidence_items=[ev],
            summary=f"Evaluated 802.11w/r/k/v/be/MLO protocol security across {len(by_ssid)} SSID(s); generated {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "protocol_assess", details=result.summary)
        return result
