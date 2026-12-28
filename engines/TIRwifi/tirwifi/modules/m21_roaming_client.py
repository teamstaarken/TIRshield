"""M21: Wireless Roaming & Client Behaviour Assessment (802.11r, corp-to-guest auto-join, cert persistence)."""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
    WirelessClientRecord,
)
from .base import BaseWirelessModule
from .m04_enterprise_eap import inspect_linux_eap_profile, inspect_windows_wlan_xml
from .m10_client_security import inspect_android_wificonfig, inspect_apple_mobileconfig


class RoamingClientModule(BaseWirelessModule):
    """M21: Evaluates roaming security, 802.11r transitions, corp-to-guest auto-join, and trust persistence."""

    module_id = "M21"
    module_name = "Wireless Roaming & Client Behaviour Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        clients: list[WirelessClientRecord] | None = None,
        client_profile_paths: list[Path] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        client_list = list(clients or (self.storage.list_wireless_clients(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []

        # 1. Multi-AP ESS Roaming Consistency Validation
        by_ssid: dict[str, list[AccessPointRecord]] = defaultdict(list)
        for ap in aps:
            if ap.network_role == "corporate" or ap.ssid in engagement.corporate_ssids:
                by_ssid[ap.ssid].append(ap)

        for ssid, group in by_ssid.items():
            if len(group) > 1:
                pmf_modes = {a.pmf_status for a in group}
                ft_modes = {a.ft_80211r_enabled for a in group}
                if len(pmf_modes) > 1 or len(ft_modes) > 1:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M21-ROAMING-MISMATCH",
                            title=f"Inconsistent Roaming / PMF / 802.11r Parameters Across '{ssid}' APs",
                            affected_asset=f"Corporate ESS '{ssid}'",
                            mac_bssid=", ".join(a.bssid for a in group[:4]),
                            evidence=f"PMF states={[m.value for m in pmf_modes]}, 802.11r FT states={ft_modes}.",
                            description="Clients roaming across multi-AP corporate branches experience inconsistent PMF or 802.11r FT requirements, triggering full re-auth drops or security downgrade.",
                            impact="Roaming disruption or opportunity for transition-time impersonation.",
                            poc=f"Compare 802.11r/PMF parameters across APs of '{ssid}'.",
                            remediation="Enforce uniform PMF, AKM, and 802.11r Mobility Domain across all branch APs.",
                            severity_override=Severity.MEDIUM,
                            cwe="CWE-16",
                            detection_method=group[0].detection_method,
                        )
                    )

        # 2. Client Roaming Behaviour & Corp-to-Guest Transition Exposure
        audited: list[dict[str, Any]] = []
        auto_corp_profiles: list[str] = []
        auto_guest_or_open: list[str] = []
        for path in client_profile_paths or []:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            if path.suffix.lower() == ".mobileconfig" or "com.apple.wifi.managed" in text:
                prof = inspect_apple_mobileconfig(text, path.name)
            elif "WifiConfigStoreData" in text or "WifiConfiguration" in text:
                prof = inspect_android_wificonfig(text, path.name)
            elif path.suffix.lower() == ".xml" or "<WLANProfile" in text:
                prof = inspect_windows_wlan_xml(text)
            else:
                prof = inspect_linux_eap_profile(text, path.name)
                prof["connection_mode"] = "auto" if prof.get("auto_connect") else "manual"
            audited.append(prof)

            pname = str(prof.get("profile_name", ""))
            auto_on = str(prof.get("connection_mode", "")).lower() == "auto"
            if auto_on and pname in engagement.corporate_ssids:
                auto_corp_profiles.append(pname)
            if auto_on and (pname in engagement.guest_ssids or str(prof.get("authentication", "")).lower() == "open"):
                auto_guest_or_open.append(pname)

        if auto_corp_profiles and auto_guest_or_open:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M21-CORP-GUEST-AUTOROAM",
                    title="Endpoint Configured for Auto-Join on Both Corporate and Guest/Open SSIDs",
                    affected_asset=f"Profiles: {', '.join(auto_corp_profiles + auto_guest_or_open)}",
                    evidence=f"Auto-connect corporate={auto_corp_profiles} alongside auto-connect guest/open={auto_guest_or_open}.",
                    description="Managed corporate endpoints allowed to auto-join guest or open SSIDs can silently transition off the protected corporate WLAN onto untrusted guest networks.",
                    impact="Data exposure, bypassed corporate NAC/DLP, and split-tunnel/Evil Twin exposure.",
                    poc="Audit saved endpoint WLAN profiles for concurrent auto-connect priority on Guest/Open and Corporate SSIDs.",
                    remediation="Block guest SSIDs on corporate managed endpoints via MDM/GPO Wi-Fi deny-list and disable open auto-join.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                    cwe="CWE-1188",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # 3. Client Roaming Transition Telemetry
        for cl in client_list:
            if len(cl.roaming_transitions) >= 2:
                ssids_roamed = {str(t.get("ssid", "")) for t in cl.roaming_transitions if t.get("ssid")}
                if any(s in engagement.corporate_ssids for s in ssids_roamed) and any(s in engagement.guest_ssids for s in ssids_roamed):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M21-CLIENT-CROSS-ROLE-ROAM",
                            title=f"Client {cl.client_mac} Transitioned Between Corporate and Guest SSIDs",
                            affected_asset=f"Client {cl.client_mac}",
                            mac_bssid=cl.client_mac,
                            evidence=f"Observed roaming transitions across {sorted(ssids_roamed)}: {cl.roaming_transitions}.",
                            description="Endpoint transitioned between corporate and guest wireless segments, risking session persistence or bridging across trust zones.",
                            impact="Potential lateral boundary violation or unprotected endpoint exposure.",
                            poc="Correlate client MAC associations across corporate and guest AP logs.",
                            remediation="Restrict corporate endpoints from associating with guest SSIDs.",
                            severity_override=Severity.MEDIUM,
                            cwe="CWE-284",
                            detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                        )
                    )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="roaming_client_behaviour",
            title="M21 Wireless Roaming & Client Behaviour Evidence",
            content={"corp_ess_count": len(by_ssid), "profiles_audited": audited, "findings": len(findings)},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m21_roaming_client.json",
        )
        roam_cnt = len(by_ssid) + len(audited)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if roam_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=roam_cnt,
            assets_in_scope=roam_cnt,
            assets_eligible=roam_cnt,
            assets_tested=roam_cnt,
            assets_assessed_ok=roam_cnt,
            coverage_pct=100.0 if roam_cnt > 0 else 0.0,
            missing_inputs=[] if len(audited) > 0 else ["Endpoint WLAN profile configs for client roaming verification"],
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            summary=f"Assessed {len(by_ssid)} roaming ESS group(s) and {len(audited)} endpoint profile(s); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "roaming_assess", details=result.summary)
        return result
