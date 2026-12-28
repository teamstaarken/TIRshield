"""M01: Wireless Network Discovery & Enumeration (2.4/5/6 GHz, 802.11a-be, MLO, Wi-Fi Direct, Bridges)."""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..core.models import (
    AccessPointRecord,
    CapabilityStatus,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
    WirelessClientRecord,
    WirelessNetworkSummary,
)
from ..core.oui import OUIEntrezRegistry
from ..hardware.capabilities import validate_channel_regulation
from ..hardware.wifi_adapter import WiFiCollector
from .base import BaseWirelessModule


class WirelessDiscoveryModule(BaseWirelessModule):
    """M01: Discovers nearby Wi-Fi networks, builds SSID/BSSID inventory, and detects 802.11be/MLO/Direct/bridges."""

    module_id = "M01"
    module_name = "Wireless Network Discovery & Enumeration"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        capture_path: Path | None = None,
        interfaces: list[str] | None = None,
        live_scan: bool = True,
        preloaded_aps: list[AccessPointRecord] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        collector = WiFiCollector(OUIEntrezRegistry())
        aps: list[AccessPointRecord] = []
        clients: list[WirelessClientRecord] = []
        tiers: list[DetectionMethod] = []
        limitations: list[str] = []
        artifacts: dict[str, Any] = {}
        hw_source = "OS WLAN Scan"

        if preloaded_aps:
            aps.extend(preloaded_aps)
            tiers.append(DetectionMethod.PASSIVE_OS_SCAN)
            hw_source = "Preloaded Telemetry"

        if capture_path is not None:
            cap = collector.load_capture(capture_path)
            aps.extend(cap.access_points)
            clients.extend(cap.clients)
            tiers.append(DetectionMethod.PASSIVE_PACKET_CAPTURE)
            hw_source = f"Packet Capture ({Path(capture_path).name})"
            artifacts["capture_stats"] = {
                "total_frames": cap.total_frames,
                "management_frames": cap.management_frames,
                "data_frames": cap.data_frames,
                "deauth_events_count": len(cap.deauth_events),
                "eapol_events_count": len(cap.eapol_events),
                "beacon_anomalies_count": len(cap.beacon_anomalies),
            }
            artifacts["deauth_events"] = cap.deauth_events
            artifacts["eapol_events"] = cap.eapol_events
            artifacts["beacon_anomalies"] = cap.beacon_anomalies
            artifacts["eapol_handshake_indicators"] = cap.eapol_handshake_indicators
            artifacts["network_services"] = cap.network_services

        if live_scan and not preloaded_aps and capture_path is None:
            live_aps = collector.collect_live_os(interfaces=interfaces)
            aps.extend(live_aps)
            if live_aps:
                tiers.append(DetectionMethod.PASSIVE_OS_SCAN)
            limitations.append("Standard OS scan cannot observe raw 802.11 management frames, probe requests, or hidden SSID resolutions.")

        dedup_aps: dict[tuple[str, str], AccessPointRecord] = {}
        for ap in aps:
            ap.engagement_id = engagement.engagement_id
            ap.site_id = engagement.site_id
            if ap.ssid.startswith("DIRECT-"):
                ap.is_wifi_direct = True
            if "MESH" in ap.ssid.upper() or "EXT" in ap.ssid.upper() or "REPEATER" in ap.ssid.upper():
                ap.is_bridge_or_mesh = True
            if ap.ssid in engagement.corporate_ssids:
                ap.network_role = "corporate"
            elif ap.ssid in engagement.guest_ssids:
                ap.network_role = "guest"
            dedup_aps[(ap.bssid.upper(), ap.ssid)] = ap
        final_aps = list(dedup_aps.values())

        by_ssid: dict[str, list[AccessPointRecord]] = defaultdict(list)
        for ap in final_aps:
            by_ssid[ap.ssid].append(ap)

        networks: list[WirelessNetworkSummary] = []
        findings: list[Finding] = []

        for ssid, group in sorted(by_ssid.items()):
            bands = sorted({ap.band.value for ap in group})
            secs = sorted({ap.security_mode for ap in group})
            role = group[0].network_role
            net = WirelessNetworkSummary(
                engagement_id=engagement.engagement_id,
                ssid=ssid,
                is_hidden=any(ap.is_hidden for ap in group),
                bssid_count=len(group),
                bssids=[ap.bssid for ap in group],
                bands=bands,
                security_modes=secs,
                network_role=role,
                duplicate_ssid_detected=len(group) > 1,
                mixed_security_across_radios=len(secs) > 1,
            )
            networks.append(net)

            if len(secs) > 1 and role in ("corporate", "guest"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M01-MIXED-SEC",
                        title=f"Inconsistent Security Configuration Across Radios for SSID '{ssid}'",
                        affected_asset=f"SSID: {ssid}",
                        mac_bssid=", ".join(net.bssids[:4]),
                        evidence=f"Observed security modes across BSSIDs for '{ssid}': {', '.join(secs)} across bands {', '.join(bands)}.",
                        description="Sibling BSSIDs broadcasting the same SSID advertise mismatched security/authentication modes across bands or APs.",
                        impact="Clients may roam or downgrade onto weaker radios (e.g., 2.4 GHz WPA2-PSK instead of 5/6 GHz WPA3).",
                        poc=f"Inspect beacon/probe responses across BSSIDs {', '.join(net.bssids)}.",
                        remediation="Standardize identical authentication, cipher, and PMF policies across all 2.4/5/6 GHz profiles of the SSID.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-757",
                        detection_method=group[0].detection_method,
                        evidence_level=EvidenceLevel.E1,
                        hardware_or_source_used=hw_source,
                    )
                )

        for ap in final_aps:
            ok, msg = validate_channel_regulation(ap.band.value, ap.channel, engagement.regulatory_region)
            if not ok:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M01-REG-CHAN",
                        title=f"Non-Compliant Spectrum Channel Detected ({engagement.regulatory_region}): Channel {ap.channel}",
                        affected_asset=f"{ap.ssid} ({ap.bssid})",
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"AP observed on {ap.band.value} channel {ap.channel} ({ap.frequency_mhz} MHz). {msg}",
                        description=f"Wireless radio channel violates {engagement.regulatory_region} license-exempt spectrum allocation.",
                        impact="Regulatory non-compliance under local telecom/WPC rules and potential radar/DFS interference.",
                        poc=f"Passive beacon/scan channel observation on BSSID {ap.bssid} ({ap.frequency_mhz} MHz).",
                        remediation=f"Configure AP country code to {engagement.regulatory_region} and restrict channel plan to authorized channels.",
                        severity_override=Severity.LOW,
                        cwe="CWE-16",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.CONFIRMED,
                        hardware_or_source_used=hw_source,
                    )
                )

            if ap.is_wifi_direct and (ap.rssi_dbm is not None and ap.rssi_dbm >= -62):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M01-WIFI-DIRECT",
                        title=f"High-Proximity Wi-Fi Direct (P2P) Transmitter Observed: '{ap.ssid}'",
                        affected_asset=f"{ap.ssid} ({ap.bssid})",
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"Wi-Fi Direct peer transmitter '{ap.ssid}' observed at RSSI {ap.rssi_dbm} dBm on Ch {ap.channel}.",
                        description="Active Wi-Fi Direct interfaces on corporate endpoints can establish unauthorized point-to-point links bypassing wired NAC.",
                        impact="Potential data exfiltration or lateral bypass of perimeter wireless controls.",
                        poc=f"Observe DIRECT- SSID / Wi-Fi P2P Vendor IE on BSSID {ap.bssid}.",
                        remediation="Disable Wi-Fi Direct / Hosted Network via MDM/GPO on managed corporate endpoints.",
                        severity_override=Severity.LOW,
                        cwe="CWE-284",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.SUSPECTED,
                        hardware_or_source_used=hw_source,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="wifi_discovery_inventory",
            title="Wireless Discovery Inventory Snapshot",
            content={"networks": [n.model_dump(mode="json") for n in networks], "access_points": [a.model_dump(mode="json") for a in final_aps]},
            detection_method=tiers[0] if tiers else DetectionMethod.PASSIVE_OS_SCAN,
            evidence_source=hw_source,
            filename_hint="m01_discovery.json",
        )

        disc_cnt = len(final_aps)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if (disc_cnt > 0 and capture_path) else ("PARTIAL" if disc_cnt > 0 else "NOT_APPLICABLE"),
            assets_discovered=disc_cnt,
            assets_in_scope=disc_cnt,
            assets_eligible=disc_cnt,
            assets_tested=disc_cnt,
            assets_assessed_ok=disc_cnt,
            coverage_pct=100.0 if disc_cnt > 0 else 0.0,
            missing_inputs=[] if capture_path else ["Raw 802.11 monitor-mode PCAP capture"],
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value) if tiers else [DetectionMethod.PASSIVE_OS_SCAN],
            capability_status=CapabilityStatus.SUPPORTED if capture_path else CapabilityStatus.PARTIAL,
            hardware_or_source_used=hw_source,
            limitations=limitations,
            access_points=final_aps,
            wireless_networks=networks,
            wireless_clients=clients,
            findings=findings,
            evidence_items=[ev],
            artifacts=artifacts,
            summary=f"Discovered {len(final_aps)} AP radio(s) across {len(networks)} SSID(s) and {len(clients)} client(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "wifi_discover", details=result.summary)
        return result
