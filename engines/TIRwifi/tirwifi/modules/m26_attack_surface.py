"""M26: Advanced Wireless Attack Surface Assessment (bridges, Wi-Fi Direct, hotspots, portals, IPv4/IPv6 mgmt)."""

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
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    NetworkServiceRecord,
    Severity,
    ValidationStatus,
)
from ..core.oui import is_locally_administered_mac
from .base import BaseWirelessModule

_HOTSPOT_KEYWORDS = ("iphone", "androidap", "pixel", "galaxy", "oneplus", "xiaomi", "redmi", "hotspot", "realme", "oppo", "vivo")
_MGMT_PORTS = {22, 23, 80, 161, 443, 8080, 8443}


class WirelessAttackSurfaceModule(BaseWirelessModule):
    """M26: Correlates wireless RF attack surface with bridge, Wi-Fi Direct, hotspot, portal, and IPv4/IPv6 mgmt exposures."""

    module_id = "M26"
    module_name = "Advanced Wireless Attack Surface Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        network_services: list[NetworkServiceRecord] | None = None,
        captive_portal: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        svcs = list(network_services or (self.storage.list_network_services(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        exposure_map: dict[str, list[str]] = {
            "wifi_direct": [],
            "bridges_mesh": [],
            "mobile_hotspots": [],
            "mgmt_exposed": [],
            "ipv6_surface": [],
        }

        for ap in aps:
            ssid_l = ap.ssid.lower()
            asset = f"{ap.ssid} ({ap.bssid})"

            if ap.is_wifi_direct or ssid_l.startswith("direct-"):
                exposure_map["wifi_direct"].append(asset)
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M26-WIFI-DIRECT",
                        title=f"Wi-Fi Direct / P2P Wireless Surface Active Near Scope ('{ap.ssid}')",
                        affected_asset=asset,
                        mac_bssid=ap.bssid,
                        vendor_model=ap.oui_vendor,
                        affected_component="Wi-Fi Direct / P2P Interface",
                        evidence=f"Observed Wi-Fi Direct advertisement SSID='{ap.ssid}', BSSID={ap.bssid}, Ch={ap.channel}.",
                        description="Wi-Fi Direct P2P links operate outside enterprise AP/NAC enforcement and can create dual-homed bridging.",
                        impact="Potential bypass of corporate NAC and perimeter firewall policies via concurrent STA+P2P interfaces.",
                        poc=f"Inspect Wi-Fi Direct IE / 'DIRECT-*' beacon from {ap.bssid}.",
                        remediation="Disable Wi-Fi Direct via endpoint MDM policy where unnecessary for corporate workflows.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        cwe="CWE-284",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.CONFIRMED if ap.network_role == "corporate" else ValidationStatus.SUSPECTED,
                    )
                )

            if ap.is_bridge_or_mesh or any(k in ssid_l for k in ("bridge", "repeater", "extender", "mesh")):
                exposure_map["bridges_mesh"].append(asset)
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M26-UNAUTHORIZED-BRIDGE",
                        title=f"Potential Wireless Bridge / Repeater Surface Observed ('{ap.ssid}')",
                        affected_asset=asset,
                        mac_bssid=ap.bssid,
                        vendor_model=ap.oui_vendor,
                        affected_component="Wireless Bridge / Mesh Backhaul",
                        evidence=f"Bridge/mesh indicator on SSID='{ap.ssid}', BSSID={ap.bssid}, Sec={ap.security_mode}.",
                        description="Unmanaged wireless bridges or repeaters expand LAN broadcast domains outside controller policies.",
                        impact="Potential extension of internal network segments or weaker bridge encryption.",
                        poc=f"Verify authorization of bridge/mesh BSSID {ap.bssid} against approved WLC inventory.",
                        remediation="Prohibit unauthorized wireless bridges via 802.1X switchport enforcement and WIPS containment.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-284",
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.SUSPECTED,
                    )
                )

            # Never misclassify co-hosted infrastructure MBSSID/guest virtual LAA BSSIDs sharing lower 5 octets as mobile hotspots
            infra_lower5 = {
                a.bssid.upper()[3:]
                for a in aps
                if a.bssid and len(a.bssid) == 17 and not is_locally_administered_mac(a.bssid)
            }
            is_sibling_virtual_bssid = bool(
                ap.bssid and len(ap.bssid) == 17 and ap.bssid.upper()[3:] in infra_lower5
            )
            # Mobile hotspot indicators (proximity observation only — never auto-attributed to employees without bridging/NAC proof)
            if any(k in ssid_l for k in _HOTSPOT_KEYWORDS) or (
                is_locally_administered_mac(ap.bssid)
                and not is_sibling_virtual_bssid
                and ap.network_role == "unknown"
                and (ap.rssi_dbm or -90) >= -65
            ):
                exposure_map["mobile_hotspots"].append(asset)
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M26-MOBILE-HOTSPOT",
                        title=f"Nearby Personal Mobile Hotspot Observed ('{ap.ssid or '<hidden>'}')",
                        affected_asset=asset,
                        mac_bssid=ap.bssid,
                        affected_component="Proximity Personal Hotspot (Uncorroborated)",
                        evidence=f"Proximity SSID='{ap.ssid or '<hidden>'}', BSSID={ap.bssid}, LAA_MAC={is_locally_administered_mac(ap.bssid)}, RSSI={ap.rssi_dbm} dBm.",
                        description="A mobile hotspot signal was detected near the facility. Without corporate LAN bridging, DHCP lease, or endpoint NAC evidence, this cannot be attributed as an employee security weakness.",
                        impact="Potential dual-homing exposure ONLY if corporate endpoints concurrently bridge onto the hotspot.",
                        poc=f"Verify proximity BSSID {ap.bssid} against NAC/endpoint telemetry before attributing to personnel.",
                        remediation="Maintain endpoint concurrent-connection restrictions and always-on VPN; corroborate before internal incident action.",
                        severity_override=Severity.INFORMATIONAL,
                        category=FindingCategory.INFORMATIONAL,
                        finding_classification=FindingClassification.OBSERVED_CONDITION,
                        cwe="CWE-284",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.UNVERIFIED,
                        confidence="Low",
                        limitations="Uncorroborated passive hotspot proximity observation; no evidence of corporate LAN bridging or employee device attachment.",
                    )
                )

        # Management interface, gateway, and IPv4/IPv6 network service exposure correlation
        mgmt_exposed: list[NetworkServiceRecord] = []
        ipv6_exposed: list[NetworkServiceRecord] = []
        for s in svcs:
            if s.port in _MGMT_PORTS or s.device_category in ("gateway", "ap_mgmt", "controller"):
                mgmt_exposed.append(s)
                exposure_map["mgmt_exposed"].append(f"{s.host}:{s.port} ({s.service_name})")
            if ":" in s.host:
                ipv6_exposed.append(s)
                exposure_map["ipv6_surface"].append(f"{s.host}:{s.port}")

        if mgmt_exposed:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M26-MGMT-INTERFACE-EXPOSURE",
                    title=f"Wireless Gateway / AP Management Services Reachable Across {len(mgmt_exposed)} Endpoint(s)",
                    affected_asset=", ".join(sorted({s.host for s in mgmt_exposed})[:4]),
                    ip_address=mgmt_exposed[0].host,
                    affected_component="Wireless Management Plane Services",
                    evidence=f"Observed wireless-accessible management/gateway services: {exposure_map['mgmt_exposed'][:8]}.",
                    description="AP, controller, or wireless gateway administrative services are reachable from client wireless segments.",
                    impact="Exposes administrative authentication portals or cleartext management protocols to associated wireless stations.",
                    poc="Inspect management service reachability from wireless client segment.",
                    remediation="Enforce dedicated out-of-band management VLAN ACLs blocking client-to-mgmt port access.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                    cwe="CWE-284",
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    evidence_level=EvidenceLevel.E3,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        if ipv6_exposed:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M26-IPV6-ATTACK-SURFACE",
                    title=f"Exposed IPv6 Wireless Service Attack Surface ({len(ipv6_exposed)} service(s))",
                    affected_asset=ipv6_exposed[0].host,
                    ip_address=ipv6_exposed[0].host,
                    affected_component="IPv6 Wireless Attack Surface",
                    evidence=f"IPv6 services reachable over wireless plane: {exposure_map['ipv6_surface'][:6]}.",
                    description="IPv6 listeners remain reachable across wireless segments and may evade IPv4-only ACL rules.",
                    impact="Permits IPv6 service access or MITM via IPv6 neighbor discovery / RA.",
                    poc="Audit IPv6 firewall ACL parity and RA Guard across wireless VLANs.",
                    remediation="Enforce symmetric IPv6 firewall policies and enable IPv6 RA Guard on edge switches/WLCs.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    cwe="CWE-284",
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    evidence_level=EvidenceLevel.E3,
                )
            )

        cp = captive_portal or (controller_snapshot or {}).get("captive_portal") or {}
        if cp and (cp.get("http_only") or str(cp.get("url", "")).startswith("http://")):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M26-CAPTIVE-PORTAL-INSECURE",
                    title="Captive Portal Operates Over Cleartext HTTP",
                    affected_asset=str(cp.get("url") or "Captive Portal"),
                    affected_component="Guest Captive Portal Authentication",
                    evidence=f"Captive portal URL='{cp.get('url')}', http_only={cp.get('http_only')}.",
                    description="Guest onboarding credentials, vouchers, and session redirects traverse cleartext HTTP without TLS.",
                    impact="Trivial credential sniffing and session hijacking on guest WLAN.",
                    poc="Observe captive portal redirect scheme over guest wireless network.",
                    remediation="Serve captive portals strictly over HTTPS with trusted PKI certificates.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                    cwe="CWE-319",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="wireless_attack_surface",
            title="M26 Advanced Wireless Attack Surface Exposure Map",
            content={"exposure_map": exposure_map, "aps_evaluated": len(aps), "services_evaluated": len(svcs)},
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m26_attack_surface.json",
        )
        total = len(aps) + len(svcs) + (1 if cp else 0)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.NOT_APPLICABLE if total == 0 else ModuleExecutionStatus.COMPLETED,
            assets_discovered=total,
            assets_in_scope=total,
            assets_eligible=total,
            assets_tested=total,
            assets_assessed_ok=total,
            coverage_pct=100.0 if total else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN] + ([DetectionMethod.CONFIG_INSPECTION] if cp else []),
            findings=findings,
            evidence_items=[ev],
            artifacts={"exposure_map": exposure_map},
            summary=f"Correlated wireless attack surface across {len(aps)} AP(s) and {len(svcs)} service(s); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "attack_surface_assess", details=result.summary)
        return result
