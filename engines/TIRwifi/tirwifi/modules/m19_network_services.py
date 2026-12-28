"""M19: Wireless Network Services & Infrastructure Exposure (DHCP, IPv6 RA, mDNS, LLMNR, SSDP, Captive Portal)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    NetworkServiceRecord,
    Severity,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber, inspect_local_host_network_services
from ..hardware.pcap_parser import parse_pcap_capture
from .base import BaseWirelessModule


class NetworkServicesModule(BaseWirelessModule):
    """M19: Evaluates DHCP/DNS/IPv6-RA/ARP/mDNS/LLMNR/SSDP/Captive Portal risks on wireless subnets."""

    module_id = "M19"
    module_name = "Wireless Network Services & Infrastructure Exposure"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        services_capture_path: Path | None = None,
        pcap_path: Path | None = None,
        telemetry: dict[str, Any] | None = None,
        inspect_local_host: bool = False,
        captive_portal_url: str | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        data: dict[str, Any] = dict(telemetry or {})
        if services_capture_path and Path(services_capture_path).exists():
            data = json.loads(Path(services_capture_path).read_text(encoding="utf-8"))
        elif pcap_path and Path(pcap_path).exists():
            cap = parse_pcap_capture(Path(pcap_path))
            if cap.network_services:
                data.update(cap.network_services)

        if inspect_local_host:
            host_obs = inspect_local_host_network_services()
            if host_obs.get("ipv6_ra_observed"):
                data.setdefault("ipv6_ra_observed", True)
            dups = host_obs.get("arp_inspection", {}).get("duplicate_mac_bindings", {})
            if dups:
                data["duplicate_arp_mac_bindings"] = dups

        if captive_portal_url and "captive_portal" not in data:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            data["captive_portal"] = BoundedNetworkProber(guard).check_captive_portal_security(captive_portal_url)

        findings: list[Finding] = []
        services: list[NetworkServiceRecord] = []

        # 1. Rogue / Multiple DHCP Servers
        dhcp_servers = list(data.get("dhcp_servers", []))
        approved_dhcp = set(data.get("approved_dhcp_servers", []))
        for srv in dhcp_servers:
            services.append(
                NetworkServiceRecord(
                    engagement_id=engagement.engagement_id,
                    host=str(srv),
                    port=67,
                    protocol="udp",
                    service_name="DHCPv4",
                    device_category="dhcp",
                )
            )
        rogue_dhcps = [s for s in dhcp_servers if approved_dhcp and s not in approved_dhcp]
        if rogue_dhcps or (len(dhcp_servers) > 1 and not approved_dhcp):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M19-ROGUE-DHCP",
                    title="Unauthorized / Multiple DHCP Servers Detected on Wireless Subnet",
                    affected_asset=f"DHCP Server(s): {', '.join(rogue_dhcps or dhcp_servers)}",
                    ip_address=str((rogue_dhcps or dhcp_servers)[0]),
                    evidence=f"Observed DHCP responders {dhcp_servers}; approved={sorted(approved_dhcp)}.",
                    description="An unauthorized DHCP server can assign malicious default gateways or rogue DNS servers to wireless clients.",
                    impact="Enables traffic interception, DNS poisoning, and captive-portal bypass.",
                    poc="Inspect DHCP Offer packets on wireless VLAN against authorized DHCP server list.",
                    remediation="Enable DHCP Snooping on access switches and wireless controllers.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    evidence_level=EvidenceLevel.E1,
                )
            )

        # 2. IPv6 Router Advertisement (RA) Exposure
        if data.get("rogue_ipv6_ra_observed") or (data.get("ipv6_ra_observed") and data.get("ra_guard_enabled") is False):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M19-IPV6-RA-EXPOSURE",
                    title="Unprotected IPv6 Router Advertisement (RA) Surface on Wireless Segment",
                    affected_asset="Wireless Subnet IPv6",
                    evidence=f"ipv6_ra_observed={data.get('ipv6_ra_observed')}, rogue_ra={data.get('rogue_ipv6_ra_observed')}, ra_guard_enabled={data.get('ra_guard_enabled')}.",
                    description="Without IPv6 RA Guard, rogue stations on shared wireless segments can spoof IPv6 default gateways/RDNSS (MITM6 risk).",
                    impact="Adjacent wireless hosts with dual-stack IPv6 enabled may route traffic via attacker-controlled DNS/gateway.",
                    poc="Monitor ICMPv6 Router Advertisement (Type 134) frames and verify RA Guard policy.",
                    remediation="Enable IPv6 RA Guard on switches/WLCs and disable unused IPv6 on guest VLANs.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    cwe="CWE-290",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                )
            )

        # 3. Broadcast / Multicast Name Resolution & Discovery Exposure (mDNS, LLMNR, NetBIOS, SSDP/UPnP)
        exposed_bcast = []
        for proto_key, port, svc_label in (
            ("llmnr_observed", 5355, "LLMNR"),
            ("netbios_ns_observed", 137, "NetBIOS-NS"),
            ("mdns_observed", 5353, "mDNS"),
            ("ssdp_upnp_observed", 1900, "SSDP/UPnP"),
        ):
            if data.get(proto_key):
                exposed_bcast.append(svc_label)
                services.append(
                    NetworkServiceRecord(
                        engagement_id=engagement.engagement_id,
                        host="224.0.0.x/multicast",
                        port=port,
                        protocol="udp",
                        service_name=svc_label,
                        device_category=svc_label.lower(),
                    )
                )
        if any(x in exposed_bcast for x in ("LLMNR", "NetBIOS-NS")):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M19-LLMNR-NBTNS",
                    title=f"Broadcast Name Resolution ({', '.join(x for x in exposed_bcast if x in ('LLMNR', 'NetBIOS-NS'))}) Exposed on Wireless Network",
                    affected_asset="Wireless Subnet Broadcast Domain",
                    evidence=f"Observed unauthenticated multicast/broadcast queries: {exposed_bcast}.",
                    description="LLMNR and NetBIOS-NS allow adjacent wireless attackers to poison name queries and capture NTLMv2 hashes.",
                    impact="Credential relay or offline NTLMv2 cracking on corporate wireless VLANs.",
                    poc="Observe UDP/5355 (LLMNR) and UDP/137 (NBNS) broadcasts on wireless segment.",
                    remediation="Disable LLMNR and NetBIOS over TCP/IP via GPO and enforce SMB signing + peer isolation.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N",
                    cwe="CWE-290",
                    mitre_attack=["T1557.001"],
                    detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                )
            )

        # 4. Captive Portal Security & Pre-Auth Bypass
        cp = data.get("captive_portal", {})
        if cp:
            issues = []
            if cp.get("http_only"):
                issues.append("portal authentication served over plaintext HTTP")
            if cp.get("dns_tunnel_possible_pre_auth"):
                issues.append("unrestricted external DNS forwarding prior to portal authentication")
            if cp.get("icmp_allowed_pre_auth"):
                issues.append("ICMP egress allowed prior to portal authentication")
            if issues:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M19-CAPTIVE-PORTAL-GAPS",
                        title="Captive Portal Security & Pre-Authentication Isolation Weaknesses",
                        affected_asset=str(cp.get("url", "Guest Captive Portal")),
                        evidence=f"Captive portal checks identified: {'; '.join(issues)}.",
                        description="Insecure captive portal transport or overly permissive pre-auth ACLs expose portal tokens or enable egress tunneling.",
                        impact="Portal credential sniffing or unauthorized unauthenticated internet tunneling.",
                        poc="Test DNS/ICMP egress and TLS enforcement while in unauthenticated captive-portal state.",
                        remediation="Enforce HTTPS (TLS 1.2+) on captive portals and block non-portal DNS/ICMP/UDP egress prior to auth.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-319",
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                        evidence_level=EvidenceLevel.E3,
                    )
                )

        # 5. ARP Spoofing / Missing DAI indicator / Duplicate local ARP MAC bindings
        if data.get("arp_dai_enabled") is False or data.get("duplicate_arp_mac_bindings"):
            dups = data.get("duplicate_arp_mac_bindings")
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M19-NO-ARP-PROTECTION",
                    title="Dynamic ARP Inspection Disabled or Duplicate ARP MAC Bindings Observed",
                    affected_asset="Wireless VLAN L2",
                    evidence=f"arp_dai_enabled={data.get('arp_dai_enabled')}, duplicate_arp_mac_bindings={dups}.",
                    description="Lack of ARP spoof mitigation or duplicate IP-to-MAC ARP bindings indicates potential L2 ARP cache poisoning risk if client isolation is absent.",
                    impact="Intra-VLAN lateral traffic interception.",
                    poc="Review WLC/switch ARP protection and client-isolation configuration.",
                    remediation="Enable WLC ARP proxy/DAI and Wireless Client Isolation.",
                    severity_override=Severity.MEDIUM,
                    cwe="CWE-290",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                )
            )

        # 6. Gateway ICMP Redirect / Proxy-ARP Hairpinning (AirSnitch Gateway Bouncing)
        if data.get("gateway_icmp_redirect_enabled") is True or data.get("proxy_arp_enabled") is True:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M19-AIRSNITCH-GATEWAY-HAIRPIN",
                    title="Gateway ICMP Redirects or Proxy-ARP Enabled on Wireless Segment (AirSnitch Bounce Surface)",
                    affected_asset="Wireless Subnet Default Gateway",
                    evidence=(
                        f"gateway_icmp_redirect_enabled={data.get('gateway_icmp_redirect_enabled')}, "
                        f"proxy_arp_enabled={data.get('proxy_arp_enabled')}."
                    ),
                    description=(
                        "Enabling ICMP Redirects or Proxy ARP on wireless guest/IoT gateways permits L3 gateway bouncing "
                        "to undermine AP L2 client isolation (AirSnitch)."
                    ),
                    impact="Facilitates asymmetric or bidirectional intra-VLAN traffic redirection across isolated wireless peers.",
                    poc="Review wireless gateway interface sysctl/router flags (`send_redirects`, `proxy_arp`).",
                    remediation="Disable ICMP redirects and intra-VLAN proxy ARP on all wireless SVI/gateway interfaces.",
                    cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:L/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                )
            )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="network_services_exposure",
            title="M19 Wireless Network Services Telemetry",
            content={"telemetry": data, "services": [s.model_dump(mode="json") for s in services], "findings": len(findings)},
            detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
            filename_hint="m19_network_services.json",
        )
        svc_cnt = max(len(services), 1 if data else 0)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if svc_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=svc_cnt,
            assets_in_scope=svc_cnt,
            assets_eligible=svc_cnt,
            assets_tested=svc_cnt,
            assets_assessed_ok=svc_cnt,
            coverage_pct=100.0 if svc_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_PACKET_CAPTURE],
            network_services=services,
            findings=findings,
            evidence_items=[ev],
            summary=f"Assessed wireless subnet services ({len(services)} service(s) catalogued); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "network_services_assess", details=result.summary)
        return result
