"""M6: Guest-to-Corporate VLAN & Peer Isolation Assessment."""

from __future__ import annotations

import ipaddress
import time
from typing import Any

from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber, get_local_network_context
from .base import BaseWirelessModule

SERVICE_PROBES: dict[int, tuple[str, str]] = {
    22: ("SSH / Management", "internal_server"),
    23: ("Telnet Management", "management"),
    80: ("HTTP Admin / Internal Web", "internal_server"),
    443: ("HTTPS Admin / Internal Web", "internal_server"),
    445: ("SMB File Share", "internal_server"),
    554: ("RTSP CCTV Stream", "cctv_iot"),
    631: ("IPP Network Printer", "printer"),
    3389: ("RDP Server Access", "internal_server"),
    8000: ("CCTV/IoT Web Portal", "cctv_iot"),
    8080: ("HTTP Proxy / Mgmt", "management"),
    9100: ("RAW JetDirect Printer", "printer"),
}


class VLANIsolationModule(BaseWirelessModule):
    """M6: Validates guest-to-corporate VLAN separation, AirSnitch isolation bypass posture, DNS, and peer isolation."""

    module_id = "M06"
    module_name = "Guest-to-Corporate VLAN Isolation Assessment"

    def _evaluate_airsnitch_controls(
        self,
        engagement: EngagementRecord,
        *,
        isolation_policy: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        access_points: list[AccessPointRecord] | None = None,
        peer_open: list[int] | None = None,
        cross_bssid_reachable: list[dict[str, Any]] | None = None,
    ) -> list[Finding]:
        """Evaluate AirSnitch multi-layer isolation bypass vectors (GTK, Gateway Bounce, Port Stealing, Cross-BSSID)."""
        findings: list[Finding] = []
        policy: dict[str, Any] = dict(isolation_policy or {})
        ctrl_cfg = dict((controller_snapshot or {}).get("management_config", {}))
        wlan_profiles = list((controller_snapshot or {}).get("wlan_profiles", []))

        guest_profiles = [
            p for p in wlan_profiles if isinstance(p, dict) and p.get("client_isolation_enabled") is not None
        ]
        if not policy:
            policy = {**ctrl_cfg, **(dict(guest_profiles[0]) if guest_profiles else {})}
        elif ctrl_cfg:
            policy = {**ctrl_cfg, **policy}

        iso_claimed = bool(policy.get("client_isolation_enabled", False))
        shared_bssid_detected = bool(policy.get("multi_bssid_shared_ap", False))
        if not shared_bssid_detected and access_points:
            prefixes: dict[str, set[str]] = {}
            for ap in access_points:
                prefixes.setdefault(ap.bssid.upper()[:14], set()).add(ap.network_role)
            shared_bssid_detected = any(len(roles) > 1 or ("guest" in roles and "corporate" in roles) for roles in prefixes.values())

        # 1. AirSnitch Vector A: Shared Group Temporal Key (GTK / Hole-196 broadcast injection)
        if iso_claimed and policy.get("per_client_gtk_enabled") is False:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-AIRSNITCH-GTK-SHARED",
                    title="AirSnitch Surface: Client Isolation Relies on Shared Group Temporal Key (GTK)",
                    affected_asset=str(policy.get("ssid") or "Guest / Isolated Wireless BSS"),
                    evidence=(
                        f"client_isolation_enabled=True, per_client_gtk_enabled=False, "
                        f"multi_bssid_shared_ap={shared_bssid_detected}."
                    ),
                    description=(
                        "AP client isolation filters direct peer unicast frames while distributing a single shared GTK per BSSID. "
                        "Per AirSnitch (NDSS) and Hole-196 research, an authenticated client can inject GTK-encrypted broadcast/multicast traffic toward peers."
                    ),
                    impact="One-way or chained bidirectional packet injection against isolated wireless clients.",
                    poc="Inspect controller/AP client-isolation profile and Passpoint/per-client GTK randomization settings.",
                    remediation="Enable per-client unique GTK randomization / DGAF isolation where supported, and backstop with PVLAN + Zero Trust TLS.",
                    cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N",
                    cwe="CWE-323",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # 2. AirSnitch Vector B: L2-Only Isolation / Layer-3 Gateway Bouncing
        bounce_vulnerable = bool(policy.get("l2_isolation_only")) or (
            iso_claimed and policy.get("l3_gateway_bounce_blocked") is False
        ) or bool(policy.get("gateway_icmp_redirect_enabled")) or bool(policy.get("gateway_bounce_observed"))
        if bounce_vulnerable:
            ev_lvl = EvidenceLevel.E3 if policy.get("gateway_bounce_observed") else EvidenceLevel.E2
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-AIRSNITCH-GATEWAY-BOUNCE",
                    title="AirSnitch Surface: L2-Only AP Isolation Vulnerable to Layer-3 Gateway Bouncing",
                    affected_asset=str(policy.get("ssid") or "Wireless Gateway / L3 VLAN"),
                    evidence=(
                        f"client_isolation_enabled={iso_claimed}, l2_isolation_only={policy.get('l2_isolation_only')}, "
                        f"l3_gateway_bounce_blocked={policy.get('l3_gateway_bounce_blocked')}, "
                        f"gateway_icmp_redirect_enabled={policy.get('gateway_icmp_redirect_enabled')}, "
                        f"gateway_bounce_observed={bool(policy.get('gateway_bounce_observed'))}."
                    ),
                    description=(
                        "Access point client isolation blocks direct Layer-2 peer traffic without preventing Layer-3 gateway hairpin routing, "
                        "ICMP redirects, or proxy ARP forwarding back into the same wireless subnet (AirSnitch Gateway Bouncing)."
                    ),
                    impact="Allows an associated wireless client to bypass L2 isolation via the default gateway for peer traffic interception/routing manipulation.",
                    poc="Verify router/WLC L3 hairpinning, proxy ARP, ICMP redirects, and intra-VLAN firewall drop rules across test clients.",
                    remediation="Enforce L3 intra-subnet firewall block rules, disable gateway ICMP redirects and proxy ARP on wireless VLANs, and deploy Private VLANs (PVLAN).",
                    cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION if ev_lvl == EvidenceLevel.E3 else DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=ev_lvl,
                )
            )

        # 3. AirSnitch Vector C: Switching-Layer Port Stealing / Weak MAC-IP Binding
        port_steal_gap = (
            policy.get("arp_dai_enabled") is False
            or policy.get("ip_source_guard_enabled") is False
            or policy.get("mac_anti_spoofing") is False
        )
        if port_steal_gap and (iso_claimed or shared_bssid_detected):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-AIRSNITCH-PORT-STEALING-SURFACE",
                    title="AirSnitch Surface: Unprotected L2 MAC/Switching Binding Exposes Port-Stealing Risk",
                    affected_asset=str(policy.get("ssid") or "AP/Switch L2 Forwarding Plane"),
                    evidence=(
                        f"arp_dai_enabled={policy.get('arp_dai_enabled')}, "
                        f"ip_source_guard_enabled={policy.get('ip_source_guard_enabled')}, "
                        f"mac_anti_spoofing={policy.get('mac_anti_spoofing')}, multi_bssid_shared_ap={shared_bssid_detected}."
                    ),
                    description=(
                        "Without Dynamic ARP Inspection (DAI), IP Source Guard, and AP/switch anti-MAC-spoofing controls, "
                        "wireless clients can desynchronize bridge forwarding tables (AirSnitch Port Stealing) to hijack peer traffic."
                    ),
                    impact="Enables downlink traffic hijacking and full bidirectional MitM across client-isolated or multi-BSSID infrastructure.",
                    poc="Review controller/switch DAI, DHCP Snooping, IP Source Guard, and strict BSSID-to-VLAN MAC binding policies.",
                    remediation="Enable DHCP Snooping, Dynamic ARP Inspection (DAI), IP Source Guard, and AP/WLC strict MAC anti-spoofing across all wireless VLANs.",
                    cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-290",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # 4. Falsified Claim & Cross-BSSID Confirmed Bypass (E3)
        if peer_open and iso_claimed:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-AIRSNITCH-ISOLATION-BYPASSED",
                    title="Confirmed Bypass: Client Isolation Enabled Yet Peer Wireless Host Reachable",
                    affected_asset="Isolated Wireless Peer Segment",
                    evidence=f"Policy specifies client_isolation_enabled=True, yet authorized probe reached peer port(s) {peer_open}.",
                    description="Bounded authenticated probing confirmed that peer-to-peer wireless traffic reaches a sibling client despite client isolation being enabled.",
                    impact="Direct AirSnitch-class failure of AP client isolation guarantees.",
                    poc=f"Attempt authorized TCP connect between isolated wireless test clients on ports {peer_open}.",
                    remediation="Do not rely on AP isolation toggle alone; enforce hard PVLAN, L3 ACLs, per-client GTK, and switch DAI/IPSG.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1557"],
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    evidence_level=EvidenceLevel.E3,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        if cross_bssid_reachable:
            hosts_s = ", ".join(f"{r['host']}:{r['port']}" for r in cross_bssid_reachable[:6])
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-AIRSNITCH-CROSS-BSSID-LEAK",
                    title="Confirmed Cross-BSSID Segmentation Bypass Across Co-Hosted Wireless Networks",
                    affected_asset=f"Cross-BSSID Target(s): {hosts_s}",
                    ip_address=str(cross_bssid_reachable[0]["host"]),
                    evidence=f"From guest/test wireless interface, probes reached hosts in sibling BSSID VLAN(s): {hosts_s}.",
                    description="Traffic crosses segmentation boundaries between distinct virtual BSSIDs hosted on shared wireless infrastructure.",
                    impact="Guest or IoT wireless stations can communicate with protected corporate/IoT BSSID segments.",
                    poc=f"Test reachability from guest SSID toward authorized target {hosts_s} assigned to corporate BSSID VLAN.",
                    remediation="Segregate BSSIDs onto distinct 802.1Q VLANs with default-deny inter-VLAN firewall rules and isolated VRFs.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1557", "T1021"],
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    evidence_level=EvidenceLevel.E3,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        return findings

    def audit_airsnitch_posture(
        self,
        engagement: EngagementRecord,
        *,
        isolation_policy: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        access_points: list[AccessPointRecord] | None = None,
        peer_guest_ip: str | None = None,
        cross_bssid_targets: list[str] | None = None,
        active_confirmed: bool = False,
        prober_override: BoundedNetworkProber | None = None,
    ) -> ModuleExecutionResult:
        """Dedicated passive/config (+ optional gated active) AirSnitch isolation-bypass audit."""
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        peer_open: list[int] = []
        cross_reach: list[dict[str, Any]] = []
        tiers: list[DetectionMethod] = [DetectionMethod.CONFIG_INSPECTION]

        if peer_guest_ip or cross_bssid_targets:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            prober = prober_override or BoundedNetworkProber(guard)
            tiers.append(DetectionMethod.AUTHENTICATED_CONNECTION)
            if peer_guest_ip:
                for pp in (22, 80, 443, 445, 3389, 8080):
                    if prober.probe_tcp_port(peer_guest_ip, pp).get("reachable"):
                        peer_open.append(pp)
            for tgt in cross_bssid_targets or []:
                h, _, p_s = tgt.partition(":")
                p_num = int(p_s) if p_s.isdigit() else 443
                if prober.probe_tcp_port(h, p_num).get("reachable"):
                    cross_reach.append({"host": h, "port": p_num})

        findings = self._evaluate_airsnitch_controls(
            engagement,
            isolation_policy=isolation_policy,
            controller_snapshot=controller_snapshot,
            access_points=aps,
            peer_open=peer_open,
            cross_bssid_reachable=cross_reach,
        )
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="airsnitch_isolation_audit",
            title="AirSnitch Multi-Layer Client Isolation Audit",
            content={
                "isolation_policy": isolation_policy or {},
                "peer_open_ports": peer_open,
                "cross_bssid_reachable": cross_reach,
                "findings_count": len(findings),
            },
            detection_method=tiers[-1],
            evidence_level=EvidenceLevel.E3 if len(tiers) > 1 else EvidenceLevel.E2,
            filename_hint="m06_airsnitch_audit.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            detection_tiers_used=tiers,
            findings=findings,
            evidence_items=[ev],
            summary=f"AirSnitch multi-layer isolation audit completed; raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "airsnitch_audit", details=res.summary)
        return res

    def run(
        self,
        engagement: EngagementRecord,
        *,
        target_hosts: list[str] | None = None,
        ports: list[int] | None = None,
        gateway_ip: str | None = None,
        internal_dns_names: list[str] | None = None,
        peer_guest_ip: str | None = None,
        cross_bssid_targets: list[str] | None = None,
        isolation_policy: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        access_points: list[AccessPointRecord] | None = None,
        active_confirmed: bool = False,
        prober_override: BoundedNetworkProber | None = None,
        local_context_override: dict[str, Any] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        guard = SafetyGuard(engagement)
        guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
        guard.assert_within_testing_window()
        guard.assert_test_permitted("vlan_isolation")

        prober = prober_override or BoundedNetworkProber(guard)
        local_ctx = local_context_override if local_context_override is not None else get_local_network_context()

        raw_targets = list(target_hosts or engagement.corporate_test_targets or engagement.authorized_cidrs)
        expanded_hosts: list[str] = []
        for t in raw_targets:
            t = t.strip()
            if not t:
                continue
            if "/" in t:
                try:
                    net = ipaddress.ip_network(t, strict=False)
                    for idx, ip in enumerate(net.hosts()):
                        if idx >= 16:  # Bounded expansion to prevent noisy sweeps
                            break
                        expanded_hosts.append(str(ip))
                except ValueError:
                    pass
            else:
                expanded_hosts.append(t)

        def _is_loopback_target(host_spec: str) -> bool:
            clean = host_spec.strip()
            if ":" in clean and clean.count(":") == 1 and clean.rsplit(":", 1)[1].isdigit():
                clean = clean.rsplit(":", 1)[0]
            clean = clean.strip("[]")
            if clean.lower() == "localhost":
                return True
            try:
                return ipaddress.ip_address(clean).is_loopback
            except ValueError:
                return False

        all_candidate_targets = list(expanded_hosts)
        if gateway_ip:
            all_candidate_targets.append(gateway_ip)
        if peer_guest_ip:
            all_candidate_targets.append(peer_guest_ip)
        has_non_loopback_targets = any(not _is_loopback_target(t) for t in all_candidate_targets)

        connected_ssid = str(local_ctx.get("connected_ssid") or "").strip()
        corp_set = {s.strip().lower() for s in engagement.corporate_ssids if s.strip()}
        guest_set = {s.strip().lower() for s in engagement.guest_ssids if s.strip()}
        on_corporate_ssid = bool(
            connected_ssid
            and connected_ssid.lower() in corp_set
            and connected_ssid.lower() not in guest_set
        )
        non_guest_ssid_context = bool(
            connected_ssid
            and has_non_loopback_targets
            and (on_corporate_ssid or (guest_set and connected_ssid.lower() not in guest_set))
        )

        # Include explicit gateway / peer IP if provided (must pass scope validator)
        probe_ports = list(ports or list(SERVICE_PROBES.keys()))
        findings: list[Finding] = []
        reachable_records: list[dict[str, Any]] = []
        blocked_count = 0

        # 1. Internal servers, printers, CCTV/IoT reachability from Guest VLAN
        for host in expanded_hosts:
            host_ip = host.split(":", 1)[0]
            host_ports = [int(host.split(":", 1)[1])] if ":" in host and host.split(":", 1)[1].isdigit() else probe_ports
            for port in host_ports:
                res = prober.probe_tcp_port(host_ip, port)
                if res.get("reachable"):
                    svc_name, cat = SERVICE_PROBES.get(port, (f"TCP/{port}", "internal_server"))
                    reachable_records.append({"host": host_ip, "port": port, "service": svc_name, "category": cat})
                else:
                    blocked_count += 1

        if reachable_records and not non_guest_ssid_context:
            by_cat: dict[str, list[dict[str, Any]]] = {}
            for r in reachable_records:
                by_cat.setdefault(r["category"], []).append(r)

            for cat, items in by_cat.items():
                hosts_str = ", ".join(f"{x['host']}:{x['port']} ({x['service']})" for x in items[:8])
                if cat == "internal_server":
                    title = "Guest Wi-Fi Lacks Isolation From Corporate Internal Servers"
                    cvss = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"
                    cwe = "CWE-284"
                elif cat == "printer":
                    title = "Guest Wi-Fi Can Reach Internal Network Printers"
                    cvss = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
                    cwe = "CWE-284"
                elif cat == "cctv_iot":
                    title = "Guest Wi-Fi Can Reach Internal CCTV / IoT Infrastructure"
                    cvss = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"
                    cwe = "CWE-284"
                else:
                    title = "Guest Wi-Fi Can Reach Infrastructure Management Ports"
                    cvss = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"
                    cwe = "CWE-284"

                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id=f"M06-VLAN-{cat.upper()}",
                        title=title,
                        affected_asset=f"Guest Wireless Segment -> {items[0]['host']}",
                        ip_address=items[0]["host"],
                        evidence=(
                            f"From wireless host context ({local_ctx.get('local_ipv4s')}), bounded TCP probes succeeded against: "
                            f"{hosts_str}."
                        ),
                        description="Guest wireless network segmentation permits direct Layer-3/4 connectivity to protected internal assets instead of enforcing internet-only ACLs.",
                        impact="Unauthenticated or guest visitors can probe, access, or pivot into corporate servers, printers, CCTV/IoT, or management interfaces.",
                        poc=f"Connect authorized test client to Guest SSID and verify TCP connect to {hosts_str}.",
                        remediation="Enforce strict firewall/ACL deny rules blocking RFC1918 and internal VLAN traffic from the Guest VLAN (allow DNS/DHCP/HTTPS Internet egress only).",
                        cvss_vector=cvss,
                        cwe=cwe,
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                        validation_status=ValidationStatus.CONFIRMED,
                    )
                )

        # 2. Gateway management interface exposure check
        if gateway_ip and not non_guest_ssid_context:
            gw_ports = [80, 443, 22, 23]
            gw_open = []
            for gp in gw_ports:
                res = prober.probe_tcp_port(gateway_ip, gp)
                if res.get("reachable"):
                    gw_open.append(gp)
            if gw_open:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M06-GATEWAY-EXPOSED",
                        title=f"Guest Network Gateway Exposes Management Services ({gateway_ip})",
                        affected_asset=f"Gateway {gateway_ip}",
                        ip_address=gateway_ip,
                        evidence=f"Guest VLAN client reached management port(s) {gw_open} on gateway {gateway_ip}.",
                        description="The default gateway on the guest subnet exposes administrative interfaces to untrusted guest clients.",
                        impact="Enables brute-force, web admin exploitation, or firewall tampering from the guest network.",
                        poc=f"TCP connect test from guest interface to {gateway_ip} ports {gw_open}.",
                        remediation="Restrict gateway/firewall management interfaces strictly to the out-of-band management VLAN.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-284",
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    )
                )

        # 3. DNS Isolation Check (internal corporate hostname leakage)
        dns_results: list[dict[str, Any]] = []
        for fqdn in internal_dns_names or []:
            dres = prober.check_dns_resolution(fqdn)
            dns_results.append(dres)
            if dres.get("resolved") and dres.get("resolved_private_ip") and not non_guest_ssid_context:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M06-DNS-LEAKAGE",
                        title=f"Internal Corporate DNS Resolution Exposed to Guest Network ({fqdn})",
                        affected_asset=f"Guest DNS -> {fqdn}",
                        ip_address=", ".join(dres.get("ips", [])),
                        evidence=f"Query for internal FQDN '{fqdn}' resolved to private IP(s) {dres.get('ips')} from Guest context.",
                        description="Guest DHCP assigns an internal DNS resolver or leaks internal split-horizon DNS zones.",
                        impact="Discloses internal naming schemes, IP addressing, and service topology to guest users.",
                        poc=f"Resolve '{fqdn}' while connected to Guest wireless VLAN.",
                        remediation="Assign isolated public/external DNS resolvers (or dedicated DMZ recursive resolver) to the Guest VLAN.",
                        severity_override=Severity.MEDIUM,
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        cwe="CWE-200",
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    )
                )

        # 4. AP Peer / Client-to-Client Isolation Check
        peer_open: list[int] = []
        if peer_guest_ip and not non_guest_ssid_context:
            for pp in (22, 80, 443, 445, 3389, 8080):
                res = prober.probe_tcp_port(peer_guest_ip, pp)
                if res.get("reachable"):
                    peer_open.append(pp)
            if peer_open:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M06-PEER-ISOLATION",
                        title="AP Client-to-Client (Peer) Isolation Disabled on Guest WLAN",
                        affected_asset=f"Guest Peer {peer_guest_ip}",
                        ip_address=peer_guest_ip,
                        evidence=f"Guest client reached sibling guest IP {peer_guest_ip} on port(s) {peer_open}.",
                        description="Wireless client isolation (AP/PSP isolation) is disabled, permitting lateral communication between guest devices.",
                        impact="Allows peer-to-peer lateral exploitation among visitor, contractor, or examination-centre devices.",
                        poc=f"Test reachability between two authorized guest test clients ({peer_guest_ip}:{peer_open}).",
                        remediation="Enable Client Isolation / Peer-to-Peer Blocking on the Guest SSID and Private VLAN (PVLAN) on switches.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-284",
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    )
                )

        # 5. IPv6 Reachability / Dual-Stack Isolation Validation (if IPv6 test hosts provided)
        ipv6_targets = [h for h in expanded_hosts if ":" in h and not h.split(":")[0].replace(".", "").isdigit()]
        ipv6_reachable: list[str] = []
        if not non_guest_ssid_context:
            for v6 in ipv6_targets:
                res6 = prober.probe_tcp_port(v6, 443)
                if res6.get("reachable"):
                    ipv6_reachable.append(v6)
        if ipv6_reachable:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-IPV6-ISOLATION",
                    title="Guest Wi-Fi IPv6 Segment Lacks Corporate Isolation",
                    affected_asset=f"Guest IPv6 -> {', '.join(ipv6_reachable)}",
                    ip_address=ipv6_reachable[0],
                    evidence=f"IPv6 TCP reachability succeeded from guest segment to {ipv6_reachable}.",
                    description="IPv4 firewall rules isolate guest traffic, but IPv6 dual-stack routing allows internal access.",
                    impact="Guest endpoints bypass IPv4 ACLs over IPv6.",
                    poc=f"Verify IPv6 TCP reachability to {ipv6_reachable[0]}:443 from guest VLAN.",
                    remediation="Apply matching IPv6 ACLs or disable IPv6 routing on guest wireless VLANs.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                    cwe="CWE-284",
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        if non_guest_ssid_context:
            context_role = "Corporate SSID" if on_corporate_ssid else "Non-Guest SSID"
            expected_guest = ", ".join(engagement.guest_ssids) if engagement.guest_ssids else "<not configured>"
            reachable_preview = ", ".join(
                f"{r['host']}:{r['port']} ({r['service']})" for r in reachable_records[:8]
            ) or "None"
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M06-VLAN-NON-GUEST-CONTEXT",
                    title=f"Guest-to-Corporate VLAN Isolation Inconclusive — Connected to {context_role} '{connected_ssid}'",
                    affected_asset=f"Assessor Wireless Context: '{connected_ssid}'",
                    evidence=(
                        f"Host adapter is currently associated with '{connected_ssid}' ({context_role}) rather than a configured "
                        f"Guest SSID ({expected_guest}). Reachability to {reachable_preview} from '{connected_ssid}' reflects "
                        f"local/corporate access and does not confirm a Guest-to-Corporate VLAN isolation failure."
                    ),
                    description="VLAN segmentation testing between Guest Wi-Fi and Corporate assets requires the test client to be associated with the Guest SSID.",
                    impact="Running active reachability tests while connected to a corporate or non-guest SSID cannot verify Guest VLAN firewall rules.",
                    poc=f"Connect the authorized wireless test adapter to Guest SSID ({expected_guest}) and re-run M06 / `tirwifi validate run`.",
                    remediation=f"Associate the test workstation to the Guest SSID ({expected_guest}) before re-running M06 Guest-to-Corporate isolation checks.",
                    severity_override=Severity.INFORMATIONAL,
                    cvss_vector="",
                    cwe="CWE-284",
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                    validation_status=ValidationStatus.UNABLE_TO_DETERMINE,
                    confidence="High",
                )
            )

        # 6. Cross-BSSID Reachability & AirSnitch Client-Isolation Posture Evaluation
        cross_bssid_reach: list[dict[str, Any]] = []
        if not non_guest_ssid_context:
            for cb in cross_bssid_targets or []:
                ch, _, cp_s = cb.partition(":")
                cp = int(cp_s) if cp_s.isdigit() else 443
                if prober.probe_tcp_port(ch, cp).get("reachable"):
                    cross_bssid_reach.append({"host": ch, "port": cp})

        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings.extend(
            self._evaluate_airsnitch_controls(
                engagement,
                isolation_policy=isolation_policy,
                controller_snapshot=controller_snapshot,
                access_points=aps,
                peer_open=peer_open,
                cross_bssid_reachable=cross_bssid_reach,
            )
        )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="vlan_isolation_report",
            title="Guest-to-Corporate VLAN Isolation Telemetry",
            content={
                "local_context": local_ctx,
                "targets_tested": expanded_hosts,
                "reachable_endpoints": reachable_records,
                "ipv6_reachable": ipv6_reachable,
                "blocked_probes_count": blocked_count,
                "dns_checks": dns_results,
                "peer_open_ports": peer_open,
            },
            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
            filename_hint="m06_vlan_isolation.json",
        )

        host_cnt = len(expanded_hosts)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if host_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=host_cnt,
            assets_in_scope=host_cnt,
            assets_eligible=host_cnt,
            assets_tested=host_cnt,
            assets_assessed_ok=host_cnt,
            coverage_pct=100.0 if host_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.AUTHENTICATED_CONNECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={"reachable": reachable_records, "blocked_probes": blocked_count, "dns_checks": dns_results},
            summary=(
                f"Tested {len(expanded_hosts)} target host(s): {len(reachable_records)} reachable internal port(s), "
                f"{blocked_count} blocked; identified {len(findings)} isolation finding(s)."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "vlan_isolation_assess", details=result.summary)
        return result
