"""M48 — Cross-Device Routing & NAT Intelligence analyzer."""

from __future__ import annotations

import ipaddress
from typing import Any

from tirfirewall.core.models import NormalizedFirewallConfig


def analyze_routing_and_nat_intelligence(norms: list[NormalizedFirewallConfig]) -> dict[str, Any]:
    """Correlate routes, interface subnets, NAT VIPs, overlaps & potential asymmetry across devices."""
    overlaps: list[dict[str, str]] = []
    seen_nets: list[tuple[str, str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    vip_conflicts: list[dict[str, str]] = []
    seen_vips: dict[str, str] = {}
    blackhole_hints: list[dict[str, str]] = []
    nat_orders: dict[str, list[str]] = {}

    for n in norms:
        nat_orders.setdefault(n.asset.nat_policy_order.value, []).append(n.asset.hostname)
        iface_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for iface in n.interfaces:
            for ip_s in iface.ip_addresses:
                try:
                    net = ipaddress.ip_interface(ip_s).network
                except ValueError:
                    continue
                iface_nets.append(net)
                for prev_host, prev_if, prev_net in seen_nets:
                    if prev_host != n.asset.hostname and net.version == prev_net.version and net.overlaps(prev_net):
                        if str(net) != str(prev_net):  # different prefix length / partial overlap
                            overlaps.append({
                                "device_a": f"{prev_host}:{prev_if}",
                                "net_a": str(prev_net),
                                "device_b": f"{n.asset.hostname}:{iface.name}",
                                "net_b": str(net),
                            })
                seen_nets.append((n.asset.hostname, iface.name, net))

        for nr in n.nat_rules:
            if nr.enabled and nr.nat_type.lower() in ("dnat", "vip", "static"):
                for od in nr.original_destination:
                    key = f"{od}:{','.join(nr.original_service)}"
                    if key in seen_vips and seen_vips[key] != n.asset.hostname:
                        vip_conflicts.append({
                            "external_vip": key,
                            "device_a": seen_vips[key],
                            "device_b": n.asset.hostname,
                        })
                    seen_vips[key] = n.asset.hostname

        # Route next-hop reachability check (does next-hop lie in any local interface subnet?)
        for rt in n.routes:
            if not rt.enabled or not rt.gateway:
                continue
            try:
                gw = ipaddress.ip_address(rt.gateway)
            except ValueError:
                continue
            if iface_nets and not any(gw.version == net.version and gw in net for net in iface_nets):
                blackhole_hints.append({
                    "hostname": n.asset.hostname,
                    "destination": rt.destination,
                    "gateway": rt.gateway,
                    "note": "Next-hop gateway is outside directly connected interface subnets (check recursive routing/black-hole).",
                })

    return {
        "devices_analyzed": len(norms),
        "nat_policy_orders_by_device": nat_orders,
        "cross_device_subnet_overlaps": overlaps[:50],
        "duplicate_external_vips": vip_conflicts[:50],
        "unreachable_next_hop_warnings": blackhole_hints[:50],
    }
