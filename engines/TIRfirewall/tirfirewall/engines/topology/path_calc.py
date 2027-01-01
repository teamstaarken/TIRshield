"""M47 — End-to-end Multi-Hop Path Analysis across multiple firewalls.

Reuses `build_dynamic_topology()` (M46) and `simulate_flow()` (M29) at EVERY firewall
hop along the route, reporting exact NAT translations, blocking device/rule, or
`INDETERMINATE` / `NO_ROUTE`.
"""

from __future__ import annotations

import ipaddress
from typing import Any

import networkx as nx

from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.simulation.engine import simulate_flow
from tirfirewall.engines.topology.engine import build_dynamic_topology


def _find_containing_subnet_nodes(ip_str: str, graph: nx.DiGraph) -> list[str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return []
    matches: list[tuple[int, str]] = []
    for nid, attrs in graph.nodes(data=True):
        if attrs.get("kind") != "subnet":
            continue
        try:
            net = ipaddress.ip_network(attrs["cidr"], strict=False)
        except ValueError:
            continue
        if net.version == ip_obj.version and ip_obj in net:
            matches.append((net.prefixlen, nid))
    matches.sort(key=lambda x: -x[0])
    return [nid for _, nid in matches]


def calculate_end_to_end_path(
    norms: list[NormalizedFirewallConfig],
    src_ip: str,
    dst_ip: str,
    protocol: str = "tcp",
    port: int = 443,
    user: str | None = None,
    application: str | None = None,
) -> dict[str, Any]:
    """Compute multi-device hop-by-hop connectivity decision from src_ip to dst_ip."""
    if not norms:
        return {"overall_verdict": "NO_DEVICES", "hops": [], "disclaimer": "No firewalls loaded in repository."}

    graph, _ = build_dynamic_topology(norms)
    by_asset = {n.asset.asset_id: n for n in norms}
    src_nodes = _find_containing_subnet_nodes(src_ip, graph)
    dst_nodes = _find_containing_subnet_nodes(dst_ip, graph)

    chosen_path: list[str] | None = None
    if src_nodes and dst_nodes:
        for sn in src_nodes:
            for dn in dst_nodes:
                if sn == dn and graph.nodes[sn].get("connected") is True:
                    return {
                        "src_ip": src_ip, "dst_ip": dst_ip, "protocol": protocol, "port": port,
                        "overall_verdict": "SAME_SUBNET", "hops": [],
                        "note": f"Source and destination fall inside identical connected subnet {sn} (no L3 firewall hop inferred).",
                    }
                if sn == dn:
                    continue
                try:
                    chosen_path = nx.shortest_path(graph, sn, dn)
                    break
                except nx.NetworkXNoPath:
                    continue
            if chosen_path:
                break

    # Fallback: if routing topology doesn't connect subnets directly, evaluate every device in order as theoretical
    fw_hop_ids: list[str] = []
    confidence = "configuration_validated_path"
    if chosen_path:
        fw_hop_ids = [n.split(":", 1)[1] for n in chosen_path if n.startswith("fw:")]
    else:
        confidence = "theoretical_path"
        fw_hop_ids = [n.asset.asset_id for n in norms]

    hop_results: list[dict[str, Any]] = []
    cur_dst = dst_ip
    overall = "ALLOWED"
    for aid in fw_hop_ids:
        fw = by_asset[aid]
        sim = simulate_flow(
            fw, src_ip=src_ip, dst_ip=cur_dst, protocol=protocol, port=port,
            user=user, application=application,
        )
        hop_results.append({
            "hostname": fw.asset.hostname,
            "vendor": fw.asset.vendor,
            "nat_policy_order": fw.asset.nat_policy_order.value,
            "outcome": sim.outcome,
            "matched_rule_id": sim.matched_rule_id,
            "matched_rule_name": sim.matched_rule_name,
            "matched_nat": sim.matched_nat_rule,
            "matched_route": sim.matched_route,
            "translated_destination": sim.translated_destination,
            "reasons": sim.reasons,
        })
        if sim.translated_destination:
            cur_dst = sim.translated_destination.split("/")[0]
        if sim.outcome == "Denied":
            overall = "DENIED"
            break
        if sim.outcome in ("Indeterminate", "Conditional") and overall == "ALLOWED":
            overall = sim.outcome.upper()

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol.lower(),
        "port": port,
        "confidence_state": confidence,
        "overall_verdict": overall,
        "topology_path_nodes": chosen_path or [],
        "hop_count": len(hop_results),
        "hops": hop_results,
        "disclaimer": "Multi-hop configuration simulation only — NOT proof of live packet delivery.",
    }
