"""M46 — Dynamic multi-device L3 topology builder from normalized interfaces, subnets, routes & VPNs."""

from __future__ import annotations

import ipaddress
from typing import Any

import networkx as nx

from tirfirewall.core.models import NormalizedFirewallConfig


def build_dynamic_topology(norms: list[NormalizedFirewallConfig]) -> tuple[nx.DiGraph, dict[str, Any]]:
    """Build a multi-device directed topology graph from routes, interfaces, zones, and VPN peers."""
    graph = nx.DiGraph()
    subnet_owners: dict[str, list[tuple[str, str]]] = {}  # cidr -> [(asset_id, iface_name)]
    ip_to_asset: dict[str, str] = {}

    # Pass 1: register all firewall nodes, connected interface subnets, and IP -> asset map
    for n in norms:
        aid = n.asset.asset_id
        graph.add_node(
            f"fw:{aid}",
            kind="firewall",
            asset_id=aid,
            hostname=n.asset.hostname,
            vendor=n.asset.vendor,
            platform=n.asset.platform,
        )
        for iface in n.interfaces:
            for ip_s in iface.ip_addresses:
                try:
                    iface_ip = ipaddress.ip_interface(ip_s)
                except ValueError:
                    continue
                net_str = str(iface_ip.network)
                ip_to_asset[str(iface_ip.ip)] = aid
                sub_node = f"net:{net_str}"
                if not graph.has_node(sub_node):
                    graph.add_node(sub_node, kind="subnet", cidr=net_str, connected=True)
                else:
                    graph.nodes[sub_node]["connected"] = True
                graph.add_edge(f"fw:{aid}", sub_node, kind="connected", interface=iface.name, zone=iface.zone or iface.name)
                graph.add_edge(sub_node, f"fw:{aid}", kind="connected", interface=iface.name, zone=iface.zone or iface.name)
                subnet_owners.setdefault(net_str, []).append((aid, iface.name))

    # Pass 2: link static routes, next-hop peer firewalls, and VPN peers using complete ip_to_asset map
    for n in norms:
        aid = n.asset.asset_id
        for rt in n.routes:
            if not rt.enabled:
                continue
            if rt.gateway and rt.gateway in ip_to_asset and ip_to_asset[rt.gateway] != aid:
                peer_id = ip_to_asset[rt.gateway]
                graph.add_edge(
                    f"fw:{aid}", f"fw:{peer_id}", kind="next_hop_peer",
                    gateway=rt.gateway, destination=rt.destination,
                )
            else:
                dst_node = f"net:{rt.destination}"
                if not graph.has_node(dst_node):
                    graph.add_node(dst_node, kind="subnet", cidr=rt.destination, connected=False)
                graph.add_edge(
                    f"fw:{aid}", dst_node, kind="route",
                    gateway=rt.gateway, interface=rt.interface, zone=rt.zone,
                )

        for vpn in n.vpn_tunnels:
            if vpn.enabled and vpn.remote_peer and vpn.remote_peer in ip_to_asset:
                peer_id = ip_to_asset[vpn.remote_peer]
                if peer_id != aid:
                    graph.add_edge(f"fw:{aid}", f"fw:{peer_id}", kind="vpn_tunnel", tunnel=vpn.name)
                    graph.add_edge(f"fw:{peer_id}", f"fw:{aid}", kind="vpn_tunnel", tunnel=vpn.name)

    nodes_out = [{"id": nid, **attrs} for nid, attrs in graph.nodes(data=True)]
    edges_out = [{"src": u, "dst": v, **attrs} for u, v, attrs in graph.edges(data=True)]

    # Mermaid visualization
    m_lines = ["flowchart LR"]
    id_idx = {nid: f"N{i}" for i, (nid, _) in enumerate(graph.nodes(data=True))}
    for nid, attrs in graph.nodes(data=True):
        lbl = attrs.get("hostname") or attrs.get("cidr") or nid
        m_lines.append(f'    {id_idx[nid]}["{str(lbl).replace(chr(34), chr(39))}"]')
    for u, v, attrs in list(graph.edges(data=True))[:60]:
        kind = attrs.get("kind", "link")
        m_lines.append(f"    {id_idx[u]} -->|{kind}| {id_idx[v]}")

    summary = {
        "firewall_nodes": len(norms),
        "subnet_nodes": sum(1 for _, a in graph.nodes(data=True) if a.get("kind") == "subnet"),
        "total_edges": graph.number_of_edges(),
        "shared_transit_subnets": [c for c, owners in subnet_owners.items() if len({o[0] for o in owners}) >= 2],
        "nodes": nodes_out,
        "edges": edges_out,
        "mermaid": "\n".join(m_lines),
    }
    return graph, summary
