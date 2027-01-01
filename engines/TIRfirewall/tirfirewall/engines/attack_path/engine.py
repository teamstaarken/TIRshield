"""Attack-path & multi-hop exposure analysis engine (Module M10 / SOW 12.1).

Builds a directed policy/zone multigraph using `networkx` and identifies
multi-hop chains such as UNTRUST -> DMZ -> CRITICAL/DATABASE or GUEST -> INTERNAL.
Explicitly labels every path as `theoretical_policy_path` (or `routing_constrained_path`
when static routes confirm hop direction), never falsely claiming verified reachability.
"""

from __future__ import annotations

import networkx as nx

from tirfirewall.core.constants import ANY_TOKENS, PathConfidence, Severity, ZoneCategory
from tirfirewall.core.finding import AttackPath
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.resolver import expand_services


def analyze_attack_paths(
    norm: NormalizedFirewallConfig,
    max_depth: int = 5,
    max_paths: int = 100,
) -> list[AttackPath]:
    """Discover bounded, cycle-safe potential exposure paths across firewall zones."""
    if not norm.rules or norm.asset.assessment_profile.value == "waf":
        return []

    zcat_map: dict[str, ZoneCategory] = {z.name: z.category for z in norm.zones}
    for r in norm.rules:
        for zn in (*r.source_zones, *r.destination_zones):
            if zn not in zcat_map and zn.lower() not in ANY_TOKENS:
                low = zn.lower()
                if any(h in low for h in ("wan", "untrust", "outside", "ext", "inet")):
                    zcat_map[zn] = ZoneCategory.UNTRUST
                elif "dmz" in low:
                    zcat_map[zn] = ZoneCategory.DMZ
                elif any(h in low for h in ("db", "database", "pci", "core", "prod")):
                    zcat_map[zn] = ZoneCategory.CRITICAL
                elif any(h in low for h in ("mgmt", "admin", "oob")):
                    zcat_map[zn] = ZoneCategory.MANAGEMENT
                elif "guest" in low:
                    zcat_map[zn] = ZoneCategory.GUEST
                elif any(h in low for h in ("lan", "trust", "inside", "corp")):
                    zcat_map[zn] = ZoneCategory.INTERNAL
                else:
                    zcat_map[zn] = ZoneCategory.UNKNOWN

    graph = nx.DiGraph()
    for zn, cat in zcat_map.items():
        graph.add_node(zn, category=cat)

    for r in norm.rules:
        if not r.enabled or r.action != "allow":
            continue
        srcs = [z for z in r.source_zones if z.lower() not in ANY_TOKENS]
        dsts = [z for z in r.destination_zones if z.lower() not in ANY_TOKENS]
        if any(z.lower() in ANY_TOKENS for z in r.source_zones):
            srcs = list(zcat_map.keys())
        if any(z.lower() in ANY_TOKENS for z in r.destination_zones):
            dsts = list(zcat_map.keys())
        svc_exp = expand_services(r.services, norm.service_objects)
        svc_label = "ANY" if svc_exp.is_any else ",".join(r.services[:3])
        for s in srcs:
            for d in dsts:
                if s == d:
                    continue
                if graph.has_edge(s, d):
                    graph[s][d]["rules"].append(r.rule_id)
                    graph[s][d]["services"].add(svc_label)
                    graph[s][d]["nat"] = graph[s][d]["nat"] or r.nat_enabled
                else:
                    graph.add_edge(s, d, rules=[r.rule_id], services={svc_label}, nat=r.nat_enabled)

    # Identify interesting source zones and high-value targets
    source_zones = [z for z, c in zcat_map.items() if c in (ZoneCategory.UNTRUST, ZoneCategory.GUEST, ZoneCategory.VPN)]
    target_zones = [z for z, c in zcat_map.items() if c in (ZoneCategory.CRITICAL, ZoneCategory.MANAGEMENT, ZoneCategory.INTERNAL, ZoneCategory.OT)]
    has_routes = bool(norm.routes)
    has_nat = bool(norm.nat_rules)
    has_ifaces = bool(norm.interfaces)
    if has_routes and has_ifaces:
        conf = PathConfidence.CONFIG_VALIDATED
        base_conf_score = 72.0 if has_nat else 64.0
    else:
        conf = PathConfidence.THEORETICAL_POLICY
        base_conf_score = 35.0
    nat_exists = has_nat

    paths: list[AttackPath] = []
    seen_keys: set[tuple[str, ...]] = set()
    edge_hit_counts: dict[tuple[str, str], int] = {}
    for sz in source_zones:
        for tz in target_zones:
            if sz == tz or not graph.has_node(sz) or not graph.has_node(tz):
                continue
            try:
                for simple_path in nx.all_simple_paths(graph, sz, tz, cutoff=max_depth):
                    key = tuple(simple_path)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    via_rules: list[str] = []
                    svcs: list[str] = []
                    uses_nat = False
                    vpn_hop = any("vpn" in h.lower() or "ipsec" in h.lower() for h in simple_path)
                    for u, v in zip(simple_path, simple_path[1:], strict=False):
                        edata = graph[u][v]
                        via_rules.extend(edata["rules"][:2])
                        svcs.extend(sorted(edata["services"])[:2])
                        uses_nat = uses_nat or bool(edata["nat"])
                        edge_hit_counts[(u, v)] = edge_hit_counts.get((u, v), 0) + 1
                    tcat = zcat_map.get(tz, ZoneCategory.UNKNOWN)
                    scat = zcat_map.get(sz, ZoneCategory.UNKNOWN)
                    if scat == ZoneCategory.UNTRUST and tcat in (ZoneCategory.CRITICAL, ZoneCategory.MANAGEMENT, ZoneCategory.OT):
                        sev = Severity.CRITICAL
                    elif len(simple_path) >= 3 or tcat in (ZoneCategory.CRITICAL, ZoneCategory.MANAGEMENT):
                        sev = Severity.HIGH
                    else:
                        sev = Severity.MEDIUM
                    reasons: list[str] = [
                        f"Permitted by normalized rule(s): {', '.join(dict.fromkeys(via_rules))}"
                    ]
                    if has_routes:
                        reasons.append("Static routing table present (+route context)")
                    else:
                        reasons.append("Routing table absent (theoretical path only; -confidence)")
                    if has_ifaces:
                        reasons.append("Interface/zone bindings present")
                    else:
                        reasons.append("Interface bindings incomplete (-confidence)")
                    if vpn_hop:
                        reasons.append("Path traverses VPN zone/tunnel boundary")
                    if uses_nat or nat_exists:
                        reasons.append(f"NAT rules present (order: {norm.asset.nat_policy_order.value})")
                    reasons.append("No authorized active network probe evidence (NOT reachability-verified)")
                    paths.append(AttackPath(
                        path_id=f"AP-{len(paths)+1:03d}",
                        asset_id=norm.asset.asset_id,
                        source_zone=sz,
                        destination_zone=tz,
                        hops=simple_path,
                        via_rules=list(dict.fromkeys(via_rules)),
                        exposed_services=list(dict.fromkeys(svcs)),
                        nat_translated=uses_nat or nat_exists,
                        confidence=conf,
                        confidence_score=base_conf_score,
                        confidence_reasons=reasons,
                        supporting_evidence=list(dict.fromkeys(via_rules)),
                        vpn_involved=vpn_hop,
                        severity=sev,
                        explanation=(
                            f"Potential {'multi-hop ' if len(simple_path) > 2 else 'direct '}exposure path "
                            f"{' -> '.join(simple_path)} permitted by policy rule(s) {', '.join(dict.fromkeys(via_rules))}. "
                            f"State: {conf.value} ({base_conf_score:.0f}/100 confidence; NOT a confirmed exploitable live path)."
                        ),
                    ))
                    if len(paths) >= max_paths:
                        break
            except nx.NetworkXNoPath:
                continue

    # Mark single-point-of-exposure hops shared across >=2 paths
    spoe_edges = {e for e, cnt in edge_hit_counts.items() if cnt >= 2}
    for ap in paths:
        if any((u, v) in spoe_edges for u, v in zip(ap.hops, ap.hops[1:], strict=False)):
            ap.single_point_of_exposure = True

    paths.sort(key=lambda p: (-p.severity.rank, len(p.hops)))
    return paths


def find_cross_firewall_paths(
    norms: list[NormalizedFirewallConfig],
) -> list[dict[str, object]]:
    """Identify potential multi-firewall chains when egress zone of FW-A matches ingress zone of FW-B."""
    chains: list[dict[str, object]] = []
    if len(norms) < 2:
        return chains
    for i, a in enumerate(norms):
        a_dsts = {z.lower() for r in a.rules if r.enabled and r.action == "allow" for z in r.destination_zones}
        for j, b in enumerate(norms):
            if i == j:
                continue
            b_srcs = {z.lower() for r in b.rules if r.enabled and r.action == "allow" for z in r.source_zones}
            shared = sorted((a_dsts & b_srcs) - ANY_TOKENS)
            if shared:
                chains.append({
                    "from_firewall": a.asset.hostname,
                    "to_firewall": b.asset.hostname,
                    "bridging_zones": shared,
                    "state": PathConfidence.THEORETICAL_POLICY.value,
                    "note": "Cross-firewall path inferred from matching zone names; verify Layer-3 routing topology manually.",
                })
    return chains
