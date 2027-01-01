"""M50 — Organization-wide Unified Zone × Zone Segmentation Matrix."""

from __future__ import annotations

from typing import Any

from tirfirewall.core.constants import ANY_TOKENS, ZoneCategory
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.engine import _zone_categories

# Default zero-trust disallowed cross-tier category pairs
DISALLOWED_TIER_PAIRS: frozenset[tuple[ZoneCategory, ZoneCategory]] = frozenset({
    (ZoneCategory.UNTRUST, ZoneCategory.INTERNAL),
    (ZoneCategory.UNTRUST, ZoneCategory.CRITICAL),
    (ZoneCategory.UNTRUST, ZoneCategory.MANAGEMENT),
    (ZoneCategory.UNTRUST, ZoneCategory.OT),
    (ZoneCategory.GUEST, ZoneCategory.INTERNAL),
    (ZoneCategory.GUEST, ZoneCategory.CRITICAL),
    (ZoneCategory.GUEST, ZoneCategory.MANAGEMENT),
    (ZoneCategory.DMZ, ZoneCategory.MANAGEMENT),
    (ZoneCategory.OT, ZoneCategory.UNTRUST),
})


def build_unified_segmentation_matrix(norms: list[NormalizedFirewallConfig]) -> dict[str, Any]:
    """Aggregate effective allowed Zone × Zone flows across ALL firewalls in the organization."""
    cells: dict[tuple[str, str], dict[str, Any]] = {}
    all_zones: set[str] = set()
    violations: list[dict[str, Any]] = []

    for n in norms:
        for r in n.rules:
            if not r.enabled or r.action != "allow":
                continue
            srcs = [z for z in r.source_zones if z.lower() not in ANY_TOKENS] or ["ANY"]
            dsts = [z for z in r.destination_zones if z.lower() not in ANY_TOKENS] or ["ANY"]
            scats = _zone_categories(r.source_zones, n)
            dcats = _zone_categories(r.destination_zones, n)
            for sz in srcs:
                for dz in dsts:
                    all_zones.add(sz)
                    all_zones.add(dz)
                    key = (sz, dz)
                    cell = cells.setdefault(key, {
                        "src_zone": sz,
                        "dst_zone": dz,
                        "status": "ALLOW",
                        "firewalls": set(),
                        "services": set(),
                        "rule_refs": [],
                    })
                    cell["firewalls"].add(n.asset.hostname)
                    cell["services"].update(r.services[:4])
                    cell["rule_refs"].append(f"{n.asset.hostname}:{r.rule_id}")

                    for sc in scats:
                        for dc in dcats:
                            if (sc, dc) in DISALLOWED_TIER_PAIRS:
                                violations.append({
                                    "src_zone": sz,
                                    "dst_zone": dz,
                                    "tier_pair": f"{sc.value} -> {dc.value}",
                                    "firewall": n.asset.hostname,
                                    "rule_id": r.rule_id,
                                    "services": r.services,
                                })

    matrix_rows = [
        {
            "src_zone": c["src_zone"],
            "dst_zone": c["dst_zone"],
            "status": c["status"],
            "firewalls": sorted(c["firewalls"]),
            "services": sorted(c["services"])[:12],
            "rule_count": len(c["rule_refs"]),
        }
        for c in sorted(cells.values(), key=lambda x: (x["src_zone"], x["dst_zone"]))
    ]
    return {
        "firewalls_aggregated": len(norms),
        "distinct_zones": sorted(all_zones),
        "allowed_zone_pairs": len(matrix_rows),
        "policy_violations_count": len(violations),
        "policy_violations": violations[:50],
        "matrix": matrix_rows,
    }
