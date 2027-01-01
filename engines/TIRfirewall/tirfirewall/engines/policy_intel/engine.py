"""M39 — Cross-vendor normalization fidelity & semantic equivalence analyzer."""

from __future__ import annotations

from typing import Any

from tirfirewall.core.models import NormalizedFirewallConfig


def evaluate_normalization_intelligence(norms: list[NormalizedFirewallConfig]) -> dict[str, Any]:
    """Quantify normalization fidelity per vendor & warn on cross-vendor equivalence limits."""
    per_asset: list[dict[str, Any]] = []
    nat_orders: set[str] = set()

    for n in norms:
        nat_orders.add(n.asset.nat_policy_order.value)
        rcnt = len(n.rules)
        with_zones = sum(1 for r in n.rules if r.source_zones and r.destination_zones)
        with_log = sum(1 for r in n.rules if r.logging_enabled is not None)
        with_app = sum(1 for r in n.rules if r.applications)
        with_id = sum(1 for r in n.rules if r.user_identities)
        with_hit = sum(1 for r in n.rules if r.hit_count_available)
        fidelity_flags = {
            "zones_pct": round((with_zones / rcnt) * 100.0, 1) if rcnt else 0.0,
            "logging_known_pct": round((with_log / rcnt) * 100.0, 1) if rcnt else 0.0,
            "app_id_pct": round((with_app / rcnt) * 100.0, 1) if rcnt else 0.0,
            "identity_pct": round((with_id / rcnt) * 100.0, 1) if rcnt else 0.0,
            "hit_counts_pct": round((with_hit / rcnt) * 100.0, 1) if rcnt else 0.0,
            "address_objects": len(n.address_objects),
            "service_objects": len(n.service_objects),
            "nat_rules": len(n.nat_rules),
            "routes": len(n.routes),
        }
        overall_fid = round(
            (fidelity_flags["zones_pct"] + fidelity_flags["logging_known_pct"] + (100.0 if n.address_objects else 0.0) + (100.0 if n.routes else 0.0)) / 4.0,
            1,
        )
        per_asset.append({
            "hostname": n.asset.hostname,
            "vendor": n.asset.vendor,
            "platform": n.asset.platform,
            "nat_policy_order": n.asset.nat_policy_order.value,
            "normalization_fidelity_percent": overall_fid,
            "coverage_detail": fidelity_flags,
            "unresolved_refs": len(n.parser_coverage.unresolved_references),
        })

    warnings: list[str] = []
    if len(nat_orders) > 1:
        warnings.append(
            f"Mixed NAT evaluation semantics detected across fleet ({sorted(nat_orders)}). "
            "Do NOT treat rules as strictly equivalent across pre-NAT and post-NAT vendors without adjusting destination IPs/zones."
        )
    return {
        "assets_analyzed": len(norms),
        "distinct_nat_semantics": sorted(nat_orders),
        "strict_cross_vendor_equivalence": len(nat_orders) <= 1,
        "warnings": warnings,
        "assets": per_asset,
    }
