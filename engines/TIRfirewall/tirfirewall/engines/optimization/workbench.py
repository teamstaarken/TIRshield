"""M43 — Enterprise-wide Risk-Based Policy Optimization Workbench.

Aggregates hygiene, shadowed/disabled/unused rules, ownership, and decertification
signals across every firewall in an engagement and ranks safe, non-destructive actions.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from tirfirewall.engines.hygiene.engine import analyze_hygiene
from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.rulebase.engine import analyze_rulebase


def build_optimization_workbench(
    conn: sqlite3.Connection,
    policy_repo: UnifiedPolicyRepository,
    engagement_id: str,
) -> dict[str, Any]:
    norms = policy_repo.list_latest_normalized_for_engagement(engagement_id)
    decert_rows = conn.execute(
        "SELECT asset_id, rule_id FROM recertification_records WHERE engagement_id = ? AND status = 'DECERTIFIED'",
        (engagement_id,),
    ).fetchall()
    decertified = {(r["asset_id"], r["rule_id"]) for r in decert_rows}
    owner_rows = conn.execute("SELECT asset_id, rule_id, owner FROM rule_ownership").fetchall()
    owners = {(r["asset_id"], r["rule_id"]): r["owner"] for r in owner_rows}

    work_items: list[dict[str, Any]] = []
    for norm in norms:
        hyg = analyze_hygiene(norm)
        rb_findings, opts, _ = analyze_rulebase(norm)

        # High-priority: decertified active rules!
        for r in norm.rules:
            if r.enabled and (norm.asset.asset_id, r.rule_id) in decertified:
                work_items.append({
                    "priority_score": 95,
                    "action_category": "SAFE_DECOMMISSION_CANDIDATE",
                    "hostname": norm.asset.hostname,
                    "rule_id": r.rule_id,
                    "owner": owners.get((norm.asset.asset_id, r.rule_id)),
                    "recommendation": f"Rule '{r.name}' was DECERTIFIED — disable via change control, monitor, then remove.",
                })

        # Medium-high: critical/high broad allow rules -> tighten scope
        for opt in opts:
            score = 80 if opt.category in ("restrict_source", "restrict_service") else (
                60 if opt.category == "logging" else (45 if opt.category == "consolidate" else 35)
            )
            work_items.append({
                "priority_score": score,
                "action_category": opt.category.upper(),
                "hostname": norm.asset.hostname,
                "rule_id": opt.rule_id,
                "owner": owners.get((norm.asset.asset_id, opt.rule_id)),
                "recommendation": opt.recommended_improvement,
                "expected_benefit": opt.expected_benefit,
            })

        # Hygiene merge & duplicate object cleanup
        for pair in hyg["mergeable_rule_pairs"][:15]:
            work_items.append({
                "priority_score": 40,
                "action_category": "MERGE_RULES",
                "hostname": norm.asset.hostname,
                "rule_id": f"{pair['rule_a']} + {pair['rule_b']}",
                "owner": None,
                "recommendation": pair["suggestion"],
            })
        if hyg["unused_address_objects"]:
            work_items.append({
                "priority_score": 25,
                "action_category": "PRUNE_UNUSED_OBJECTS",
                "hostname": norm.asset.hostname,
                "rule_id": f"{len(hyg['unused_address_objects'])} address object(s)",
                "owner": None,
                "recommendation": f"Review and archive unused address objects: {', '.join(hyg['unused_address_objects'][:10])}",
            })
        # Count RB findings informing executive reduction estimate
        _ = len(rb_findings)

    work_items.sort(key=lambda x: -int(x["priority_score"]))
    return {
        "engagement_id": engagement_id,
        "firewalls_analyzed": len(norms),
        "total_work_items": len(work_items),
        "high_priority_items": sum(1 for w in work_items if w["priority_score"] >= 75),
        "items": work_items[:150],
        "disclaimer": "Optimization workbench is strictly advisory; ALL policy modifications require human change control.",
    }
