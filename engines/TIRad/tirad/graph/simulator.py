from __future__ import annotations

"""
TIRad M28 (B2) — Attack Path Remediation Simulator (Read-Only What-If Engine).

Simulates the quantitative security impact of remediating individual weaknesses
(ACL removal, disabling delegation, fixing ADCS template perms, restricting SMB
or cross-zone access, cleaning privileged group membership, or breaking a
specific chokepoint CP-xxxx) — strictly in memory with ZERO production changes.
"""

from typing import Any, Dict, List, Optional

from tirad.graph.attack_paths import correlate_attack_paths


def _edge_matches_scenario(edge: Dict[str, Any], scenario: Dict[str, Any]) -> bool:
    kind = str(scenario.get("type") or "").strip().lower()
    rel = str(edge.get("relation") or "").lower()
    src = str(edge.get("source") or "").lower()
    tgt = str(edge.get("target") or "").lower()
    ref = str(edge.get("evidence_ref") or "").lower()

    if scenario.get("source") and str(scenario["source"]).lower() not in src:
        return False
    if scenario.get("target") and str(scenario["target"]).lower() not in tgt:
        return False
    if scenario.get("evidence_ref") and str(scenario["evidence_ref"]).lower() not in ref:
        return False

    if kind == "remove_acl":
        return any(k in rel for k in ("writedacl", "genericall", "genericwrite", "writeowner", "dcsync", "shadowcred", "rbcd", "addmember"))
    if kind == "disable_delegation":
        return "delegation" in rel or "s4u2self" in rel or "rbcd" in rel
    if kind == "fix_adcs":
        return "adcs" in rel or "esc" in rel
    if kind == "restrict_smb_or_network":
        return any(k in rel for k in ("netreachable", "unapprovedflow", "smb", "relay", "networkpivot"))
    if kind == "remove_group_membership":
        return "memberof" in rel or "inferred:" in rel
    if kind == "fix_chokepoint":
        return True
    return bool(scenario.get("source") or scenario.get("target") or scenario.get("evidence_ref"))


def simulate_remediation_scenario(
    analysis: Dict[str, Any],
    scenario: Dict[str, Any],
) -> Dict[str, Any]:
    """Simulate a single remediation action against the current TIRAD-M19 graph."""
    base_edges = list(analysis.get("graph_edges") or [])
    base_paths = list(analysis.get("paths") or [])
    base_risk = round(sum(float(p.get("risk_weight") or 0.0) for p in base_paths), 2)
    base_assets = len({p["tier0_target"] for p in base_paths})
    base_shortest = min((int(p["hop_count"]) for p in base_paths), default=0)

    filtered_edges = [e for e in base_edges if not _edge_matches_scenario(e, scenario)]
    removed_edges_count = len(base_edges) - len(filtered_edges)

    post = correlate_attack_paths(acl_graph={"edges": filtered_edges}, max_depth=6, max_paths=50)
    post_paths = list(post.get("paths") or [])
    post_risk = round(sum(float(p.get("risk_weight") or 0.0) for p in post_paths), 2)
    post_assets = len({p["tier0_target"] for p in post_paths})
    post_shortest = min((int(p["hop_count"]) for p in post_paths), default=0)

    risk_reduction = round(max(0.0, base_risk - post_risk), 2)
    pct_reduction = round((100.0 * risk_reduction / base_risk), 1) if base_risk > 0 else 0.0

    return {
        "scenario": str(scenario.get("name") or scenario.get("type") or "custom"),
        "type": str(scenario.get("type") or "custom"),
        "edges_removed": removed_edges_count,
        "paths_before": len(base_paths),
        "paths_remaining": len(post_paths),
        "paths_eliminated": max(0, len(base_paths) - len(post_paths)),
        "critical_assets_before": base_assets,
        "critical_assets_remaining": post_assets,
        "shortest_path_before": base_shortest,
        "shortest_path_remaining": post_shortest,
        "risk_points_before": base_risk,
        "risk_points_remaining": post_risk,
        "risk_reduction_points": risk_reduction,
        "risk_reduction_pct": pct_reduction,
        "remaining_chokepoints": post.get("chokepoints", [])[:5],
    }


def run_default_remediation_simulations(
    analysis: Dict[str, Any],
    *,
    extra_scenarios: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    scenarios: List[Dict[str, Any]] = []
    # Auto-simulate top 3 chokepoints first!
    for cp in (analysis.get("chokepoints") or [])[:3]:
        scenarios.append({
            "name": f"Remediate {cp['chokepoint_id']}: {cp['source']} --[{cp['relation']}]--> {cp['target']}",
            "type": "fix_chokepoint",
            "source": cp["source"],
            "target": cp["target"],
        })
    scenarios.extend([
        {"name": "Remove excessive AD ACLs (incl. DCSync/Shadow/RBCD)", "type": "remove_acl"},
        {"name": "Disable risky Kerberos delegation", "type": "disable_delegation"},
        {"name": "Fix ADCS template & CA permissions (ESC1-ESC16)", "type": "fix_adcs"},
        {"name": "Restrict SMB / unapproved cross-zone flows", "type": "restrict_smb_or_network"},
        {"name": "Flatten unexpected privileged group nesting", "type": "remove_group_membership"},
    ])
    if extra_scenarios:
        scenarios.extend(extra_scenarios)

    results = [simulate_remediation_scenario(analysis, sc) for sc in scenarios]
    results.sort(key=lambda r: (-r["risk_reduction_points"], -r["paths_eliminated"], r["scenario"]))
    return {
        "schema": "tirad.remediation_simulation.v1",
        "simulated_only": True,
        "production_changes_made": False,
        "scenario_count": len(results),
        "simulations": results,
    }
