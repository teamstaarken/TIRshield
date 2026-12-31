from __future__ import annotations

"""
TIRad M27 (B1 & B3) — Attack Path Feasibility Engine & Enhanced Blast Radius.

Classifies every TIRAD-M19 attack path into one of five realistic categories:
  - `validated_path`           : corroborated evidence + prerequisites met + unblocked
  - `feasible_path`            : observed evidence + reachable prerequisites present
  - `theoretical_path`         : inferred/graph relationship lacking direct network/auth proof
  - `blocked_path`             : mitigating control explicitly blocks execution
  - `incomplete_evidence_path` : stale or missing critical prerequisite evidence

Never executes or exploits any path.
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set

from tirad.core.schema import Finding

NETWORK_REQUIRED_RELATIONS = ("relay", "coercion", "smb", "ldap", "esc8", "asrep", "kerberoast", "netreachable", "unapprovedflow")
BLOCKING_CONTROLS_BY_RELATION = {
    "relay": ("smb_signing_enforced", "ldap_channel_binding"),
    "ntlm": ("ntlm_disabled", "ldap_channel_binding"),
    "coercion": ("rpc_filters_enforced", "spooler_disabled"),
    "delegation": ("protected_users_enforced",),
    "netreachable": ("micro_segmentation_enforced", "network_segmentation"),
}


def evaluate_path_feasibility(
    analysis: Dict[str, Any],
    *,
    findings: Optional[List[Finding]] = None,
    compensating_controls: Optional[List[str]] = None,
    segmentation_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    f_list = list(findings or [])
    controls = {str(c).strip().lower() for c in (compensating_controls or []) if str(c).strip()}
    by_fid = {str(f.finding_id).upper(): f for f in f_list}
    stale_fids = {
        str(f.finding_id).upper()
        for f in f_list
        if bool(((f.evidence or {}).get("validation") or {}).get("is_stale"))
    }
    has_flat_seg = (
        any(f.finding_id in ("TIRNET-SEG-001", "TIRNET-SEG-POL-001") and f.status.value == "Fail" for f in f_list)
        or bool((segmentation_report or {}).get("violations_count"))
    )

    counts = {
        "validated_path": 0,
        "feasible_path": 0,
        "theoretical_path": 0,
        "blocked_path": 0,
        "incomplete_evidence_path": 0,
    }

    for p in analysis.get("paths") or []:
        hops = list(p.get("hops") or [])
        missing_prereqs: List[str] = []
        blocking_controls: List[str] = []
        evidence_incomplete = False
        needs_net = False

        for h in hops:
            rel_low = str(h.get("relation") or "").lower()
            refs = [r.strip().upper() for r in str(h.get("evidence_ref") or "").split(",") if r.strip()]
            if any(r in stale_fids for r in refs):
                evidence_incomplete = True
                missing_prereqs.append(f"fresh_evidence_for:{','.join(r for r in refs if r in stale_fids)}")

            if any(tok in rel_low for tok in NETWORK_REQUIRED_RELATIONS):
                needs_net = True
                if not has_flat_seg and "network_segmentation" in controls:
                    blocking_controls.append("network_segmentation")

            for rel_tok, blockers in BLOCKING_CONTROLS_BY_RELATION.items():
                if rel_tok in rel_low:
                    for b in blockers:
                        if b in controls and b not in blocking_controls:
                            blocking_controls.append(b)

            # Explicit auth prerequisites check
            if "kerberoast" in rel_low and "TIRAD-KRB-001" in by_fid:
                ev = by_fid["TIRAD-KRB-001"].evidence or {}
                if not ev.get("exposed_spn_accounts"):
                    missing_prereqs.append("spn_account_evidence")
            if "coercion" in rel_low and "TIRAD-POSTURE-011" not in by_fid:
                missing_prereqs.append("coercion_surface_inventory")

        if needs_net and not has_flat_seg and "network_segmentation" in controls:
            if "network_reachability_to_target" not in missing_prereqs:
                missing_prereqs.append("network_reachability_to_target")

        state = str(p.get("evidence_state") or "inferred").lower()
        if blocking_controls:
            f_class = "blocked_path"
        elif evidence_incomplete or (missing_prereqs and state != "validated"):
            f_class = "incomplete_evidence_path"
        elif state == "validated":
            f_class = "validated_path"
        elif state == "observed":
            f_class = "feasible_path"
        else:
            f_class = "theoretical_path"

        p["feasibility"] = {
            "classification": f_class,
            "network_reachability_confirmed": bool(has_flat_seg or not needs_net),
            "evidence_fresh": not evidence_incomplete,
            "source_zone": str(hops[0].get("source") or "") if hops else "",
            "target_zone": str(p.get("target_zone") or "tier0"),
            "missing_prerequisites": sorted(set(missing_prereqs)),
            "blocking_controls": sorted(set(blocking_controls)),
        }
        counts[f_class] += 1

    analysis["feasibility_summary"] = counts
    return analysis


def compute_enhanced_blast_radius(
    analysis: Dict[str, Any],
    *,
    ad_data: Optional[Dict[str, Any]] = None,
    assets: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    B3: Expanded blast radius showing users, systems, privileged groups, domains,
    critical zones, Tier-0 assets, and alternate paths per target.
    """
    ad = ad_data or {}
    paths = list(analysis.get("paths") or [])
    users = list(ad.get("users") or [])
    computers = list(ad.get("computers") or [])
    asset_list = list(assets or [])

    paths_per_target: Dict[str, int] = defaultdict(int)
    zones_hit: Set[str] = set()
    priv_groups_hit: Set[str] = set()
    tier0_targets: Set[str] = set()
    domains_hit: Set[str] = set()
    if ad.get("domain"):
        domains_hit.add(str(ad["domain"]))

    for p in paths:
        tgt = str(p.get("tier0_target") or "")
        z = str(p.get("target_zone") or "")
        paths_per_target[tgt] += 1
        if z:
            zones_hit.add(z)
        if z in ("tier0", "cloud_tier0") or "tier-0" in tgt.lower() or "admin" in tgt.lower():
            tier0_targets.add(tgt)
        if any(tok in tgt.lower() for tok in ("admins", "administrators", "krbtgt")):
            priv_groups_hit.add(tgt)
        for h in p.get("hops") or []:
            if "trusted domain:" in str(h.get("source") or "").lower():
                domains_hit.add(str(h["source"]).split(":", 1)[1].strip())

    # Estimate reachable systems/users conservatively from inventory when Tier-0 exposed
    t0_compromisable = bool(tier0_targets)
    affected_users = len(users) if t0_compromisable else len({p["entry_principal"] for p in paths})
    reachable_systems = max(len(asset_list), len(computers)) if t0_compromisable else len({h["target"] for p in paths for h in p.get("hops") or []})

    enhanced = {
        "entry_principals_reaching_critical": len({p["entry_principal"] for p in paths}),
        "users_potentially_affected": affected_users,
        "systems_potentially_reachable": reachable_systems,
        "privileged_groups_exposed": len(priv_groups_hit),
        "domains_involved": len(domains_hit),
        "critical_zones_involved": sorted(zones_hit),
        "critical_zones_count": len(zones_hit),
        "tier0_assets_exposed": sorted(tier0_targets),
        "tier0_assets_exposed_count": len(tier0_targets),
        "shortest_hop_count": min((int(p["hop_count"]) for p in paths), default=0),
        "alternate_paths_per_target": dict(sorted(paths_per_target.items())),
        "zone_exposure": (analysis.get("blast_radius") or {}).get("zone_exposure") or {},
    }
    analysis["blast_radius"] = enhanced
    return enhanced
