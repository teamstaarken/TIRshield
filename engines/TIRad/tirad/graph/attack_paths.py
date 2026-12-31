from __future__ import annotations

"""
TIRad v1.0.0 Attack Path Correlation Engine (TIRAD-M19).

Strictly defensive, read-only graph modeling and remediation prioritization.
Correlates Active Directory, ADCS, GPO/SYSVOL, Kerberos, Hybrid Identity,
Domain Trusts, and Internal Network Segmentation evidence into multi-hop
attack paths with:
  - First-class evidence states: `observed`, `inferred`, `validated`
  - Non-starving global shortest-path search (immune to lexicographic starvation)
  - Cycle protection across nested groups and mutual trust/ACL loops
  - Zone-weighted blast radius and chokepoint remediation leverage
  - Offline, XSS-safe SVG visualizations and SHA-256-hashed JSON artifacts
"""

import hashlib
import html
import json
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from tirad.core.schema import Finding, FindingStatus
from tirad.core.vault import redact_obj, verify_no_unredacted_secrets

STATE_RANK: Dict[str, int] = {"inferred": 0, "observed": 1, "validated": 2}
RANK_STATE: Dict[int, str] = {0: "inferred", 1: "observed", 2: "validated"}
STATE_WEIGHT: Dict[str, float] = {"validated": 1.0, "observed": 0.92, "inferred": 0.72}

ZONE_WEIGHT: Dict[str, float] = {
    "tier0": 10.0,
    "cloud_tier0": 9.8,
    "backup": 9.8,
    "virtualization": 9.7,
    "payment_zone": 9.7,
    "finance": 9.6,
    "database": 9.5,
    "crown_jewel": 9.5,
    "erp": 9.4,
    "management_plane": 8.6,
    "server_zone": 6.8,
    "dmz": 5.5,
    "external_trust": 7.5,
    "corp_user": 4.0,
}

CRITICAL_ZONES = {
    "tier0", "cloud_tier0", "backup", "virtualization",
    "payment_zone", "finance", "database", "crown_jewel", "erp",
}

TIER0_TOKENS = (
    "domain admins", "enterprise admins", "schema admins",
    "administrators", "krbtgt", "adminsdholder", "domain controllers",
    "tier-0", "tier0", "global admins", "zone:tier0", "zone:crown_jewel",
    "zone:payment_zone", "zone:backup", "zone:virtualization",
    "zone:finance", "zone:database", "zone:erp",
)

ENTRY_TOKENS = (
    "zone:corp_user", "zone:dmz", "domain users", "authenticated domain user",
    "authenticated users", "everyone", "internal lan position", "unauthenticated lan",
    "trusted domain:",
)


def _norm_state(raw: Any) -> str:
    val = str(getattr(raw, "value", raw) or "inferred").strip().lower()
    if val in STATE_RANK:
        return val
    # Map legacy labels safely if encountered in imported data.
    if val == "confirmed":
        return "observed"
    if val in ("probable", "potential"):
        return "inferred"
    return "inferred"


def _infer_node_zone(node_name: str, explicit_zone: str = "") -> str:
    if explicit_zone and explicit_zone.strip().lower() in ZONE_WEIGHT:
        return explicit_zone.strip().lower()
    low = str(node_name or "").strip().lower()
    if "entra global admins" in low or "cloud_tier0" in low:
        return "cloud_tier0"
    if any(tok in low for tok in ("backup", "veeam", "bkp", "commvault")):
        return "backup"
    if any(tok in low for tok in ("esxi", "vcenter", "hyperv", "virtualization")):
        return "virtualization"
    if "payment" in low:
        return "payment_zone"
    if any(tok in low for tok in ("finance", "treasury", "payroll")):
        return "finance"
    if any(tok in low for tok in ("erp", "sap")):
        return "erp"
    if any(tok in low for tok in ("database", "sql01", "oracle", "postgres")):
        return "database"
    if "crown_jewel" in low:
        return "crown_jewel"
    if any(tok in low for tok in ("domain admins", "enterprise admins", "schema admins", "krbtgt", "adminsdholder", "domain controllers", "tier-0", "zone:tier0", "dc=", "local administrators")):
        return "tier0"
    if "trusted domain:" in low:
        return "external_trust"
    if any(tok in low for tok in ("mgmt", "jump", "management_plane")):
        return "management_plane"
    if "dmz" in low:
        return "dmz"
    if any(tok in low for tok in ("corp_user", "domain users", "authenticated", "everyone", "lan", "ws_")):
        return "corp_user"
    return "server_zone"


def _is_critical_target(node_name: str, zone: str) -> bool:
    low = str(node_name or "").strip().lower()
    if zone in CRITICAL_ZONES:
        return True
    return any(tok in low for tok in TIER0_TOKENS)


def _is_preferred_entry(node_name: str) -> bool:
    low = str(node_name or "").strip().lower()
    return any(tok in low for tok in ENTRY_TOKENS)


def _node_key(name: str) -> str:
    return str(name or "").strip()


class _EdgeAccumulator:
    """Deduplicates graph edges, preserving strongest evidence state & unioned evidence_refs."""

    def __init__(self) -> None:
        self._edges: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def add(
        self,
        source: str,
        relation: str,
        target: str,
        *,
        evidence_state: str = "inferred",
        evidence_ref: str = "",
        source_zone: str = "",
        target_zone: str = "",
        plane: str = "ad",
    ) -> None:
        s, r, t = _node_key(source), _node_key(relation), _node_key(target)
        if not s or not t or not r or s.lower() == t.lower():
            return
        st = _norm_state(evidence_state)
        key = (s, r, t)
        ref = str(evidence_ref or r).strip()
        if key not in self._edges:
            self._edges[key] = {
                "source": s,
                "relation": r,
                "target": t,
                "evidence_state": st,
                "evidence_refs": [ref] if ref else [],
                "source_zone": _infer_node_zone(s, source_zone),
                "target_zone": _infer_node_zone(t, target_zone),
                "plane": plane,
            }
        else:
            existing = self._edges[key]
            if STATE_RANK[st] > STATE_RANK[existing["evidence_state"]]:
                existing["evidence_state"] = st
            if ref and ref not in existing["evidence_refs"]:
                existing["evidence_refs"].append(ref)

    def finalize(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for e in self._edges.values():
            refs = sorted(e["evidence_refs"])
            out.append({
                "source": e["source"],
                "relation": e["relation"],
                "target": e["target"],
                "evidence_state": e["evidence_state"],
                "evidence_ref": ",".join(refs),
                "evidence_refs": refs,
                "source_zone": e["source_zone"],
                "target_zone": e["target_zone"],
                "plane": e["plane"],
            })
        out.sort(key=lambda x: (x["source"], x["relation"], x["target"]))
        return out


def build_attack_graph(
    *,
    acl_graph: Optional[Dict[str, Any]] = None,
    segmentation_edges: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Finding]] = None,
    assets: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build a unified, deduplicated cross-plane Network + Active Directory attack graph."""
    acc = _EdgeAccumulator()
    asset_zone_by_name: Dict[str, str] = {}
    for a in assets or []:
        if not isinstance(a, dict):
            continue
        z = str(a.get("zone") or "").strip().lower()
        for k in ("hostname", "ip"):
            val = str(a.get(k) or "").strip().lower()
            if val and z:
                asset_zone_by_name[val] = z

    def _zone_for(name: str) -> str:
        low = str(name or "").strip().lower()
        return asset_zone_by_name.get(low) or _infer_node_zone(name)

    # 1. AD ACL & nested-group edges
    for e in (acl_graph or {}).get("edges") or []:
        if isinstance(e, dict):
            src, tgt = str(e.get("source") or ""), str(e.get("target") or "")
            acc.add(
                src, str(e.get("relation") or "Control"), tgt,
                evidence_state=_norm_state(e.get("evidence_state") or e.get("confidence") or "observed"),
                evidence_ref=str(e.get("evidence_ref") or "AD-ACL"),
                source_zone=_zone_for(src), target_zone=_zone_for(tgt), plane="ad",
            )

    # 2. Network segmentation east-west reachability edges
    has_corp_to_critical_net = False
    for e in segmentation_edges or []:
        if isinstance(e, dict):
            src, tgt = str(e.get("source") or ""), str(e.get("target") or "")
            acc.add(
                src, str(e.get("relation") or "NetReachable"), tgt,
                evidence_state=_norm_state(e.get("evidence_state") or "observed"),
                evidence_ref=str(e.get("evidence_ref") or "TIRNET-SEG-001"),
                source_zone=_zone_for(src), target_zone=_zone_for(tgt), plane="network",
            )
            if "zone:corp_user" in src.lower() or "zone:dmz" in src.lower():
                has_corp_to_critical_net = True

    if has_corp_to_critical_net:
        acc.add(
            "Zone:corp_user", "NetworkPivot", "Internal LAN Position",
            evidence_state="observed", evidence_ref="TIRNET-SEG-001",
            source_zone="corp_user", target_zone="corp_user", plane="network",
        )

    # 3. Synthesize cross-plane edges from actionable Fail findings
    f_list = list(findings or [])
    fail_ids = {f.finding_id for f in f_list if f.status == FindingStatus.FAIL}
    has_relay_sink = bool({"TIRNET-NTLM-002", "TIRAD-LDAP-002", "TIRAD-LDAP-003", "TIRAD-ADCS-005"} & fail_ids)

    for f in f_list:
        if f.status != FindingStatus.FAIL:
            continue
        fid = str(f.finding_id).upper()
        st = _norm_state(f.evidence_state)
        ev = f.evidence if isinstance(f.evidence, dict) else {}

        if fid == "TIRAD-ADCS-001":
            for tpl in ev.get("esc1_templates") or []:
                tname = str(tpl.get("template") or "ESC1-Template")
                tnode = f"ADCS-Template:{tname}"
                for p in tpl.get("low_priv_enrollees") or ["Domain Users"]:
                    acc.add(str(p), "ADCS:EnrollESC1", tnode, evidence_state=st, evidence_ref=fid, plane="adcs")
                acc.add(tnode, "ADCS:SANAuthEscalation", "Tier-0: Domain Admins", evidence_state=st, evidence_ref=fid, target_zone="tier0", plane="adcs")
        elif fid == "TIRAD-ADCS-002":
            for tpl in ev.get("templates") or []:
                tname = str(tpl.get("template") or "ESC2/3-Template")
                cls = str(tpl.get("class") or "ESC2/3")
                tnode = f"ADCS-Template:{tname}"
                for p in tpl.get("low_priv_enrollees") or ["Domain Users"]:
                    acc.add(str(p), f"ADCS:Enroll{cls}", tnode, evidence_state=st, evidence_ref=fid, plane="adcs")
                acc.add(tnode, f"ADCS:{cls}Escalation", "Tier-0: Domain Admins", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="adcs")
        elif fid == "TIRAD-ADCS-003":
            for ace in ev.get("template_acls") or []:
                tname = str(ace.get("template") or "Template")
                tnode = f"ADCS-Template:{tname}"
                acc.add(str(ace.get("principal") or "Domain Users"), f"ADCS:ESC4({ace.get('right', 'Write')})", tnode, evidence_state=st, evidence_ref=fid, plane="adcs")
                acc.add(tnode, "ADCS:ModifyToESC1", "Tier-0: Domain Admins", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="adcs")
        elif fid == "TIRAD-ADCS-004":
            for issue in ev.get("ca_issues") or []:
                ca_name = str(issue.get("ca") or "EnterpriseCA")
                acc.add("Domain Users", f"ADCS:CA({ca_name})", "Tier-0: Domain Admins", evidence_state=st, evidence_ref=fid, target_zone="tier0", plane="adcs")
        elif fid == "TIRAD-ADCS-005":
            for ep in ev.get("endpoints") or []:
                ca_name = str(ep.get("ca") or "EnterpriseCA")
                acc.add("Internal LAN Position", f"ADCS:ESC8RelayRisk({ca_name})", "Tier-0: Domain Admins", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="cross")
        elif fid == "TIRAD-ADCS-006":
            acc.add("Domain Users", "ADCS:ESC9-16HardeningGap", "Tier-0: Domain Admins", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="adcs")
        elif fid == "TIRAD-KRB-001":
            for a in ev.get("exposed_spn_accounts") or []:
                acct = str(a.get("account") or "svc_spn")
                acc.add("Authenticated Domain User", "KerberoastRisk(SPN)", acct, evidence_state=st, evidence_ref=fid, plane="ad")
                if a.get("privileged"):
                    acc.add(acct, "PrivilegedAccount", "Tier-0: Domain Admins", evidence_state=st, evidence_ref=fid, target_zone="tier0", plane="ad")
        elif fid == "TIRAD-KRB-002":
            for a in ev.get("asrep_accounts") or []:
                acct = str(a.get("account") or "asrep_user")
                acc.add("Internal LAN Position", "ASREPRisk(NoPreAuth)", acct, evidence_state=st, evidence_ref=fid, plane="ad")
                if a.get("privileged"):
                    acc.add(acct, "PrivilegedAccount", "Tier-0: Domain Admins", evidence_state=st, evidence_ref=fid, target_zone="tier0", plane="ad")
        elif fid == "TIRAD-GPO-001":
            for g in ev.get("gpo_acls") or []:
                gname = f"GPO:{g.get('gpo') or 'Policy'}"
                acc.add(str(g.get("principal") or "Helpdesk"), f"GPOWrite({g.get('right', 'Write')})", gname, evidence_state=st, evidence_ref=fid, plane="gpo")
                tgt = "Tier-0: Domain Controllers" if g.get("linked_tier0") else "Server Zone"
                acc.add(gname, "AppliesPolicyTo", tgt, evidence_state=st, evidence_ref=fid, target_zone="tier0" if g.get("linked_tier0") else "server_zone", plane="gpo")
        elif fid == "TIRAD-GPO-002":
            acc.add("Authenticated Domain User", "SYSVOL:GPP(cpassword)", "Tier-0: Local Administrators", evidence_state=st, evidence_ref=fid, target_zone="tier0", plane="gpo")
        elif fid == "TIRAD-POSTURE-005":
            for h in ev.get("unconstrained") or []:
                acc.add(str(h), "UnconstrainedDelegation", "Tier-0: Domain Admins", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="ad")
            for h in ev.get("protocol_transition") or []:
                acc.add(str(h), "S4U2SelfDelegation", "Tier-0: Domain Controllers", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="ad")
        elif fid == "TIRAD-POSTURE-006":
            for tr in ev.get("risky_trusts") or []:
                partner = str(tr.get("partner") or "external.local")
                acc.add(f"Trusted Domain:{partner}", "TrustNoSIDFiltering", "Tier-0: Domain Admins", evidence_state="inferred", evidence_ref=fid, source_zone="external_trust", target_zone="tier0", plane="trust")
        elif fid == "TIRAD-POSTURE-011" and has_relay_sink:
            for h in ev.get("hosts") or []:
                hn = str(h.get("hostname") or "dc")
                acc.add("Internal LAN Position", f"CoercionSurface({hn})", "Tier-0: Domain Controllers", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="cross")
        elif fid == "TIRAD-ENTRA-001":
            tenant = str(ev.get("tenant") or "entra-tenant")
            acc.add("Tier-0: Domain Admins", f"HybridSyncRisk({tenant})", "Tier-0: Entra Global Admins", evidence_state="inferred", evidence_ref=fid, target_zone="cloud_tier0", plane="hybrid")
        elif fid == "TIRNET-NTLM-002":
            if ev.get("ldap_signing_or_cbt_gaps"):
                acc.add("Internal LAN Position", "NTLMRelaySurface(LDAP/CBT)", "Tier-0: Domain Controllers", evidence_state="inferred", evidence_ref=fid, target_zone="tier0", plane="cross")
            elif ev.get("unsigned_smb_hosts"):
                acc.add("Internal LAN Position", "NTLMRelaySurface(SMB)", "Server Zone", evidence_state="inferred", evidence_ref=fid, target_zone="server_zone", plane="network")
        elif fid == "TIRNET-DNS-001":
            acc.add("Internal LAN Position", "MulticastNameRisk(LLMNR/NBT-NS)", "Authenticated Domain User", evidence_state="inferred", evidence_ref=fid, source_zone="corp_user", target_zone="corp_user", plane="network")

    edges = acc.finalize()
    nodes_map: Dict[str, Dict[str, Any]] = {}
    for e in edges:
        for name, z in ((e["source"], e["source_zone"]), (e["target"], e["target_zone"])):
            if name not in nodes_map:
                nodes_map[name] = {
                    "id": name,
                    "zone": z,
                    "is_critical_target": _is_critical_target(name, z),
                    "is_entry_candidate": _is_preferred_entry(name),
                }

    return {
        "schema": "tirad.attack_graph.v1",
        "nodes": [nodes_map[k] for k in sorted(nodes_map)],
        "edges": edges,
        "node_count": len(nodes_map),
        "edge_count": len(edges),
    }


def _compute_path_risk_weight(target_zone: str, hop_count: int, evidence_state: str) -> float:
    base = ZONE_WEIGHT.get(target_zone, 7.0)
    decay = 1.0 / (1.0 + 0.12 * max(0, hop_count - 1))
    conf = STATE_WEIGHT.get(evidence_state, 0.72)
    return round(max(0.1, min(10.0, base * decay * conf)), 2)


def correlate_attack_paths(
    *,
    acl_graph: Optional[Dict[str, Any]] = None,
    segmentation_edges: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Finding]] = None,
    assets: Optional[List[Dict[str, Any]]] = None,
    graph: Optional[Dict[str, Any]] = None,
    max_depth: int = 6,
    max_paths: int = 50,
    max_expansions: int = 20000,
    max_queue_size: int = 50000,
    max_seconds: float = 15.0,
) -> Dict[str, Any]:
    """
    Compute non-starving shortest multi-hop paths from non-critical principals
    to Tier-0 / Crown-Jewel / Cloud Tier-0 targets, plus weighted chokepoints.
    """
    t0 = time.perf_counter()
    g = graph if graph is not None else build_attack_graph(
        acl_graph=acl_graph,
        segmentation_edges=segmentation_edges,
        findings=findings,
        assets=assets,
    )
    edges: List[Dict[str, Any]] = list(g.get("edges") or [])
    nodes_by_id: Dict[str, Dict[str, Any]] = {n["id"]: n for n in (g.get("nodes") or [])}

    adj: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in edges:
        adj[e["source"]].append(e)

    start_nodes = [
        n["id"] for n in g.get("nodes") or []
        if not n["is_critical_target"] and n["id"] in adj
    ]

    queue: deque[Tuple[str, List[Dict[str, Any]], Set[str]]] = deque()
    for s in sorted(start_nodes):
        queue.append((s, [], {s}))

    raw_paths: List[Dict[str, Any]] = []
    seen_signatures: Set[Tuple[str, ...]] = set()
    best_depth_per_pair: Dict[Tuple[str, str], int] = {}
    best_depth_per_start_node: Dict[Tuple[str, str], int] = {}
    expansions = 0
    truncated = False
    truncation_reason = ""

    while queue:
        if expansions >= max_expansions:
            truncated = True
            truncation_reason = "max_expansions_reached"
            break
        if (time.perf_counter() - t0) >= max_seconds:
            truncated = True
            truncation_reason = "max_seconds_reached"
            break
        curr, trail, on_path = queue.popleft()
        if len(trail) >= max_depth:
            continue
        expansions += 1
        start = trail[0]["source"] if trail else curr

        for e in adj.get(curr, []):
            nxt = e["target"]
            if nxt in on_path:
                continue  # Cycle protection
            step = {
                "source": e["source"],
                "relation": e["relation"],
                "target": nxt,
                "evidence_state": e["evidence_state"],
                "evidence_ref": e["evidence_ref"],
                "plane": e.get("plane", "ad"),
            }
            new_trail = trail + [step]
            hop_len = len(new_trail)
            nxt_meta = nodes_by_id.get(nxt) or {"zone": _infer_node_zone(nxt), "is_critical_target": False}

            if nxt_meta["is_critical_target"]:
                pair = (start, nxt)
                prev_best = best_depth_per_pair.get(pair)
                if prev_best is not None and hop_len > prev_best:
                    continue
                sig = tuple(f"{h['source']}|{h['relation']}|{h['target']}" for h in new_trail)
                if sig in seen_signatures:
                    continue
                seen_signatures.add(sig)
                best_depth_per_pair[pair] = hop_len if prev_best is None else min(prev_best, hop_len)

                min_rank = min(STATE_RANK.get(h["evidence_state"], 0) for h in new_trail)
                p_state = RANK_STATE[min_rank]
                tgt_zone = str(nxt_meta["zone"])
                r_weight = _compute_path_risk_weight(tgt_zone, hop_len, p_state)
                raw_paths.append({
                    "entry_principal": start,
                    "tier0_target": nxt,
                    "target_zone": tgt_zone,
                    "hop_count": hop_len,
                    "evidence_state": p_state,
                    "risk_weight": r_weight,
                    "planes": sorted({h["plane"] for h in new_trail}),
                    "hops": new_trail,
                    "path_summary": " -> ".join([start] + [f"[{h['relation']}] {h['target']}" for h in new_trail]),
                })
            elif hop_len < max_depth:
                # Prune strictly longer subpaths to the same intermediate node from the same entry
                sn_key = (start, nxt)
                prev_sn = best_depth_per_start_node.get(sn_key)
                if prev_sn is not None and hop_len > prev_sn:
                    continue
                best_depth_per_start_node[sn_key] = hop_len if prev_sn is None else min(prev_sn, hop_len)
                if len(queue) >= max_queue_size:
                    truncated = True
                    truncation_reason = "max_queue_size_reached"
                    continue
                queue.append((nxt, new_trail, on_path | {nxt}))

    # Prioritize highest risk weight, shortest hop count, strongest evidence state.
    raw_paths.sort(key=lambda p: (-p["risk_weight"], p["hop_count"], -STATE_RANK.get(p["evidence_state"], 0), p["entry_principal"], p["tier0_target"]))
    selected_paths = raw_paths[:max_paths]

    for idx, p in enumerate(selected_paths, start=1):
        p["path_id"] = f"AP-{idx:04d}"

    # Compute weighted chokepoint leverage over selected paths.
    cp_stats: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for p in selected_paths:
        for h in p["hops"]:
            ek = (h["source"], h["relation"], h["target"])
            rec = cp_stats.setdefault(ek, {
                "source": h["source"],
                "relation": h["relation"],
                "target": h["target"],
                "evidence_state": h["evidence_state"],
                "evidence_refs": set(),
                "paths_broken_if_remediated": 0,
                "weighted_leverage": 0.0,
                "path_ids": [],
                "target_zones_protected": set(),
            })
            rec["paths_broken_if_remediated"] += 1
            rec["weighted_leverage"] = round(rec["weighted_leverage"] + float(p["risk_weight"]), 2)
            rec["path_ids"].append(p["path_id"])
            rec["target_zones_protected"].add(p["target_zone"])
            for r in str(h.get("evidence_ref") or "").split(","):
                if r.strip():
                    rec["evidence_refs"].add(r.strip())

    chokepoints_raw = sorted(
        cp_stats.values(),
        key=lambda c: (-c["weighted_leverage"], -c["paths_broken_if_remediated"], c["source"], c["relation"], c["target"]),
    )[:20]
    chokepoints: List[Dict[str, Any]] = []
    for idx, c in enumerate(chokepoints_raw, start=1):
        chokepoints.append({
            "chokepoint_id": f"CP-{idx:04d}",
            "source": c["source"],
            "relation": c["relation"],
            "target": c["target"],
            "evidence_state": c["evidence_state"],
            "evidence_refs": sorted(c["evidence_refs"]),
            "paths_broken_if_remediated": c["paths_broken_if_remediated"],
            "weighted_leverage": c["weighted_leverage"],
            "path_ids": c["path_ids"][:20],
            "target_zones_protected": sorted(c["target_zones_protected"]),
        })

    by_state = {"validated": 0, "observed": 0, "inferred": 0}
    zone_exposure: Dict[str, int] = defaultdict(int)
    for p in selected_paths:
        by_state[p["evidence_state"]] = by_state.get(p["evidence_state"], 0) + 1
        zone_exposure[p["target_zone"]] += 1

    analysis: Dict[str, Any] = {
        "schema": "tirad.attack_paths.m19.v1",
        "engine": "TIRAD-M19",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_nodes": g["node_count"],
        "total_edges": g["edge_count"],
        "total_discovered_paths": len(raw_paths),
        "tier0_path_count": len(selected_paths),
        "validated_path_count": by_state["validated"],
        "observed_path_count": by_state["observed"],
        "inferred_path_count": by_state["inferred"],
        "blast_radius": {
            "entry_principals_reaching_critical": len({p["entry_principal"] for p in selected_paths}),
            "critical_targets_exposed": len({p["tier0_target"] for p in selected_paths}),
            "shortest_hop_count": min((p["hop_count"] for p in selected_paths), default=0),
            "zone_exposure": dict(sorted(zone_exposure.items())),
        },
        "chokepoints": chokepoints,
        "paths": selected_paths,
        "graph_edges": edges,
        "limits": {
            "max_depth": max_depth,
            "max_paths": max_paths,
            "max_expansions": max_expansions,
            "max_queue_size": max_queue_size,
            "max_seconds": max_seconds,
            "expansions_used": expansions,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "truncated": truncated,
            "truncation_reason": truncation_reason,
        },
    }
    return analysis


def link_attack_paths_to_findings(
    findings: List[Finding],
    analysis: Dict[str, Any],
) -> List[Finding]:
    """Attach exact AP-xxxx references & graph metrics onto every participating Finding."""
    paths = list(analysis.get("paths") or [])
    chokepoints = list(analysis.get("chokepoints") or [])

    for f in findings:
        fid = str(f.finding_id).upper()
        matched_paths: List[Dict[str, Any]] = []
        matched_cps: List[str] = []

        for p in paths:
            hit = any(
                fid == tok.strip().upper()
                for h in p.get("hops") or []
                for tok in str(h.get("evidence_ref") or "").split(",")
            )
            if hit:
                matched_paths.append(p)
        for cp in chokepoints:
            if any(fid == str(r).upper() for r in cp.get("evidence_refs") or []):
                matched_cps.append(str(cp["chokepoint_id"]))

        if matched_paths:
            f.attack_path_ref = ",".join(p["path_id"] for p in matched_paths[:6])
            f.evidence["attack_path_metrics"] = {
                "path_count": len(matched_paths),
                "shortest_hop_count": min(int(p["hop_count"]) for p in matched_paths),
                "max_path_risk_weight": max(float(p["risk_weight"]) for p in matched_paths),
                "target_zones": sorted({str(p["target_zone"]) for p in matched_paths}),
                "chokepoint_ids": matched_cps[:5],
                "is_chokepoint": len(matched_cps) > 0,
            }
            f.refresh_evidence_hash()
        elif not f.attack_path_ref:
            f.attack_path_ref = "NONE"
    return findings


def _state_color(state: str) -> Tuple[str, str]:
    if state == "validated":
        return "#dcfce7", "#166534"
    if state == "observed":
        return "#fee2e2", "#991b1b"
    return "#e2e8f0", "#334155"


def render_chokepoint_svg(analysis: Dict[str, Any]) -> str:
    """Render offline, XSS-safe SVG ranking top TIRAD-M19 remediation chokepoints."""
    chokes = list((analysis or {}).get("chokepoints") or [])[:12]
    if not chokes:
        return ""
    w, row_h = 960, 48
    h = max(110, 56 + len(chokes) * row_h)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'style="width:100%;max-width:{w}px;height:auto;background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;">',
        '<text x="16" y="26" font-family="Segoe UI,Arial,sans-serif" font-size="13" font-weight="700" fill="#0f172a">'
        'TIRAD-M19 Tier-0 &amp; Crown-Jewel Chokepoints (Remediation Leverage)</text>',
        '<text x="16" y="42" font-family="Segoe UI,Arial,sans-serif" font-size="10" fill="#475569">'
        f'Paths: {int(analysis.get("tier0_path_count", 0))} '
        f'(validated={int(analysis.get("validated_path_count", 0))}, '
        f'observed={int(analysis.get("observed_path_count", 0))}, '
        f'inferred={int(analysis.get("inferred_path_count", 0))})</text>',
    ]
    for idx, c in enumerate(chokes):
        y = 52 + idx * row_h
        src = html.escape(str(c["source"])[:24])
        rel = html.escape(str(c["relation"])[:24])
        dst = html.escape(str(c["target"])[:24])
        st = str(c.get("evidence_state") or "inferred")
        bg, fg = _state_color(st)
        cnt = int(c["paths_broken_if_remediated"])
        lev = float(c["weighted_leverage"])
        parts.append(
            f'<rect x="16" y="{y}" width="928" height="36" rx="6" fill="#ffffff" stroke="#cbd5e1"/>'
            f'<text x="26" y="{y + 22}" font-family="Segoe UI,Arial,sans-serif" font-size="11" fill="#0f172a">'
            f'<b>{html.escape(c["chokepoint_id"])}</b> {src} --[{rel}]--&gt; {dst}</text>'
            f'<rect x="650" y="{y + 7}" width="84" height="22" rx="4" fill="{bg}" stroke="{fg}"/>'
            f'<text x="692" y="{y + 22}" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="{fg}">{html.escape(st)}</text>'
            f'<rect x="744" y="{y + 7}" width="190" height="22" rx="4" fill="#fef2f2" stroke="#ef4444"/>'
            f'<text x="839" y="{y + 22}" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="#991b1b">'
            f'Breaks {cnt} path(s) | Lev {lev:.1f}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_topology_svg(analysis: Dict[str, Any]) -> str:
    """Render offline, XSS-safe layered SVG of top shortest attack paths."""
    paths = list((analysis or {}).get("paths") or [])[:10]
    if not paths:
        return ""
    entries = sorted({p["entry_principal"] for p in paths})
    mids = sorted({
        h["target"] for p in paths for h in p["hops"][:-1]
        if h["target"] not in entries
    })[:12]
    targets = sorted({p["tier0_target"] for p in paths})

    max_rows = max(len(entries), len(mids), len(targets), 1)
    w, h = 980, max(220, 90 + max_rows * 52)
    coords: Dict[str, Tuple[int, int]] = {}

    def _layout(items: List[str], x: int) -> None:
        step = (h - 90) / max(len(items), 1)
        for i, name in enumerate(items):
            coords[name] = (x, int(68 + i * step + step / 2))

    _layout(entries, 120)
    _layout(mids, 490)
    _layout(targets, 850)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'style="width:100%;max-width:{w}px;height:auto;background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;">',
        '<text x="18" y="26" font-family="Segoe UI,Arial,sans-serif" font-size="13" font-weight="700" fill="#0f172a">'
        'TIRAD-M19 Top Attack Paths (Solid=Observed/Validated, Dashed=Inferred)</text>',
        '<text x="120" y="48" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="#475569">ENTRY PRINCIPALS / ZONES</text>',
        '<text x="490" y="48" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="#475569">PIVOT OBJECTS</text>',
        '<text x="850" y="48" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" font-weight="700" fill="#991b1b">TIER-0 / CROWN JEWELS</text>',
    ]

    drawn_edges: Set[Tuple[str, str]] = set()
    for p in paths:
        for h_step in p["hops"]:
            s, t = h_step["source"], h_step["target"]
            if s in coords and t in coords and (s, t) not in drawn_edges:
                drawn_edges.add((s, t))
                x1, y1 = coords[s]
                x2, y2 = coords[t]
                st = h_step["evidence_state"]
                stroke = "#16a34a" if st == "validated" else ("#dc2626" if st == "observed" else "#64748b")
                dash = ' stroke-dasharray="5,4"' if st == "inferred" else ""
                parts.append(f'<line x1="{x1 + 92}" y1="{y1}" x2="{x2 - 92}" y2="{y2}" stroke="{stroke}" stroke-width="1.6"{dash}/>')

    for name, (x, y) in coords.items():
        if name in targets:
            fill, stroke = "#fee2e2", "#dc2626"
        elif name in entries:
            fill, stroke = "#e0f2fe", "#0284c7"
        else:
            fill, stroke = "#f1f5f9", "#475569"
        label = html.escape(str(name)[:26])
        parts.append(
            f'<rect x="{x - 92}" y="{y - 16}" width="184" height="32" rx="6" fill="{fill}" stroke="{stroke}"/>'
            f'<text x="{x}" y="{y + 4}" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="10" fill="#0f172a">{label}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def export_attack_path_artifacts(
    out_dir: Path,
    analysis: Dict[str, Any],
) -> Dict[str, Any]:
    """Write secret-redacted, SHA-256-hashed attack_paths.json and XSS-safe SVG artifacts."""
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)

    clean_payload = redact_obj(dict(analysis))
    ok_clean, leaks = verify_no_unredacted_secrets(clean_payload)
    if not ok_clean:
        raise RuntimeError(f"Unredacted secret(s) detected in attack-path output: {leaks}")

    clean_payload.pop("sha256", None)
    raw = json.dumps(clean_payload, indent=2, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    clean_payload["sha256"] = digest
    final_bytes = json.dumps(clean_payload, indent=2, sort_keys=True).encode("utf-8")

    json_p = out_p / "attack_paths.json"
    json_p.write_bytes(final_bytes)

    cp_svg = render_chokepoint_svg(clean_payload)
    cp_svg_p = out_p / "attack_paths_chokepoints.svg"
    if cp_svg:
        cp_svg_p.write_text(cp_svg, encoding="utf-8")

    topo_svg = render_topology_svg(clean_payload)
    topo_svg_p = out_p / "attack_paths_topology.svg"
    if topo_svg:
        topo_svg_p.write_text(topo_svg, encoding="utf-8")

    return {
        "attack_paths_json": str(json_p),
        "content_sha256": digest,
        "file_sha256": hashlib.sha256(final_bytes).hexdigest(),
        "chokepoint_svg": str(cp_svg_p) if cp_svg else None,
        "topology_svg": str(topo_svg_p) if topo_svg else None,
    }
