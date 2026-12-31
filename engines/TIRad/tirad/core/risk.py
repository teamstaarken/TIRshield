from __future__ import annotations

"""
TIRad v1.0.0 Business-Aware 7-Factor Risk Scoring Engine.

Replaces flat severity scoring with deterministic contextual scoring incorporating:
  1. CVSS base score
  2. Business critical zone weight (tier0, cloud_tier0, payment_zone, crown_jewel, ...)
  3. Asset criticality multiplier
  4. Network exposure multiplier (including flat east-west segmentation awareness)
  5. Per-finding TIRAD-M19 attack-path hop-distance & chokepoint leverage boost
  6. Evidence-state confidence weight (`validated` > `observed` > `inferred`)
  7. Bounded compensating controls (max 35% reduction; never zeroes out real risk)
"""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Finding, FindingStatus

SEVERITY_BASE_CVSS: Dict[str, float] = {
    "critical": 9.4,
    "high": 7.8,
    "medium": 5.3,
    "low": 3.1,
    "info": 0.0,
}

ZONE_MULTIPLIERS: Dict[str, float] = {
    "tier0": 1.30,
    "cloud_tier0": 1.28,
    "backup": 1.28,
    "virtualization": 1.27,
    "payment_zone": 1.26,
    "finance": 1.25,
    "database": 1.24,
    "crown_jewel": 1.24,
    "erp": 1.23,
    "management_plane": 1.15,
    "external_trust": 1.12,
    "server_zone": 1.00,
    "dmz": 0.92,
    "corp_user": 0.80,
}

CRITICAL_ZONES_SET = {
    "tier0", "cloud_tier0", "backup", "virtualization",
    "payment_zone", "finance", "database", "crown_jewel", "erp",
}

CRITICALITY_MULTIPLIERS: Dict[str, float] = {
    "critical": 1.15,
    "tier0": 1.15,
    "high": 1.08,
    "medium": 1.00,
    "low": 0.85,
}

EXPOSURE_MULTIPLIERS: Dict[str, float] = {
    "external": 1.20,
    "dmz": 1.12,
    "flat_east_west": 1.10,
    "internal": 1.00,
    "segmented": 0.85,
    "localhost": 0.70,
}

EVIDENCE_STATE_WEIGHTS: Dict[str, float] = {
    "validated": 1.00,
    "observed": 0.92,
    "inferred": 0.75,
}

COMPENSATING_CONTROL_REDUCTION: Dict[str, float] = {
    "mfa_enforced": 0.12,
    "network_segmentation": 0.10,
    "edr_monitored": 0.08,
    "privileged_access_workstation": 0.10,
    "smb_signing_enforced": 0.08,
    "ldap_channel_binding": 0.08,
    "protected_users_enforced": 0.08,
}

MAX_COMPENSATING_REDUCTION = 0.35


def _risk_band(score_10: float) -> str:
    if score_10 >= 8.5:
        return "Critical"
    if score_10 >= 6.5:
        return "High"
    if score_10 >= 4.0:
        return "Medium"
    if score_10 > 0.0:
        return "Low"
    return "Info"


def _index_assets(assets: Optional[List[Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    idx: Dict[str, Dict[str, Any]] = {}
    for a in assets or []:
        if not isinstance(a, dict):
            continue
        for k in ("ip", "hostname", "name"):
            val = str(a.get(k) or "").strip().lower()
            if val:
                idx[val] = a
    return idx


def _resolve_cvss(f: Finding) -> float:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    for k in ("cvss", "cvss_score", "cvss_v3"):
        if ev.get(k) is not None and str(ev.get(k)).strip() not in ("", "N/A"):
            try:
                return max(0.0, min(10.0, float(ev[k])))
            except (TypeError, ValueError):
                pass
    return SEVERITY_BASE_CVSS.get(f.severity.value.lower(), 0.0)


def _lookup_asset_meta(f: Finding, asset_idx: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    raw = str(f.asset or "").strip().lower()
    if raw in asset_idx:
        return asset_idx[raw]
    for key, meta in asset_idx.items():
        if key and key in raw:
            return meta
    return {}


def _resolve_path_and_chokepoint_boost(
    f: Finding,
    chokepoint_lookup: Dict[str, int],
) -> Tuple[float, List[str]]:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    boost = 0.0
    signals: List[str] = []

    if ev.get("in_cisa_kev") or ev.get("kev"):
        boost += 0.12
        signals.append("cisa_kev")
    try:
        epss = float(ev.get("epss_score") or ev.get("epss") or 0.0)
        if epss >= 0.5:
            boost += 0.08
            signals.append(f"high_epss({epss:.2f})")
    except (TypeError, ValueError):
        pass

    ap_metrics = ev.get("attack_path_metrics") or {}
    path_cnt = int(ap_metrics.get("path_count") or 0)
    shortest = int(ap_metrics.get("shortest_hop_count") or 0)
    if path_cnt > 0 and shortest > 0:
        if shortest == 1:
            boost += 0.22
        elif shortest == 2:
            boost += 0.15
        elif shortest == 3:
            boost += 0.10
        else:
            boost += 0.06
        signals.append(f"attack_path(hops={shortest},count={path_cnt})")

    max_broken = 0
    for cp_id in ap_metrics.get("chokepoint_ids") or []:
        max_broken = max(max_broken, int(chokepoint_lookup.get(str(cp_id), 0)))
    if max_broken > 0:
        cp_boost = min(0.15, 0.05 + 0.025 * max_broken)
        boost += cp_boost
        signals.append(f"chokepoint(breaks={max_broken})")

    if not signals:
        signals.append("standalone_config_exposure")

    return round(1.0 + min(0.45, boost), 3), signals


def score_findings_business_risk(
    findings: List[Finding],
    *,
    assets: Optional[List[Dict[str, Any]]] = None,
    attack_paths: Optional[Dict[str, Any]] = None,
    global_compensating_controls: Optional[List[str]] = None,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Score all findings using TIRad's 7-factor business-aware risk model and
    group actionable remediation priorities into execution waves.
    """
    asset_idx = _index_assets(assets)
    has_flat_seg = any(
        f.finding_id in ("TIRNET-SEG-001", "TIRNET-SEG-POL-001") and f.status == FindingStatus.FAIL
        for f in findings
    )
    chokepoint_lookup = {
        str(cp.get("chokepoint_id")): int(cp.get("paths_broken_if_remediated") or 0)
        for cp in ((attack_paths or {}).get("chokepoints") or [])
        if isinstance(cp, dict)
    }
    global_ctrls = {str(c).strip().lower() for c in (global_compensating_controls or []) if str(c).strip()}

    active_scores: List[float] = []
    zone_buckets: Dict[str, List[float]] = defaultdict(list)
    prioritized: List[Dict[str, Any]] = []
    wave1: List[Dict[str, Any]] = []
    wave2: List[Dict[str, Any]] = []
    wave3: List[Dict[str, Any]] = []

    for f in findings:
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        asset_meta = _lookup_asset_meta(f, asset_idx)

        zone = str(f.zone or asset_meta.get("zone") or ev.get("zone") or "server_zone").strip().lower()
        if zone not in ZONE_MULTIPLIERS:
            zone = "server_zone"
        f.zone = zone
        zone_mult = ZONE_MULTIPLIERS[zone]

        crit = str(ev.get("asset_criticality") or asset_meta.get("criticality") or (
            "critical" if zone in CRITICAL_ZONES_SET else "medium"
        )).strip().lower()
        crit_mult = CRITICALITY_MULTIPLIERS.get(crit, 1.0)

        exposure = str(ev.get("network_exposure") or (
            "flat_east_west" if has_flat_seg and zone in CRITICAL_ZONES_SET else "internal"
        )).strip().lower()
        exp_mult = EXPOSURE_MULTIPLIERS.get(exposure, 1.0)

        cvss = _resolve_cvss(f)
        path_mult, path_signals = _resolve_path_and_chokepoint_boost(f, chokepoint_lookup)
        ev_state = f.evidence_state.value
        conf_weight = EVIDENCE_STATE_WEIGHTS.get(ev_state, 0.75)

        local_ctrls = {str(c).strip().lower() for c in (ev.get("compensating_controls") or []) if str(c).strip()}
        applied_ctrls = sorted(global_ctrls | local_ctrls)
        reduction = min(
            MAX_COMPENSATING_REDUCTION,
            sum(COMPENSATING_CONTROL_REDUCTION.get(c, 0.05) for c in applied_ctrls),
        )

        if f.status != FindingStatus.FAIL:
            score_10 = 0.0
        else:
            raw = cvss * (zone_mult / 1.15) * crit_mult * exp_mult * path_mult * conf_weight
            score_10 = round(max(0.0, min(10.0, raw * (1.0 - reduction))), 2)

        band = _risk_band(score_10)
        f.risk_score_10 = score_10
        f.risk_band = band
        f.evidence["business_risk"] = {
            "score_10": score_10,
            "score_100": round(score_10 * 10.0, 1),
            "risk_band": band,
            "factors": {
                "cvss_base": cvss,
                "zone": zone,
                "zone_multiplier": zone_mult,
                "asset_criticality": crit,
                "criticality_multiplier": crit_mult,
                "network_exposure": exposure,
                "exposure_multiplier": exp_mult,
                "attack_path_multiplier": path_mult,
                "attack_path_signals": path_signals,
                "evidence_state": ev_state,
                "evidence_state_weight": conf_weight,
                "compensating_controls": applied_ctrls,
                "compensating_reduction": round(reduction, 3),
            },
        }
        f.refresh_evidence_hash()

        if f.status == FindingStatus.FAIL:
            active_scores.append(score_10)
            zone_buckets[zone].append(score_10)
            ap_metrics = ev.get("attack_path_metrics") or {}
            entry = {
                "finding_id": f.finding_id,
                "module": f.module,
                "title": f.title,
                "asset": f.asset,
                "zone": zone,
                "severity": f.severity.value,
                "evidence_state": ev_state,
                "attack_path_ref": f.attack_path_ref,
                "is_chokepoint": bool(ap_metrics.get("is_chokepoint")),
                "shortest_hop_count": int(ap_metrics.get("shortest_hop_count") or 0),
                "risk_score_10": score_10,
                "risk_score_100": round(score_10 * 10.0, 1),
                "risk_band": band,
            }
            prioritized.append(entry)
            if entry["is_chokepoint"] or (entry["shortest_hop_count"] == 1 and zone in ("tier0", "cloud_tier0", "payment_zone", "crown_jewel")) or score_10 >= 8.5:
                wave1.append(entry)
            elif score_10 >= 6.5:
                wave2.append(entry)
            else:
                wave3.append(entry)

    prioritized.sort(key=lambda x: (-x["risk_score_10"], -int(x["is_chokepoint"]), x["finding_id"]))
    wave1.sort(key=lambda x: (-x["risk_score_10"], x["finding_id"]))
    wave2.sort(key=lambda x: (-x["risk_score_10"], x["finding_id"]))
    wave3.sort(key=lambda x: (-x["risk_score_10"], x["finding_id"]))

    zone_breakdown = {
        z: {
            "fail_count": len(vals),
            "max_risk_10": max(vals),
            "avg_risk_10": round(sum(vals) / len(vals), 2),
        }
        for z, vals in sorted(zone_buckets.items())
    }
    max_risk = max(active_scores, default=0.0)
    summary = {
        "schema": "tirad.risk_summary.v1",
        "scored_findings_count": len(findings),
        "active_fail_count": len(active_scores),
        "max_risk_10": max_risk,
        "average_fail_risk_10": round(sum(active_scores) / len(active_scores), 2) if active_scores else 0.0,
        "overall_risk_band": _risk_band(max_risk),
        "flat_east_west_detected": has_flat_seg,
        "compensating_controls_applied": sorted(global_ctrls),
        "zone_risk_breakdown": zone_breakdown,
        "remediation_waves": {
            "wave_1_immediate_chokepoints_and_tier0": wave1[:20],
            "wave_2_high_priority": wave2[:20],
            "wave_3_hygiene_and_hardening": wave3[:20],
        },
        "top_prioritized_findings": prioritized[:15],
    }
    return findings, summary
