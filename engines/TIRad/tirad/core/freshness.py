from __future__ import annotations

"""
TIRad M29 (D1) — Category-Specific Evidence Freshness & Confidence Engine.

Uses distinct TTL policies per evidence category (network reachability expires
much faster than AD trusts or domain policy), records source authority,
collection vs source timestamps, engagement-config drift, and automatically
downgrades confidence/state when evidence expires or becomes inconsistent.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from tirad.core.schema import Confidence, EvidenceState, Finding

DEFAULT_FRESHNESS_POLICIES_DAYS: Dict[str, int] = {
    "TIRNET-DISC": 7,
    "TIRNET-SVC": 7,
    "TIRNET-SEG": 14,
    "TIRNET-SMB": 14,
    "TIRNET-TLS": 14,
    "TIRNET-NTLM": 14,
    "TIRNET-DNS": 14,
    "TIRNET-SNMP": 14,
    "TIRNET-PROTO": 14,
    "TIRNET-IPV6": 14,
    "TIRNET-EP": 14,
    "TIRAD-LDAP": 14,
    "TIRAD-ENTRA": 14,
    "TIRAD-ACL": 30,
    "TIRAD-ADCS": 30,
    "TIRAD-GPO": 30,
    "TIRAD-LAPS": 30,
    "TIRAD-KRB": 30,
    "TIRAD-AUTH": 30,
    "TIRAD-DRIFT": 30,
    "TIRAD-LIFE": 30,
    "TIRAD-POSTURE": 45,
    "TIRAD-TRUST": 60,
}

CONF_DOWNGRADE = {Confidence.HIGH: Confidence.MEDIUM, Confidence.MEDIUM: Confidence.LOW, Confidence.LOW: Confidence.LOW}


def _parse_dt(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return (dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        return None


def apply_evidence_freshness_policies(
    findings: List[Finding],
    *,
    policy_days: Optional[Dict[str, int]] = None,
    engagement_config_id: str = "",
    now_utc: Optional[datetime] = None,
) -> Tuple_Result:
    now = now_utc or datetime.now(timezone.utc)
    policies = {**DEFAULT_FRESHNESS_POLICIES_DAYS, **(policy_days or {})}

    stale_items: List[Dict[str, Any]] = []
    config_mismatches: List[str] = []
    downgraded = 0

    for f in findings:
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        ttl = int(policies.get(str(f.module or "").upper(), 30))
        src_ts = ev.get("source_timestamp_utc") or ev.get("collected_utc") or ev.get("timestamp_utc") or f.timestamp_utc
        collected_ts = ev.get("collected_utc") or f.timestamp_utc
        src_dt = _parse_dt(src_ts)
        age_days = round(max(0.0, (now - src_dt).total_seconds() / 86400.0), 2) if src_dt else None
        is_stale = (age_days is not None) and (age_days > float(ttl))
        severely_stale = (age_days is not None) and (age_days > float(ttl) * 2)

        ev_cfg = str(ev.get("engagement_config_id") or "")
        cfg_mismatch = bool(engagement_config_id and ev_cfg and ev_cfg != engagement_config_id)
        if cfg_mismatch:
            config_mismatches.append(f.finding_id)

        authority = str(ev.get("source_authority") or ("authoritative_live" if "live" in str(ev.get("detection_method", "")) else "offline_snapshot"))
        if is_stale or cfg_mismatch:
            f.confidence = CONF_DOWNGRADE.get(f.confidence, Confidence.LOW)
            downgraded += 1
            if severely_stale or cfg_mismatch:
                f.evidence_state = EvidenceState.INFERRED
            elif f.evidence_state == EvidenceState.VALIDATED:
                f.evidence_state = EvidenceState.OBSERVED
            stale_items.append({
                "finding_id": f.finding_id,
                "module": f.module,
                "asset": f.asset,
                "age_days": age_days,
                "ttl_days": ttl,
                "config_mismatch": cfg_mismatch,
            })

        ev["freshness"] = {
            "source_timestamp_utc": str(src_ts),
            "collected_timestamp_utc": str(collected_ts),
            "source_authority": authority,
            "asset_identity": f.asset,
            "evidence_dependencies": list(ev.get("evidence_dependencies") or []),
            "category_ttl_days": ttl,
            "age_days": age_days,
            "is_stale": is_stale,
            "severely_stale": severely_stale,
            "engagement_config_mismatch": cfg_mismatch,
        }
        f.evidence = ev
        f.refresh_evidence_hash()

    summary = {
        "schema": "tirad.evidence_freshness.v1",
        "evaluated_utc": now.isoformat(),
        "total_findings": len(findings),
        "stale_count": len(stale_items),
        "config_mismatch_count": len(config_mismatches),
        "confidence_downgraded_count": downgraded,
        "stale_items": stale_items[:30],
    }
    return findings, summary


Tuple_Result = tuple[List[Finding], Dict[str, Any]]
