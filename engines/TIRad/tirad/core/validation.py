from __future__ import annotations

"""
TIRad v1.0.0 Evidence-Based Validation Engine.

Classifies findings strictly into three canonical evidence states:
  - `validated` : corroborated by >=2 independent read-only methods/modules,
                  with zero conflicts and non-stale evidence
  - `observed`  : directly observed from a single authoritative read-only source
  - `inferred`  : correlated, indirect/nested, low-confidence, conflicted, or
                  severely stale evidence requiring fresh verification

Never performs active exploitation, coercion, credential dumping, or relay.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from tirad.core.provenance import count_independent_sources, is_independent_corroborator
from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus

DEFAULT_MAX_EVIDENCE_AGE_DAYS = 30

# Map check modules to independent evidence families for honest corroboration.
MODULE_FAMILY: Dict[str, str] = {
    "TIRAD-LDAP": "ldap_transport",
    "TIRAD-KRB": "kerberos_attr",
    "TIRAD-ACL": "ad_acl",
    "TIRAD-ADCS": "adcs_config",
    "TIRAD-GPO": "gpo_sysvol",
    "TIRAD-POSTURE": "ad_posture",
    "TIRAD-ENTRA": "entra_hybrid",
    "TIRAD-LIFE": "identity_lifecycle",
    "TIRNET-SMB": "smb_protocol",
    "TIRNET-TLS": "tls_protocol",
    "TIRNET-NTLM": "ntlm_correlation",
    "TIRNET-SVC": "service_probe",
    "TIRNET-SEG": "segmentation",
    "TIRNET-DNS": "dns_policy",
}

# Strict, evidence-backed corroboration only: never inflate unrelated posture
# or Kerberos checks simply because they share the same AD domain name.
CROSS_FAMILY_CORROBORATION: Dict[str, Set[str]] = {
    "smb_protocol": {"ntlm_correlation"},
    "ldap_transport": {"ntlm_correlation"},
    "adcs_config": {"ntlm_correlation"},
    "ntlm_correlation": {"smb_protocol", "ldap_transport", "adcs_config"},
}


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    txt = str(raw).strip()
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
        return (dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except ValueError:
        return None


def _family_for(f: Finding) -> str:
    return MODULE_FAMILY.get(str(f.module or "").upper(), str(f.module or f.finding_id).lower())


def _ntlm_finding_references_asset(f: Finding, ntlm_findings: List[Finding]) -> bool:
    """Confirm an NTLM correlation finding explicitly references this finding's host/endpoint."""
    ev_self = f.evidence if isinstance(f.evidence, dict) else {}
    host_tokens = {
        str(tok).strip().lower()
        for tok in (ev_self.get("hostname"), ev_self.get("target_ip"), f.asset)
        if tok and str(tok).strip()
    }
    for nf in ntlm_findings:
        nev = nf.evidence if isinstance(nf.evidence, dict) else {}
        if f.module == "TIRNET-SMB":
            refs = [str(x).strip().lower() for x in (nev.get("unsigned_smb_hosts") or [])]
            if any(r and any(r in ht or ht in r for ht in host_tokens) for r in refs):
                return True
        elif f.module == "TIRAD-LDAP" and f.finding_id in ("TIRAD-LDAP-002", "TIRAD-LDAP-003"):
            refs = [
                str(x.get("host") or "").strip().lower()
                for x in (nev.get("ldap_signing_or_cbt_gaps") or [])
                if isinstance(x, dict)
            ]
            if any(r and any(r in ht or ht in r for ht in host_tokens) for r in refs):
                return True
        elif f.module == "TIRAD-ADCS" and f.finding_id == "TIRAD-ADCS-005":
            if nev.get("adcs_esc8_endpoints"):
                return True
    return False


def _extract_methods(
    f: Finding,
    global_families: Set[str],
    asset_families: Dict[str, Set[str]],
    ntlm_findings: List[Finding],
) -> List[str]:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    methods: List[str] = []

    def _add(val: Any) -> None:
        s = str(val or "").strip()
        if s and s not in methods:
            methods.append(s)

    for m in ev.get("detection_methods") or []:
        _add(m)
    _add(ev.get("detection_method"))
    _add(ev.get("probe_source"))
    _add(ev.get("collector"))

    for c in ev.get("corroborated_by") or []:
        if isinstance(c, dict):
            _add(f"corroborated:{c.get('finding_id') or c.get('method') or c.get('source')}")
        else:
            _add(f"corroborated:{c}")

    own_fam = _family_for(f)
    if not methods and ev:
        _add(f"module:{own_fam}")

    allowed_peers = CROSS_FAMILY_CORROBORATION.get(own_fam, set())
    asset_key = str(f.asset or "").strip().lower()
    # Corroborate strictly on matching asset evidence or explicit NTLM sink reference.
    peer_sources = set(asset_families.get(asset_key, set()))
    if own_fam in ("ldap_transport", "smb_protocol", "adcs_config") and ntlm_findings:
        if _ntlm_finding_references_asset(f, ntlm_findings):
            peer_sources.add("ntlm_correlation")
    if own_fam == "ntlm_correlation":
        peer_sources |= (global_families & allowed_peers)

    for peer in sorted(peer_sources & allowed_peers):
        if is_independent_corroborator(own_fam, peer):
            _add(f"cross_module:{peer}")
    return methods


def _check_staleness(f: Finding, now_utc: datetime, max_age_days: int) -> Tuple[bool, Optional[float], str]:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    ts_raw = ev.get("evidence_timestamp_utc") or ev.get("collected_utc") or ev.get("timestamp_utc") or f.timestamp_utc
    dt = _parse_iso_utc(ts_raw)
    if dt is None:
        return False, None, str(ts_raw or "")
    age = max(0.0, (now_utc - dt).total_seconds() / 86400.0)
    return age > float(max_age_days), round(age, 2), dt.isoformat()


def _detect_conflicts(findings: List[Finding]) -> Dict[int, List[Dict[str, str]]]:
    conflicts: Dict[int, List[Dict[str, str]]] = {}

    # 1. Cross-finding status contradiction on identical (finding_id, normalized asset)
    groups: Dict[Tuple[str, str], List[Tuple[int, Finding]]] = {}
    for idx, f in enumerate(findings):
        key = (str(f.finding_id).upper(), str(f.asset).strip().lower())
        groups.setdefault(key, []).append((idx, f))
    for entries in groups.values():
        statuses = {f.status for _, f in entries}
        if FindingStatus.FAIL in statuses and FindingStatus.VERIFIED_PASS in statuses:
            for idx, f in entries:
                conflicts.setdefault(idx, []).append({
                    "type": "cross_source_status_conflict",
                    "detail": f"'{f.finding_id}' on '{f.asset}' reported as both Fail and Verified Pass.",
                })

    # 2. Internal evidence contradictions
    for idx, f in enumerate(findings):
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        if ev.get("conflict_markers") or ev.get("contradicts"):
            conflicts.setdefault(idx, []).append({
                "type": "explicit_evidence_conflict",
                "detail": str(ev.get("conflict_markers") or ev.get("contradicts")),
            })
        exp = str(ev.get("expected_config") or "").strip().lower()
        act = str(ev.get("actual_config") or "").strip().lower()
        if f.status == FindingStatus.FAIL and exp and act and exp == act:
            conflicts.setdefault(idx, []).append({
                "type": "expected_equals_actual_on_fail",
                "detail": f"Status is Fail yet actual_config matches expected_config ('{act}').",
            })
        if f.status == FindingStatus.FAIL and f.finding_id == "TIRNET-SMB-001" and ev.get("signing_required") is True:
            conflicts.setdefault(idx, []).append({
                "type": "smb_signing_contradiction",
                "detail": "TIRNET-SMB-001 marked Fail while signing_required=True.",
            })
        if f.status == FindingStatus.FAIL and f.finding_id == "TIRAD-LDAP-002" and ev.get("ldap_signing_required") is True:
            conflicts.setdefault(idx, []).append({
                "type": "ldap_signing_contradiction",
                "detail": "TIRAD-LDAP-002 marked Fail while ldap_signing_required=True.",
            })
        if f.status == FindingStatus.FAIL and f.finding_id == "TIRAD-LDAP-003" and ev.get("channel_binding_enforced") is True:
            conflicts.setdefault(idx, []).append({
                "type": "ldap_cbt_contradiction",
                "detail": "TIRAD-LDAP-003 marked Fail while channel_binding_enforced=True.",
            })

    return conflicts


def _classify(
    f: Finding,
    independent_count: int,
    has_conflict: bool,
    is_stale: bool,
    age_days: Optional[float],
    max_age_days: int,
) -> Tuple[EvidenceState, str]:
    ev = f.evidence if isinstance(f.evidence, dict) else {}
    fr = ev.get("freshness") or {}
    det_method = str(ev.get("detection_method") or "").lower()
    is_correlation_only = (
        f.evidence_state == EvidenceState.INFERRED
        or "correlation" in det_method
        or bool(ev.get("heuristic_only"))
    )

    if has_conflict:
        return EvidenceState.INFERRED, "Downgraded to inferred due to conflicting evidence."

    # Never overwrite E29/D1 freshness severely-stale or engagement-config-mismatch downgrades.
    if fr.get("engagement_config_mismatch"):
        return EvidenceState.INFERRED, "Downgraded to inferred due to engagement configuration mismatch."
    if fr.get("severely_stale"):
        return EvidenceState.INFERRED, f"Severely stale per category TTL ({fr.get('age_days')}d > 2x{fr.get('category_ttl_days')}d)."

    if is_stale and age_days is not None and age_days > max_age_days * 2:
        return EvidenceState.INFERRED, f"Evidence severely stale ({age_days}d > {max_age_days * 2}d); re-collect."

    if f.confidence == Confidence.LOW:
        return EvidenceState.INFERRED, "Low-confidence indicator requires independent verification."

    eff_stale = is_stale or bool(fr.get("is_stale"))

    # Validated requires >=2 truly independent non-conflicting sources and non-stale evidence.
    if independent_count >= 2 and not eff_stale:
        return EvidenceState.VALIDATED, f"Validated by {independent_count} independent non-derived read-only sources."

    if eff_stale:
        return EvidenceState.OBSERVED if not is_correlation_only else EvidenceState.INFERRED, (
            f"Evidence stale ({fr.get('age_days') if fr.get('is_stale') else age_days}d); capped below validated."
        )

    if is_correlation_only:
        return EvidenceState.INFERRED, "Derived via indirect or cross-module correlation; awaiting independent corroboration."

    return EvidenceState.OBSERVED, "Directly observed by a single authoritative read-only source."


def validate_findings(
    findings: List[Finding],
    *,
    max_evidence_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    prior_history: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    now_utc: Optional[datetime] = None,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Validate findings into `validated` / `observed` / `inferred`, detecting
    conflicts, staleness, and maintaining append-only validation history.
    """
    eval_time = now_utc or datetime.now(timezone.utc)
    if eval_time.tzinfo is None:
        eval_time = eval_time.replace(tzinfo=timezone.utc)

    global_families: Set[str] = set()
    asset_families: Dict[str, Set[str]] = {}
    ntlm_findings: List[Finding] = []
    for f in findings:
        if f.status in (FindingStatus.FAIL, FindingStatus.VERIFIED_PASS):
            fam = _family_for(f)
            global_families.add(fam)
            asset_families.setdefault(str(f.asset or "").strip().lower(), set()).add(fam)
            if f.finding_id == "TIRNET-NTLM-002" and f.status == FindingStatus.FAIL:
                ntlm_findings.append(f)

    conflicts_by_idx = _detect_conflicts(findings)
    counts = {"validated": 0, "observed": 0, "inferred": 0}
    conflicted_count = 0
    stale_count = 0
    records: List[Dict[str, Any]] = []

    for idx, f in enumerate(findings):
        methods = _extract_methods(f, global_families, asset_families, ntlm_findings)
        indep_count, indep_methods, excluded_methods = count_independent_sources(methods, _family_for(f))
        f_conflicts = conflicts_by_idx.get(idx, [])
        has_conflict = bool(f_conflicts)
        is_stale, age_days, ev_ts = _check_staleness(f, eval_time, max_evidence_age_days)

        state, rationale = _classify(f, indep_count, has_conflict, is_stale, age_days, max_evidence_age_days)
        f.evidence_state = state
        counts[state.value] += 1
        if has_conflict:
            conflicted_count += 1
        if is_stale or bool((f.evidence.get("freshness") or {}).get("is_stale")):
            stale_count += 1

        fp = f.fingerprint
        hist = list(
            (f.evidence.get("validation") or {}).get("validation_history")
            or (prior_history or {}).get(fp)
            or []
        )
        hist.append({
            "validated_utc": eval_time.isoformat(),
            "evidence_state": state.value,
            "method_count": indep_count,
            "independent_methods": indep_methods,
            "excluded_derived_methods": excluded_methods,
            "conflict_detected": has_conflict,
            "is_stale": is_stale or bool((f.evidence.get("freshness") or {}).get("is_stale")),
            "evidence_age_days": age_days,
            "rationale": rationale,
        })

        val_block = {
            "evidence_state": state.value,
            "independent_methods": indep_methods,
            "excluded_derived_methods": excluded_methods,
            "method_count": indep_count,
            "conflict_detected": has_conflict,
            "conflicts": f_conflicts,
            "is_stale": is_stale or bool((f.evidence.get("freshness") or {}).get("is_stale")),
            "evidence_age_days": age_days,
            "max_evidence_age_days": max_evidence_age_days,
            "evidence_timestamp_utc": ev_ts,
            "validated_utc": eval_time.isoformat(),
            "rationale": rationale,
            "validation_history": hist[-25:],
        }
        f.evidence["validation"] = val_block
        f.refresh_evidence_hash()

        records.append({
            "finding_id": f.finding_id,
            "asset": f.asset,
            "fingerprint": fp,
            "status": f.status.value,
            **val_block,
        })

    summary = {
        "schema": "tirad.validation_summary.v1",
        "evaluated_utc": eval_time.isoformat(),
        "max_evidence_age_days": max_evidence_age_days,
        "total_findings": len(findings),
        "validated_count": counts["validated"],
        "observed_count": counts["observed"],
        "inferred_count": counts["inferred"],
        "conflicted_count": conflicted_count,
        "stale_count": stale_count,
        "records": records,
    }
    return findings, summary


def propagate_validation_to_attack_paths(
    analysis: Dict[str, Any],
    findings: List[Finding],
) -> Dict[str, Any]:
    """
    Re-evaluate hop & path evidence states in a TIRAD-M19 analysis using the
    strongest post-validation state of each hop's exact evidence_ref finding IDs.
    """
    rank = {"inferred": 0, "observed": 1, "validated": 2}
    inv = {0: "inferred", 1: "observed", 2: "validated"}

    state_by_fid: Dict[str, str] = {}
    for f in findings:
        fid = str(f.finding_id).upper()
        st = f.evidence_state.value
        if fid not in state_by_fid or rank[st] > rank[state_by_fid[fid]]:
            state_by_fid[fid] = st

    from tirad.graph.attack_paths import _compute_path_risk_weight

    counts = {"validated": 0, "observed": 0, "inferred": 0}
    weight_by_edge: Dict[Tuple[str, str, str], float] = {}
    for p in analysis.get("paths") or []:
        min_r = 2
        for h in p.get("hops") or []:
            toks = [t.strip().upper() for t in str(h.get("evidence_ref") or "").split(",") if t.strip()]
            matched = [state_by_fid[t] for t in toks if t in state_by_fid]
            if matched:
                hop_r = min(rank[m] for m in matched)
                h["evidence_state"] = inv[hop_r]
            else:
                hop_r = rank.get(str(h.get("evidence_state") or "inferred"), 0)
            min_r = min(min_r, hop_r)
        p["evidence_state"] = inv[min_r]
        # Recompute path risk weight after validation state propagation so weights never go stale.
        p["risk_weight"] = _compute_path_risk_weight(str(p.get("target_zone") or "tier0"), int(p.get("hop_count") or 1), p["evidence_state"])
        for h in p.get("hops") or []:
            ek = (str(h.get("source") or ""), str(h.get("relation") or ""), str(h.get("target") or ""))
            weight_by_edge[ek] = round(weight_by_edge.get(ek, 0.0) + float(p["risk_weight"]), 2)
        counts[p["evidence_state"]] += 1

    # Sync chokepoint weighted_leverage with updated path risk weights.
    for cp in analysis.get("chokepoints") or []:
        ek = (str(cp.get("source") or ""), str(cp.get("relation") or ""), str(cp.get("target") or ""))
        if ek in weight_by_edge:
            cp["weighted_leverage"] = weight_by_edge[ek]

    analysis["validated_path_count"] = counts["validated"]
    analysis["observed_path_count"] = counts["observed"]
    analysis["inferred_path_count"] = counts["inferred"]
    return analysis
