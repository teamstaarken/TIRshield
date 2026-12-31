from __future__ import annotations

"""
TIRad E31 — Evidence Provenance & Source Independence Engine.

Reuses canonical Finding/Evidence metadata to:
  1. Attach explicit provenance records (source_authority, collector_id,
     source_family, derived_from lineage, collection timestamp).
  2. Enforce TRUE source independence — preventing derived correlation modules
     (e.g., `TIRNET-NTLM-002`) from circularly corroborating their own parent
     findings (`TIRNET-SMB-001`, `TIRAD-LDAP-002`, `TIRAD-ADCS-005`) as
     "validated" independent observations.
  3. Build an immutable SHA-256 chain-of-custody ledger (`provenance_ledger.json`).
"""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

from tirad.core.schema import Finding

# Families that are synthesized/derived from other modules' findings rather than
# representing independent raw observations.
DERIVED_CORRELATION_FAMILIES: Dict[str, Set[str]] = {
    "ntlm_correlation": {"smb_protocol", "ldap_transport", "adcs_config"},
    "identity_correlation": {"kerberos_attr", "ad_acl", "ad_posture", "identity_lifecycle"},
}


def source_family_for_module(module_name: str) -> str:
    mod = str(module_name or "").upper()
    mapping = {
        "TIRAD-LDAP": "ldap_transport",
        "TIRAD-KRB": "kerberos_attr",
        "TIRAD-ACL": "ad_acl",
        "TIRAD-ADCS": "adcs_config",
        "TIRAD-GPO": "gpo_sysvol",
        "TIRAD-POSTURE": "ad_posture",
        "TIRAD-TRUST": "ad_trusts",
        "TIRAD-ENTRA": "entra_hybrid",
        "TIRAD-LIFE": "identity_lifecycle",
        "TIRAD-LAPS": "laps_posture",
        "TIRAD-DRIFT": "privilege_drift",
        "TIRAD-AUTH": "auth_baseline",
        "TIRAD-CORR": "identity_correlation",
        "TIRNET-SMB": "smb_protocol",
        "TIRNET-TLS": "tls_protocol",
        "TIRNET-NTLM": "ntlm_correlation",
        "TIRNET-SVC": "service_probe",
        "TIRNET-SEG": "segmentation",
        "TIRNET-DNS": "dns_policy",
        "TIRNET-SNMP": "snmp_config",
        "TIRNET-PROTO": "protocol_intel",
        "TIRNET-IPV6": "ipv6_policy",
        "TIRNET-EP": "endpoint_inventory",
    }
    return mapping.get(mod, mod.lower() or "unknown")


def is_independent_corroborator(subject_family: str, peer_family: str) -> bool:
    """
    Return True ONLY when `peer_family` represents an independent observation
    source and is NOT circularly derived from `subject_family`.
    """
    subj = str(subject_family or "").lower()
    peer = str(peer_family or "").lower()
    if not subj or not peer or subj == peer:
        return False
    # If peer is derived from subject (e.g. ntlm_correlation reading smb_protocol),
    # it is NOT an independent second source for subject.
    if subj in DERIVED_CORRELATION_FAMILIES.get(peer, set()):
        return False
    # If subject is derived from peer, peer is an input rather than a separate proof.
    if peer in DERIVED_CORRELATION_FAMILIES.get(subj, set()):
        return False
    return True


def count_independent_sources(methods: List[str], own_family: str) -> Tuple[int, List[str], List[str]]:
    """
    Split reported evidence methods into (independent_sources, derived_or_duplicate).
    """
    independent: List[str] = []
    excluded: List[str] = []
    seen_families: Set[str] = set()

    for m in methods:
        txt = str(m or "").strip()
        if not txt:
            continue
        low = txt.lower()
        if low.startswith("cross_module:"):
            peer_fam = low.split(":", 1)[1].strip()
            if not is_independent_corroborator(own_family, peer_fam):
                excluded.append(txt)
                continue
            if peer_fam in seen_families:
                excluded.append(txt)
                continue
            seen_families.add(peer_fam)
            independent.append(txt)
        elif low.startswith("derived:") or "correlation" in low:
            excluded.append(txt)
        else:
            canonical = low.split(":", 1)[-1] if low.startswith("module:") else low
            if canonical in seen_families:
                excluded.append(txt)
                continue
            seen_families.add(canonical)
            independent.append(txt)

    return len(independent), independent, excluded


def build_provenance_ledger(
    findings: List[Finding],
    *,
    engagement_id: str,
    collector_id: str = "tirad-standalone",
) -> Dict[str, Any]:
    """
    Attach structured E31 provenance metadata to every Finding and generate a
    hash-chained ledger covering every finding's evidence lineage.
    """
    now = datetime.now(timezone.utc).isoformat()
    entries: List[Dict[str, Any]] = []
    prev_chain_hash = "0" * 64
    derived_count = 0
    authority_counts: Dict[str, int] = {}

    for f in findings:
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        fam = source_family_for_module(f.module)
        det = str(ev.get("detection_method") or "").lower()
        derived_from = sorted(DERIVED_CORRELATION_FAMILIES.get(fam, set()))
        if derived_from:
            derived_count += 1
        authority = str(
            ev.get("source_authority")
            or ("live_read_only_probe" if "live" in det else ("derived_correlation" if derived_from else "offline_snapshot_or_import"))
        )
        authority_counts[authority] = authority_counts.get(authority, 0) + 1

        prov_block = {
            "collector_id": str(ev.get("collector") or collector_id),
            "source_family": fam,
            "source_authority": authority,
            "derived_from_families": derived_from,
            "collected_utc": str(ev.get("collected_utc") or ev.get("timestamp_utc") or f.timestamp_utc),
            "recorded_utc": now,
            "is_derived": bool(derived_from),
        }
        ev["provenance"] = prov_block
        f.evidence = ev
        f.refresh_evidence_hash()

        body = {
            "seq": len(entries) + 1,
            "prev_chain_sha256": prev_chain_hash,
            "finding_id": f.finding_id,
            "asset": f.asset,
            "evidence_hash": f.evidence_hash,
            "source_family": fam,
            "source_authority": authority,
            "derived_from_families": derived_from,
        }
        chain_hash = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        body["chain_sha256"] = chain_hash
        prev_chain_hash = chain_hash
        entries.append(body)

    ledger: Dict[str, Any] = {
        "schema": "tirad.provenance_ledger.e31.v1",
        "engagement_id": engagement_id,
        "generated_at_utc": now,
        "entry_count": len(entries),
        "derived_findings_count": derived_count,
        "authority_breakdown": dict(sorted(authority_counts.items())),
        "chain_head_sha256": prev_chain_hash,
        "entries": entries,
    }
    return ledger
