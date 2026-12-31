from __future__ import annotations

"""
TIRad M29 (D3) — Detection Coverage & Blind-Spot Analysis Engine.

Computes an Assessment Coverage Score strictly SEPARATE from the security risk
score, ensuring a run with zero findings never implies security when key planes
were unreachable, unauthorized, or missing from collected snapshots.
"""

from typing import Any, Dict, List, Optional


def compute_detection_coverage(
    *,
    ad_data: Optional[Dict[str, Any]] = None,
    snap_data: Optional[Dict[str, Any]] = None,
    ad_summary: Optional[Dict[str, Any]] = None,
    net_summary: Optional[Dict[str, Any]] = None,
    bloodhound_loaded: bool = False,
) -> Dict[str, Any]:
    ad = ad_data or {}
    snap = snap_data or {}
    ad_s = ad_summary or {}
    net_s = net_summary or {}

    domains = {
        "ldap_dc_posture": (
            bool(ad_s.get("ldap_records")) and not bool(ad_s.get("blocked_by_scope")),
            "LDAP/LDAPS DC record unavailable, blocked by scope, or DC unreachable",
        ),
        "kerberos_users": (bool(ad.get("users")), "AD user/SPN/etype inventory unavailable"),
        "ad_acls": (bool(ad.get("acls")) or bloodhound_loaded, "AD object ACL / BloodHound data incomplete or absent"),
        "adcs_pkis": (bool((ad.get("adcs") or {}).get("certificate_templates") or (ad.get("adcs") or {}).get("certificate_authorities")), "ADCS template/CA metadata inaccessible or not provided"),
        "gpo_sysvol": (bool(ad.get("gpos") or ad.get("gpp_cpassword_hits")), "GPO/SYSVOL dataset not provided"),
        "laps_posture": (isinstance(ad.get("laps"), dict), "Windows LAPS metadata unavailable"),
        "ad_trusts": (isinstance(ad.get("trusts"), list) and "trusts" in ad, "Domain trust enumeration not supplied"),
        "entra_hybrid": (isinstance(ad.get("entra_hybrid"), dict) and bool(ad.get("entra_hybrid")), "Entra ID / Hybrid identity snapshot unavailable"),
        "network_assets": (int(net_s.get("hosts_discovered") or 0) > 0, "No reachable internal network assets discovered"),
        "smb_posture": (int(net_s.get("smb_hosts_assessed") or 0) > 0, "SMB posture data unavailable"),
        "tls_posture": (int(net_s.get("tls_endpoints_assessed") or 0) > 0, "Internal TLS posture data unavailable"),
        "segmentation_policy": (isinstance(snap.get("network_segmentation"), dict) and bool(snap.get("network_segmentation")), "Network segmentation / VLAN matrix unavailable"),
        "dns_security": (isinstance(snap.get("dns_security"), dict) and bool(snap.get("dns_security")), "DNS zone/policy configuration unavailable"),
        "snmp_posture": (int(net_s.get("snmp_records_assessed") or 0) > 0, "SNMP inventory unavailable"),
        "endpoint_inventory": (bool(snap.get("endpoints") or snap.get("endpoint_baselines")), "Offline Windows endpoint configuration inventory unavailable"),
        "ipv6_posture": (isinstance(snap.get("ipv6_security"), dict) and bool(snap.get("ipv6_security")), "IPv6 configuration data unavailable"),
    }

    assessed: List[str] = []
    blind_spots: List[Dict[str, str]] = []
    for key, (ok, reason) in domains.items():
        if ok:
            assessed.append(key)
        else:
            blind_spots.append({"domain": key, "reason": reason})

    if int(net_s.get("hosts_blocked_by_scope") or 0) > 0:
        blind_spots.append({
            "domain": "excluded_scope_hosts",
            "reason": f"{net_s['hosts_blocked_by_scope']} host(s) intentionally excluded by scope policy (not assessed)",
        })

    coverage_score = round(100.0 * len(assessed) / len(domains), 1)
    confidence_note = (
        "High visibility" if coverage_score >= 80 else
        ("Moderate visibility — review blind spots before claiming clean posture" if coverage_score >= 50 else
         "Limited visibility — zero findings must NOT be interpreted as secure")
    )

    return {
        "schema": "tirad.coverage_report.v1",
        "coverage_score_pct": coverage_score,
        "domains_total": len(domains),
        "domains_assessed_count": len(assessed),
        "domains_assessed": assessed,
        "blind_spots_count": len(blind_spots),
        "blind_spots": blind_spots,
        "interpretation": confidence_note,
    }
