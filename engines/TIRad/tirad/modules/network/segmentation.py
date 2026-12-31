from __future__ import annotations

"""
TIRad v1.0.0 Unified Network Segmentation & Policy Validation Engine.

Combines:
  - East-west Tier-0 / critical-zone reachability audits & passive DNS/multicast
    name-resolution posture checks (zero poisoning)
  - Policy-based VLAN/subnet communication matrix validation distinguishing
    approved business flows from unapproved cross-zone/admin exposure
    (including finance, ERP, backup, virtualization, database, and Tier-0)
"""

import ipaddress
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

TIER0_MGMT_PORTS = {88, 135, 389, 445, 636, 3268, 3269, 3389, 5985, 5986}
CRITICAL_DB_PORTS = {1433, 1521, 3306, 5432, 6379, 27017}
PROTECTED_PORTS = TIER0_MGMT_PORTS | CRITICAL_DB_PORTS
ADMIN_PORTS = {22, 88, 135, 389, 445, 636, 1433, 1521, 3268, 3269, 3306, 3389, 5432, 5985, 5986}
UNTRUSTED_ZONES = {"corp_user", "user", "workstation", "dmz", "guest", "vendor", "branch"}
PROTECTED_ZONES = {
    "tier0", "cloud_tier0", "crown_jewel", "payment_zone",
    "management_plane", "finance", "erp", "database", "backup", "virtualization",
}
HIGH_VALUE_ZONES = {"tier0", "cloud_tier0", "finance", "erp", "backup", "virtualization", "database", "payment_zone", "crown_jewel"}


def _zone_for_ip(ip_str: str, vlans: List[Dict[str, Any]]) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ""
    for v in vlans:
        cidr = str(v.get("cidr") or "").strip()
        if not cidr:
            continue
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return str(v.get("zone") or "").strip().lower()
        except ValueError:
            continue
    return ""


def _flow_approved(src_zone: str, dst_zone: str, port: int, policies: List[Dict[str, Any]]) -> bool:
    for p in policies:
        if not isinstance(p, dict) or not p.get("approved", True):
            continue
        ps = str(p.get("source_zone") or "").strip().lower()
        pd = str(p.get("target_zone") or "").strip().lower()
        pp = p.get("ports") or ([p["port"]] if p.get("port") is not None else [])
        ports_set = {int(x) for x in pp if x is not None}
        if ps in (src_zone, "*") and pd in (dst_zone, "*") and (not ports_set or port in ports_set or 0 in ports_set):
            return True
    return False


def audit_segmentation_and_dns(
    assets: List[Dict[str, Any]],
    segmentation_data: Optional[Dict[str, Any]] = None,
    dns_security: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, str]], List[Finding]]:
    """
    Returns (reachability_edges, findings) feeding the TIRAD-M19 cross-plane
    Attack Path Correlation Engine.
    """
    findings: List[Finding] = []
    edges: List[Dict[str, str]] = []
    seg = segmentation_data or {}

    violations: List[Dict[str, Any]] = []
    for rule in seg.get("flows") or []:
        if not isinstance(rule, dict):
            continue
        src_zone = str(rule.get("source_zone") or "").strip().lower()
        dst_zone = str(rule.get("target_zone") or "").strip().lower()
        port = int(rule.get("port") or 0)
        if not bool(rule.get("allowed", False)):
            continue
        if src_zone in UNTRUSTED_ZONES and dst_zone in PROTECTED_ZONES and (port == 0 or port in PROTECTED_PORTS):
            violations.append({"source_zone": src_zone, "target_zone": dst_zone, "port": port, "note": rule.get("note", "")})
            edges.append({
                "source": f"Zone:{src_zone}",
                "relation": f"NetReachable:TCP/{port}" if port else "NetReachable:AnyPort",
                "target": f"Zone:{dst_zone}",
                "evidence_state": "observed",
                "evidence_ref": "TIRNET-SEG-001",
            })

    if violations:
        findings.append(Finding(
            finding_id="TIRNET-SEG-001",
            module="TIRNET-SEG",
            title="East-West Network Segmentation Gap to Tier-0 / Critical Zones",
            asset="network-segmentation",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="tier0",
            summary=f"Detected {len(violations)} permitted flow(s) from low-trust zones directly to Tier-0/critical management ports.",
            evidence={"violations": violations[:30], "cvss": 8.0, "cwe": "CWE-284"},
            remediation="Enforce strict micro-segmentation blocking direct user/DMZ access to Tier-0 admin ports; require PAWs and jump hosts.",
        ))

    dns = dns_security or {}
    dns_issues: List[str] = []
    if dns.get("llmnr_enabled") is True:
        dns_issues.append("LLMNR enabled (EnableMulticast != 0)")
    if dns.get("nbtns_enabled") is True:
        dns_issues.append("NetBIOS over TCP/IP (NBT-NS) enabled")
    if dns.get("mdns_enabled") is True:
        dns_issues.append("mDNS multicast resolution enabled")
    if dns.get("wpad_enabled") is True:
        dns_issues.append("WPAD auto-discovery enabled")
    if dns.get("adidns_insecure_updates") is True:
        dns_issues.append("ADIDNS allows non-secure dynamic updates")
    if dns.get("dnssec_enabled") is False:
        dns_issues.append("DNSSEC not enabled on internal zones")

    if dns_issues:
        sev = Severity.HIGH if (dns.get("llmnr_enabled") or dns.get("nbtns_enabled") or dns.get("adidns_insecure_updates")) else Severity.MEDIUM
        findings.append(Finding(
            finding_id="TIRNET-DNS-001",
            module="TIRNET-DNS",
            title="Weak DNS / Multicast Name-Resolution Security Posture",
            asset=str(dns.get("domain") or "internal-dns"),
            severity=sev,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="corp_user",
            summary=f"Passive policy audit identified name-resolution weaknesses (zero poisoning performed): {'; '.join(dns_issues)}.",
            evidence={"issues": dns_issues, "dns_config": dns, "detection_method": "passive_policy_audit", "cvss": 7.4 if sev == Severity.HIGH else 5.3, "cwe": "CWE-290"},
            remediation="Disable LLMNR, NBT-NS, mDNS, and WPAD via GPO; enforce Secure-Only ADIDNS dynamic updates and enable DNSSEC where supported.",
        ))

    return edges, findings


def validate_segmentation_policies(
    seg_data: Optional[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Finding], Dict[str, Any]]:
    """Compare observed VLAN/subnet flows against approved communication matrices."""
    if not isinstance(seg_data, dict):
        return [], [], {"assessed": False, "approved_flows": 0, "violations": 0}

    vlans = [v for v in (seg_data.get("vlans") or []) if isinstance(v, dict)]
    policies = [p for p in (seg_data.get("approved_policies") or []) if isinstance(p, dict)]
    flows = [f for f in (seg_data.get("flows") or []) if isinstance(f, dict) and f.get("allowed", False)]

    if not policies and not vlans:
        return [], [], {"assessed": False, "approved_flows": 0, "violations": 0}

    permitted_business: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []
    admin_vlan_leaks: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    for fl in flows:
        src_z = str(fl.get("source_zone") or (_zone_for_ip(str(fl.get("source_ip") or ""), vlans) or "unknown")).strip().lower()
        dst_z = str(fl.get("target_zone") or (_zone_for_ip(str(fl.get("target_ip") or ""), vlans) or "unknown")).strip().lower()
        port = int(fl.get("port") or 0)
        if _flow_approved(src_z, dst_z, port, policies):
            permitted_business.append({"source_zone": src_z, "target_zone": dst_z, "port": port, "business_purpose": fl.get("note", "approved")})
            continue
        rec = {"source_zone": src_z, "target_zone": dst_z, "port": port, "note": str(fl.get("note") or "")}
        violations.append(rec)
        if src_z != dst_z and port in ADMIN_PORTS and dst_z in HIGH_VALUE_ZONES:
            admin_vlan_leaks.append(rec)
        edges.append({
            "source": f"Zone:{src_z}",
            "relation": f"UnapprovedFlow:TCP/{port}" if port else "UnapprovedFlow",
            "target": f"Zone:{dst_z}",
            "evidence_state": "observed",
            "evidence_ref": "TIRNET-SEG-POL-001",
        })

    findings: List[Finding] = []
    if violations:
        critical_zones_hit = sorted({v["target_zone"] for v in violations if v["target_zone"] in HIGH_VALUE_ZONES})
        findings.append(Finding(
            finding_id="TIRNET-SEG-POL-001", module="TIRNET-SEG",
            title="Unapproved Cross-Zone Network Segmentation Violations",
            asset="network-segmentation-policy",
            severity=Severity.CRITICAL if admin_vlan_leaks else Severity.HIGH,
            confidence=Confidence.HIGH, status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone=critical_zones_hit[0] if critical_zones_hit else "server_zone",
            summary=(
                f"{len(violations)} unapproved flow(s) violate the communication matrix "
                f"({len(admin_vlan_leaks)} admin-port exposure(s) into critical zones; "
                f"{len(permitted_business)} approved business flow(s) exempted)."
            ),
            evidence={
                "violations": violations[:30],
                "admin_vlan_exposures": admin_vlan_leaks[:20],
                "critical_zones_exposed": critical_zones_hit,
                "approved_business_flows_count": len(permitted_business),
                "detection_method": "segmentation_policy_matrix_diff",
                "cvss": 8.9 if admin_vlan_leaks else 7.4,
                "cwe": "CWE-284",
            },
            remediation="Block all unapproved cross-zone flows at internal firewalls, especially admin ports into tier0, finance, ERP, backup, and virtualization.",
        ))

    report = {
        "schema": "tirad.segmentation_validation_report.v1",
        "assessed": True,
        "vlans_count": len(vlans),
        "policies_count": len(policies),
        "approved_flows_count": len(permitted_business),
        "violations_count": len(violations),
        "admin_vlan_exposures_count": len(admin_vlan_leaks),
        "violations": violations,
        "permitted_business_flows": permitted_business,
    }
    return edges, findings, report
