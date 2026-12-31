from __future__ import annotations

"""
TIRad v1.0.0 Dedicated DNS Security Module (M9 — Read-Only).

Checks:
  - Zone Transfer (AXFR) permission posture (`TIRNET-DNS-AXFR`)
  - Insecure / unauthenticated dynamic DNS updates (`TIRNET-DNS-DYN`)
  - Stale / dangling DNS records (`TIRNET-DNS-STALE`)
  - LLMNR / NBT-NS / mDNS / WPAD / DNSSEC posture (`TIRNET-DNS-001` via segmentation)

Strictly read-only: never performs DNS poisoning or bulk zone harvesting.
"""

from typing import Any, Dict, List, Optional

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def audit_dns_security(dns_data: Optional[Dict[str, Any]]) -> List[Finding]:
    if not isinstance(dns_data, dict) or not dns_data:
        return []
    findings: List[Finding] = []
    domain = str(dns_data.get("domain") or "internal-dns")

    # 1. Zone Transfer (AXFR) exposed
    axfr_zones = list(dns_data.get("axfr_allowed_zones") or [])
    if dns_data.get("axfr_allowed") is True and not axfr_zones:
        axfr_zones = [domain]
    if axfr_zones:
        findings.append(Finding(
            finding_id="TIRNET-DNS-AXFR",
            module="TIRNET-DNS",
            title="DNS Zone Transfer (AXFR) Permitted to Unauthorized Hosts",
            asset=domain,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="tier0",
            summary=f"{len(axfr_zones)} DNS zone(s) allow unrestricted AXFR zone transfers.",
            evidence={
                "domain": domain,
                "axfr_allowed_zones": axfr_zones[:20],
                "detection_method": "dns_zone_config_audit",
                "cvss": 7.5,
                "cwe": "CWE-200",
            },
            remediation="Restrict DNS zone transfers strictly to authorized secondary DNS servers (name servers tab).",
        ))

    # 2. Insecure / unauthenticated dynamic updates (ADIDNS / RFC 2136)
    dyn_zones = list(dns_data.get("insecure_dynamic_update_zones") or [])
    if dns_data.get("adidns_insecure_updates") is True and not dyn_zones:
        dyn_zones = [domain]
    if dyn_zones:
        findings.append(Finding(
            finding_id="TIRNET-DNS-DYN",
            module="TIRNET-DNS",
            title="Unauthenticated / Insecure Dynamic DNS Updates Enabled",
            asset=domain,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="tier0",
            summary=f"{len(dyn_zones)} zone(s) permit non-secure dynamic DNS updates, allowing record tampering.",
            evidence={
                "domain": domain,
                "insecure_zones": dyn_zones[:20],
                "detection_method": "dns_zone_config_audit",
                "cvss": 7.4,
                "cwe": "CWE-284",
            },
            remediation="Set ADIDNS Dynamic Updates to 'Secure only' and harden wildcard/record ACLs.",
        ))

    # 3. Stale / dangling DNS records (>180 days or orphaned targets)
    stale_recs: List[Dict[str, Any]] = []
    for rec in dns_data.get("records") or []:
        if not isinstance(rec, dict):
            continue
        age = int(rec.get("age_days") or 0)
        dangling = bool(rec.get("dangling", False))
        if age >= 180 or dangling:
            stale_recs.append({
                "name": str(rec.get("name") or ""),
                "type": str(rec.get("type") or "A"),
                "target": str(rec.get("target") or ""),
                "age_days": age,
                "dangling": dangling,
            })
    if dns_data.get("stale_records_count"):
        cnt = int(dns_data["stale_records_count"])
        if cnt > 0 and not stale_recs:
            stale_recs.append({"name": "<summary>", "count": cnt, "dangling": False})
    if stale_recs:
        has_dangling = any(r.get("dangling") for r in stale_recs)
        findings.append(Finding(
            finding_id="TIRNET-DNS-STALE",
            module="TIRNET-DNS",
            title="Stale or Dangling Internal DNS Records Detected",
            asset=domain,
            severity=Severity.MEDIUM if has_dangling else Severity.LOW,
            confidence=Confidence.MEDIUM,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="server_zone",
            summary=f"Detected {len(stale_recs)} stale (>=180d) or dangling DNS record(s) in '{domain}'.",
            evidence={
                "domain": domain,
                "stale_records": stale_recs[:30],
                "detection_method": "dns_record_hygiene_audit",
                "cvss": 5.4 if has_dangling else 3.7,
                "cwe": "CWE-672",
            },
            remediation="Enable DNS Aging/Scavenging (No-Refresh/Refresh intervals) and remove orphaned A/CNAME records.",
        ))

    return findings
