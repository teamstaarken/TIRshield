from __future__ import annotations

"""
TIRad M25 (C3) — IPv6 Security Posture Assessment (Strictly Read-Only).

Evaluates IPv6 addressing/routing exposure, DNSv6, Router Advertisement guards,
DHCPv6 posture, firewall parity with IPv4, and IPv6 authentication exposure.
ZERO rogue router advertisements, poisoning, or traffic interception.
"""

from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def audit_ipv6_posture(ipv6_data: Optional[Dict[str, Any]]) -> Tuple[List[Finding], Dict[str, Any]]:
    if not isinstance(ipv6_data, dict) or not ipv6_data:
        return [], {"assessed": False}

    scope_label = str(ipv6_data.get("scope") or ipv6_data.get("domain") or "internal-ipv6")
    issues: List[str] = []
    if ipv6_data.get("ipv6_enabled") is True and ipv6_data.get("ra_guard_enabled") is False:
        issues.append("Router Advertisement (RA) Guard disabled on switches")
    if ipv6_data.get("dhcpv6_guard_enabled") is False:
        issues.append("DHCPv6 Guard / snooping disabled")
    if ipv6_data.get("ipv6_firewall_parity") is False:
        issues.append("IPv6 firewall policy does not match IPv4 restrictions")
    if ipv6_data.get("ipv6_dns_unmanaged") is True:
        issues.append("IPv6 DNS servers unmanaged or missing from monitoring")
    if ipv6_data.get("ipv6_unintended_routing") is True:
        issues.append("Unintended IPv6 routing enabled across segmented VLANs")
    if ipv6_data.get("ipv6_auth_controls_missing") is True:
        issues.append("IPv6 authentication/channel-binding restrictions inconsistent with IPv4")

    findings: List[Finding] = []
    if issues:
        high = any(k in ";".join(issues).lower() for k in ("ra)", "dhcpv6", "firewall"))
        findings.append(Finding(
            finding_id="TIRNET-IPV6-001", module="TIRNET-IPV6",
            title="IPv6 Security Configuration Gaps & IPv4/IPv6 Policy Parity Drift",
            asset=scope_label, severity=Severity.HIGH if high else Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="corp_user",
            summary=f"Passive IPv6 configuration audit (zero RA/poisoning sent): {'; '.join(issues)}.",
            evidence={"scope": scope_label, "issues": issues, "detection_method": "passive_ipv6_config_audit", "cvss": 7.6 if high else 5.8, "cwe": "CWE-16"},
            remediation="Deploy RA Guard & DHCPv6 Guard, enforce strict IPv4/IPv6 firewall parity, and govern IPv6 DNS via managed policies.",
        ))

    return findings, {"assessed": True, "issues_count": len(issues), "issues": issues}
