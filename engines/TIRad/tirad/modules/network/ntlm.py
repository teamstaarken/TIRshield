from __future__ import annotations

"""
TIRad v1.0.0 Passive NTLM Policy & Cross-Module Relay Exposure Correlation.

Strictly passive: correlates SMB signing, LDAP signing, LDAPS CBT, and NTLM
policy settings ONLY. Never executes live NTLM relay or authentication coercion.
"""

from typing import Any, Dict, List, Optional

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def correlate_ntlm_posture(
    *,
    smb_records: Optional[List[Dict[str, Any]]] = None,
    ldap_records: Optional[List[Dict[str, Any]]] = None,
    ntlm_policies: Optional[List[Dict[str, Any]]] = None,
    adcs_records: Optional[List[Dict[str, Any]]] = None,
) -> List[Finding]:
    findings: List[Finding] = []

    weak_lm = [
        p for p in (ntlm_policies or [])
        if isinstance(p, dict) and p.get("lm_compatibility_level") is not None and int(p["lm_compatibility_level"]) < 5
    ]
    if weak_lm:
        findings.append(Finding(
            finding_id="TIRNET-NTLM-001",
            module="TIRNET-NTLM",
            title="Legacy LM / NTLMv1 Authentication Level Permitted",
            asset="domain-ntlm-policy",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED,
            zone="tier0",
            summary=f"{len(weak_lm)} host/policy record(s) set LmCompatibilityLevel < 5, permitting NTLMv1/LM downgrade.",
            evidence={"weak_policies": weak_lm[:20], "expected_config": "LmCompatibilityLevel=5 (Send NTLMv2 only; refuse LM & NTLM)", "cvss": 8.1, "cwe": "CWE-327"},
            remediation="Set GPO 'Network security: LAN Manager authentication level' to 5 (Send NTLMv2 response only. Refuse LM & NTLM).",
        ))

    unsigned_smb = [
        str(r.get("hostname") or r.get("host"))
        for r in (smb_records or [])
        if isinstance(r, dict) and r.get("reachable", True) and r.get("signing_required") is False
    ]
    ldap_gaps = [
        {
            "host": str(r.get("hostname") or r.get("host")),
            "ldap_signing_required": r.get("ldap_signing_required"),
            "channel_binding_enforced": r.get("channel_binding_enforced"),
        }
        for r in (ldap_records or [])
        if isinstance(r, dict) and (r.get("ldap_signing_required") is False or r.get("channel_binding_enforced") is False)
    ]
    esc8_targets = [
        str(ca.get("name") or ca.get("hostname") or "CA")
        for ca in (adcs_records or [])
        if isinstance(ca, dict) and (ca.get("web_enrollment_http") or (ca.get("web_enrollment_enabled") and ca.get("web_enrollment_epa") is False))
    ]

    if unsigned_smb or ldap_gaps or esc8_targets:
        chain_targets = []
        if unsigned_smb:
            chain_targets.append(f"{len(unsigned_smb)} unsigned SMB host(s)")
        if ldap_gaps:
            chain_targets.append(f"{len(ldap_gaps)} LDAP signing/CBT gap DC(s)")
        if esc8_targets:
            chain_targets.append(f"{len(esc8_targets)} ADCS HTTP/non-EPA CA(s)")

        sev = Severity.CRITICAL if (ldap_gaps or esc8_targets) else Severity.HIGH
        findings.append(Finding(
            finding_id="TIRNET-NTLM-002",
            module="TIRNET-NTLM",
            title="Passive NTLM Relay Surface Correlation Across SMB / LDAP / ADCS",
            asset="domain-internal-network",
            severity=sev,
            confidence=Confidence.HIGH,
            status=FindingStatus.FAIL,
            evidence_state=EvidenceState.INFERRED,
            zone="tier0" if (ldap_gaps or esc8_targets) else "server_zone",
            summary=f"Correlated NTLM relay enablers (passive config analysis only, zero live relay): {', '.join(chain_targets)}.",
            evidence={
                "unsigned_smb_hosts": unsigned_smb[:25],
                "ldap_signing_or_cbt_gaps": ldap_gaps[:15],
                "adcs_esc8_endpoints": esc8_targets[:15],
                "detection_method": "passive_cross_module_correlation",
                "cvss": 9.0 if sev == Severity.CRITICAL else 7.8,
                "cwe": "CWE-290",
            },
            remediation="Enforce SMB signing, LDAP signing=2, LDAPS CBT=2, and HTTPS+EPA on ADCS web enrollment; restrict outbound NTLM.",
        ))

    return findings
