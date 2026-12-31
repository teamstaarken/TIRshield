from __future__ import annotations

"""
TIRad M29 (D4) — Configurable Security Benchmark Intelligence.

Maps actual technical tests and evidence to:
  - CIS Microsoft Windows Server Benchmark
  - CIS Active Directory Guidance
  - Microsoft Security Compliance Toolkit (SCT)
  - Microsoft AD Security Recommendations
  - MITRE ATT&CK / ISO 27001:2022 / CERT-In / Org Custom Policies

Never marks a control compliant solely because a related finding was absent:
every control stays strictly `non_compliant`, `verified_compliant`, or `not_assessed`.
"""

from typing import Any, Dict, List, Optional

from tirad.core.schema import Finding, FindingStatus

BENCHMARK_RULES: List[Dict[str, Any]] = [
    {"benchmark": "CIS Windows Server", "control_id": "2.3.11.7", "title": "LAN Manager authentication level = 5", "finding_ids": ["TIRNET-NTLM-001"]},
    {"benchmark": "CIS Windows Server", "control_id": "2.3.8.1", "title": "SMB server digitally sign communications (always)", "finding_ids": ["TIRNET-SMB-001"]},
    {"benchmark": "CIS Windows Server", "control_id": "18.10.57.3.3.2", "title": "Require RDP NLA", "finding_ids": ["TIRNET-SVC-001"]},
    {"benchmark": "CIS AD Guidance", "control_id": "AD-1.1", "title": "LDAP server signing required (LDAPServerIntegrity=2)", "finding_ids": ["TIRAD-LDAP-002"]},
    {"benchmark": "CIS AD Guidance", "control_id": "AD-1.2", "title": "LDAP Channel Binding enforced (LdapEnforceChannelBinding=2)", "finding_ids": ["TIRAD-LDAP-003"]},
    {"benchmark": "CIS AD Guidance", "control_id": "AD-2.1", "title": "No non-Tier-0 DCSync or dangerous object ACLs", "finding_ids": ["TIRAD-ACL-DCSYNC", "TIRAD-ACL-001", "TIRAD-ACL-SHADOW", "TIRAD-ACL-RBCD"]},
    {"benchmark": "CIS AD Guidance", "control_id": "AD-3.1", "title": "Disable Kerberos pre-auth bypass and weak etypes", "finding_ids": ["TIRAD-KRB-002", "TIRAD-KRB-003"]},
    {"benchmark": "MS Security Compliance Toolkit", "control_id": "SCT-LAPS-1", "title": "Windows LAPS deployed with encryption & restricted read ACLs", "finding_ids": ["TIRAD-LAPS-001", "TIRAD-LAPS-002", "TIRAD-LAPS-004", "TIRAD-LAPS-005"]},
    {"benchmark": "MS Security Compliance Toolkit", "control_id": "SCT-EP-1", "title": "Credential Guard & LSA RunAsPPL enabled", "finding_ids": ["TIRNET-EP-001"]},
    {"benchmark": "MS AD Recommendations", "control_id": "MSAD-KRBTGT", "title": "Rotate krbtgt <= 180 days & maintain Protected Users", "finding_ids": ["TIRAD-POSTURE-008", "TIRAD-POSTURE-013"]},
    {"benchmark": "MS AD Recommendations", "control_id": "MSAD-ADCS", "title": "Eliminate ESC1-ESC16 ADCS exposures", "finding_ids": ["TIRAD-ADCS-001", "TIRAD-ADCS-002", "TIRAD-ADCS-003", "TIRAD-ADCS-004", "TIRAD-ADCS-005", "TIRAD-ADCS-006"]},
    {"benchmark": "MS AD Recommendations", "control_id": "MSAD-TRUST", "title": "Enable SID filtering & Selective Auth on trusts", "finding_ids": ["TIRAD-TRUST-001", "TIRAD-TRUST-002", "TIRAD-POSTURE-006"]},
]


def evaluate_benchmarks(
    findings: List[Finding],
    *,
    org_policies: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    rules = list(BENCHMARK_RULES) + list(org_policies or [])
    by_fid: Dict[str, List[Finding]] = {}
    for f in findings:
        by_fid.setdefault(str(f.finding_id).upper(), []).append(f)

    evaluations: List[Dict[str, Any]] = []
    counts = {"non_compliant": 0, "verified_compliant": 0, "not_assessed": 0}

    for rule in rules:
        fids = [str(x).upper() for x in (rule.get("finding_ids") or [])]
        matched: List[Finding] = []
        for fid in fids:
            matched.extend(by_fid.get(fid, []))

        if any(f.status == FindingStatus.FAIL for f in matched):
            status = "non_compliant"
        elif any(f.status == FindingStatus.VERIFIED_PASS for f in matched):
            status = "verified_compliant"
        else:
            # STRICT: never mark compliant solely because no finding was detected!
            status = "not_assessed"

        counts[status] += 1
        evaluations.append({
            "benchmark": rule.get("benchmark", "Org Policy"),
            "control_id": rule.get("control_id", ""),
            "title": rule.get("title", ""),
            "status": status,
            "checked_finding_ids": fids,
            "supporting_evidence_hashes": [f.evidence_hash for f in matched if f.evidence_hash][:10],
        })

    return {
        "schema": "tirad.benchmark_intelligence.v1",
        "counts": counts,
        "controls": evaluations,
    }
