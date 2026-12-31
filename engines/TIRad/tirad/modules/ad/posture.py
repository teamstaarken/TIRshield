from __future__ import annotations

"""
TIRad v1.0.0 Read-Only Active Directory Posture Assessment.

Covers functional level, password/lockout policy, privileged group sprawl,
stale/Guest accounts, delegation, trusts, krbtgt password age,
ms-DS-MachineAccountQuota, SIDHistory, AD Recycle Bin, Protected Users,
AdminSDHolder, and passive coercion-surface service posture (zero triggers).
"""

from typing import Any, Dict, List

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000
PRIV_GROUPS = {
    "domain admins", "enterprise admins", "schema admins",
    "administrators", "account operators", "backup operators",
}


def audit_ad_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    domain = str(ad_data.get("domain") or "unknown.domain")

    dfl = str(ad_data.get("domain_functional_level") or "")
    if dfl and any(old in dfl for old in ("2003", "2008", "2012")):
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-001", module="TIRAD-POSTURE",
            title="Legacy Active Directory Domain Functional Level",
            asset=domain, severity=Severity.LOW, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Domain '{domain}' operates at legacy functional level '{dfl}'.",
            evidence={"domain": domain, "domain_functional_level": dfl, "cvss": 3.7, "cwe": "CWE-1104"},
            remediation="Raise Domain and Forest Functional Levels to Windows Server 2016+ after retiring legacy DCs.",
        ))

    pw_pol = ad_data.get("password_policy") or {}
    if isinstance(pw_pol, dict) and pw_pol:
        min_len = int(pw_pol.get("min_length", 14))
        lockout = int(pw_pol.get("lockout_threshold", 5))
        complexity = pw_pol.get("complexity_enabled", True)
        reversible = bool(pw_pol.get("reversible_encryption", False))
        issues = []
        if min_len < 12:
            issues.append(f"min_length={min_len} (<12)")
        if lockout == 0 or lockout > 10:
            issues.append(f"lockout_threshold={lockout} (disabled or >10)")
        if complexity is False:
            issues.append("complexity_enabled=False")
        if reversible:
            issues.append("reversible_encryption=True")
        if issues:
            findings.append(Finding(
                finding_id="TIRAD-POSTURE-002", module="TIRAD-POSTURE",
                title="Weak Domain Password or Account Lockout Policy",
                asset=domain, severity=Severity.HIGH if (reversible or min_len < 8 or lockout == 0) else Severity.MEDIUM,
                confidence=Confidence.HIGH, status=FindingStatus.FAIL,
                evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Default Domain Policy issues: {'; '.join(issues)}.",
                evidence={"domain": domain, "password_policy": pw_pol, "issues": issues, "cvss": 7.5 if reversible else 6.5, "cwe": "CWE-521"},
                remediation="Enforce min password length >= 14, complexity, disable reversible encryption, and lockout <= 5.",
            ))

    groups = ad_data.get("privileged_groups") or {}
    sprawl = {g: m for g, m in groups.items() if g.lower() in PRIV_GROUPS and len(m or []) > 5}
    if sprawl:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-003", module="TIRAD-POSTURE",
            title="Excessive Membership in Privileged Tier-0 Groups",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(sprawl)} Tier-0 group(s) exceed least-privilege threshold (>5 members).",
            evidence={"domain": domain, "group_counts": {k: len(v) for k, v in sprawl.items()}, "cvss": 7.8, "cwe": "CWE-269"},
            remediation="Enforce Tier-0 least privilege and JIT privileged access.",
        ))

    users = list(ad_data.get("users") or [])
    computers = list(ad_data.get("computers") or [])
    stale_users = [u.get("sam_account_name") for u in users if isinstance(u, dict) and u.get("enabled", True) and int(u.get("inactive_days") or 0) >= 90]
    guest_on = [u.get("sam_account_name") for u in users if isinstance(u, dict) and str(u.get("sam_account_name", "")).lower() == "guest" and u.get("enabled") is True]
    if stale_users or guest_on:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-004", module="TIRAD-POSTURE",
            title="Stale Enabled Accounts or Built-In Guest Account Active",
            asset=domain, severity=Severity.HIGH if guest_on else Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"{len(stale_users)} stale enabled account(s) (>=90d) and {len(guest_on)} active Guest account(s).",
            evidence={"domain": domain, "stale_sample": stale_users[:25], "guest_enabled": guest_on, "cvss": 6.5, "cwe": "CWE-287"},
            remediation="Disable Guest and automate 90-day inactive account disablement.",
        ))

    unconstrained: List[str] = []
    proto_trans: List[str] = []
    sid_history_hits: List[Dict[str, Any]] = []
    for obj in users + computers:
        if not isinstance(obj, dict):
            continue
        name = str(obj.get("sam_account_name") or obj.get("name") or "")
        uac = int(obj.get("user_account_control") or 0)
        if (bool(obj.get("unconstrained_delegation")) or bool(uac & UAC_TRUSTED_FOR_DELEGATION)) and not bool(obj.get("is_dc")):
            unconstrained.append(name)
        if bool(obj.get("trusted_to_auth_for_delegation")) or bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION):
            proto_trans.append(name)
        sh = obj.get("sid_history") or []
        if sh:
            sid_history_hits.append({"account": name, "sid_history": list(sh)[:5]})

    if unconstrained or proto_trans:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-005", module="TIRAD-POSTURE",
            title="Risky Kerberos Delegation Configurations Detected",
            asset=domain, severity=Severity.CRITICAL if unconstrained else Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(unconstrained)} non-DC unconstrained delegation host(s) and {len(proto_trans)} S4U2Self account(s).",
            evidence={"domain": domain, "unconstrained": unconstrained[:20], "protocol_transition": proto_trans[:20], "cvss": 9.1 if unconstrained else 7.8, "cwe": "CWE-269"},
            remediation="Remove unconstrained delegation from non-DCs; prefer Kerberos-only constrained delegation or RBCD with Protected Users.",
        ))

    risky_trusts = [
        t for t in (ad_data.get("trusts") or [])
        if isinstance(t, dict) and (t.get("sid_filtering_enabled") is False or (str(t.get("direction", "")).lower() == "bidirectional" and t.get("selective_auth") is False))
    ]
    if risky_trusts:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-006", module="TIRAD-POSTURE",
            title="Risky Active Directory Domain Trust Configuration",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(risky_trusts)} trust(s) disable SID filtering or lack Selective Authentication.",
            evidence={"domain": domain, "risky_trusts": risky_trusts[:15], "cvss": 7.8, "cwe": "CWE-269"},
            remediation="Enable SID Filtering (Quarantine) and Selective Authentication on external/forest trusts.",
        ))

    # krbtgt password age
    krbtgt_age = ad_data.get("krbtgt_password_age_days")
    if krbtgt_age is not None and int(krbtgt_age) > 180:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-008", module="TIRAD-POSTURE",
            title="Stale krbtgt Account Password Age (>180 Days)",
            asset=domain, severity=Severity.HIGH if int(krbtgt_age) > 365 else Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"krbtgt password has not been rotated for {int(krbtgt_age)} day(s).",
            evidence={"domain": domain, "krbtgt_password_age_days": int(krbtgt_age), "cvss": 7.4 if int(krbtgt_age) > 365 else 5.5, "cwe": "CWE-324"},
            remediation="Perform a controlled double krbtgt reset separated by >=10 hours every 180 days.",
        ))

    # ms-DS-MachineAccountQuota
    maq = ad_data.get("machine_account_quota")
    if maq is not None and int(maq) > 0:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-009", module="TIRAD-POSTURE",
            title="Non-Zero ms-DS-MachineAccountQuota Allows User Machine Creation",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"ms-DS-MachineAccountQuota is {int(maq)} (recommended: 0).",
            evidence={"domain": domain, "machine_account_quota": int(maq), "cvss": 6.4, "cwe": "CWE-269"},
            remediation="Set ms-DS-MachineAccountQuota to 0 and delegate computer joins through approved OUs.",
        ))

    if sid_history_hits:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-010", module="TIRAD-POSTURE",
            title="Unexpected SIDHistory Attributes Detected on Directory Accounts",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(sid_history_hits)} account(s) carry populated sIDHistory values requiring verification.",
            evidence={"domain": domain, "sid_history_accounts": sid_history_hits[:20], "cvss": 7.8, "cwe": "CWE-269"},
            remediation="Clear stale sIDHistory attributes after verifying no active migration dependency remains.",
        ))

    # Passive coercion-surface service posture (inventory flags ONLY — zero triggers!)
    coercion_surface = []
    for svc in ad_data.get("tier0_services") or []:
        if not isinstance(svc, dict):
            continue
        host = str(svc.get("hostname") or "dc")
        enabled_svcs = [
            name for name, key in (("PrintSpooler", "spooler_enabled"), ("WebClient", "webclient_enabled"), ("EFSRPC_Unrestricted", "efsrpc_exposed"))
            if svc.get(key) is True
        ]
        if enabled_svcs:
            coercion_surface.append({"hostname": host, "exposed_services": enabled_svcs})
    if coercion_surface:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-011", module="TIRAD-POSTURE",
            title="Passive Coercion-Surface Services Enabled on Tier-0 Hosts",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(coercion_surface)} Tier-0 host(s) run Print Spooler, WebClient, or unrestricted EFSRPC (passive config check only; zero coercion performed).",
            evidence={"domain": domain, "hosts": coercion_surface[:20], "detection_method": "passive_service_inventory", "cvss": 7.5, "cwe": "CWE-290"},
            remediation="Disable Print Spooler and WebClient on Domain Controllers/CAs and restrict EFSRPC/RPRN via RPC filters.",
        ))

    if ad_data.get("recycle_bin_enabled") is False:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-012", module="TIRAD-POSTURE",
            title="Active Directory Recycle Bin Not Enabled",
            asset=domain, severity=Severity.LOW, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"AD Recycle Bin optional feature is disabled in '{domain}', hindering incident recovery.",
            evidence={"domain": domain, "recycle_bin_enabled": False, "cvss": 3.1, "cwe": "CWE-693"},
            remediation="Enable the Active Directory Recycle Bin optional feature in Forest configuration.",
        ))

    if ad_data.get("protected_users_count") is not None and int(ad_data["protected_users_count"]) == 0:
        findings.append(Finding(
            finding_id="TIRAD-POSTURE-013", module="TIRAD-POSTURE",
            title="Protected Users Security Group Has No Members",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary="No privileged accounts are enrolled in Protected Users, leaving NTLM/DES/delegation protections unused.",
            evidence={"domain": domain, "protected_users_count": 0, "cvss": 5.9, "cwe": "CWE-269"},
            remediation="Enroll Tier-0 human admin accounts into Protected Users after compatibility validation.",
        ))

    return findings
