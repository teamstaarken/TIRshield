from __future__ import annotations

"""
TIRad M24 (A5) — Centralized Windows Authentication Security Baseline & Dashboard.

Evaluates NTLMv1/v2, Kerberos encryption, LDAP signing & CBT, SMB signing &
encryption, machine account quota, Protected Users coverage, and Authentication
Policies / Silos, producing a single structured dashboard summary.
"""

from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def build_auth_security_baseline(
    ad_data: Dict[str, Any],
    *,
    smb_records: List[Dict[str, Any]] | None = None,
    ldap_records: List[Dict[str, Any]] | None = None,
    ntlm_policies: List[Dict[str, Any]] | None = None,
) -> Tuple[Dict[str, Any], List[Finding]]:
    domain = str(ad_data.get("domain") or "unknown.domain")
    ntlm_list = list(ntlm_policies or ad_data.get("ntlm_policies") or [])
    ldap_list = list(ldap_records or ad_data.get("ldap") or [])
    smb_list = list(smb_records or [])

    lm_levels = [int(p["lm_compatibility_level"]) for p in ntlm_list if isinstance(p, dict) and p.get("lm_compatibility_level") is not None]
    ntlm_compliant = (bool(lm_levels) and all(x >= 5 for x in lm_levels)) if lm_levels else None

    ldap_sign_vals = [r.get("ldap_signing_required") for r in ldap_list if isinstance(r, dict) and r.get("ldap_signing_required") is not None]
    ldap_cbt_vals = [r.get("channel_binding_enforced") for r in ldap_list if isinstance(r, dict) and r.get("channel_binding_enforced") is not None]
    smb_sign_vals = [r.get("signing_required") for r in smb_list if isinstance(r, dict) and r.get("signing_required") is not None]
    smb_enc_vals = [r.get("encryption_supported") for r in smb_list if isinstance(r, dict) and r.get("encryption_supported") is not None]

    auth_silos = ad_data.get("auth_policy_silos")
    silos_configured = bool(auth_silos) if auth_silos is not None else None
    protected_users = ad_data.get("protected_users_count")
    maq = ad_data.get("machine_account_quota")
    restrict_ntlm = ad_data.get("restrict_receiving_ntlm")
    krb_aes_enforced = ad_data.get("kerberos_aes_only")

    controls = {
        "ntlmv2_only_enforced": ntlm_compliant,
        "ntlm_restriction_configured": bool(restrict_ntlm) if restrict_ntlm is not None else None,
        "kerberos_aes_only": bool(krb_aes_enforced) if krb_aes_enforced is not None else None,
        "ldap_signing_enforced": (bool(ldap_sign_vals) and all(ldap_sign_vals)) if ldap_sign_vals else None,
        "ldap_channel_binding_enforced": (bool(ldap_cbt_vals) and all(ldap_cbt_vals)) if ldap_cbt_vals else None,
        "smb_signing_enforced": (bool(smb_sign_vals) and all(smb_sign_vals)) if smb_sign_vals else None,
        "smb_encryption_supported": (bool(smb_enc_vals) and all(smb_enc_vals)) if smb_enc_vals else None,
        "machine_account_quota_zero": (int(maq) == 0) if maq is not None else None,
        "protected_users_populated": (int(protected_users) > 0) if protected_users is not None else None,
        "auth_policy_silos_configured": silos_configured,
    }

    assessed = {k: v for k, v in controls.items() if v is not None}
    passed = sum(1 for v in assessed.values() if v is True)
    score_pct = round(100.0 * passed / len(assessed), 1) if assessed else 0.0

    findings: List[Finding] = []
    if silos_configured is False:
        findings.append(Finding(
            finding_id="TIRAD-AUTH-001", module="TIRAD-AUTH",
            title="Authentication Policies and Silos Not Configured for Tier-0",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary="No Kerberos Authentication Policy Silos are configured to confine Tier-0 credential usage.",
            evidence={"domain": domain, "auth_policy_silos_configured": False, "cvss": 6.1, "cwe": "CWE-269"},
            remediation="Deploy Authentication Policies & Silos restricting Tier-0 accounts to PAWs/DCs with shorter TGT lifetimes.",
        ))

    dashboard = {
        "schema": "tirad.auth_baseline_dashboard.v1",
        "domain": domain,
        "controls": controls,
        "controls_assessed": len(assessed),
        "controls_passed": passed,
        "baseline_score_pct": score_pct,
    }
    return dashboard, findings
