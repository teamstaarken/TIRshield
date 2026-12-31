from __future__ import annotations

"""
TIRad v1.0.0 Read-Only Entra ID / Hybrid Identity & Lifecycle Assessment.

Combines baseline hybrid posture & lifecycle checks with least-privilege
offline deep checks for Entra Connect sync privileges, on-prem/cloud admin
overlap, federation exposure, and sync-host hardening.
"""

from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

REQUIRED_LEAST_PRIV_PERMISSIONS = (
    "Directory.Read.All",
    "Policy.Read.All",
    "AuditLog.Read.All",
    "RoleManagement.Read.Directory",
)


def audit_hybrid_and_lifecycle(ad_data: Dict[str, Any]) -> List[Finding]:
    """Baseline Entra ID / hybrid identity posture and identity lifecycle checks."""
    findings: List[Finding] = []
    domain = str(ad_data.get("domain") or "unknown.domain")

    entra = ad_data.get("entra_hybrid") or {}
    if isinstance(entra, dict) and entra:
        issues: List[str] = []
        if entra.get("ad_connect_tier0_isolated") is False:
            issues.append("Entra Connect sync server is not isolated in Tier-0")
        if entra.get("seamless_sso_key_age_days") is not None and int(entra["seamless_sso_key_age_days"]) > 30:
            issues.append(f"Seamless SSO AZUREADSSOACC key age is {entra['seamless_sso_key_age_days']}d (>30d)")
        if entra.get("ca_mfa_all_admins") is False:
            issues.append("Conditional Access MFA not enforced for all hybrid/cloud admins")
        if entra.get("legacy_auth_blocked") is False:
            issues.append("Legacy authentication protocols not blocked in Conditional Access")
        if issues:
            findings.append(Finding(
                finding_id="TIRAD-ENTRA-001", module="TIRAD-ENTRA",
                title="Hybrid Identity / Entra ID Security Posture Gaps",
                asset=str(entra.get("tenant") or domain),
                severity=Severity.HIGH, confidence=Confidence.HIGH,
                status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Identified {len(issues)} hybrid identity gap(s): {'; '.join(issues)}.",
                evidence={"tenant": entra.get("tenant") or domain, "issues": issues, "cvss": 8.2, "cwe": "CWE-287"},
                remediation="Isolate Entra Connect inside Tier-0, rotate AZUREADSSOACC every 30 days, block legacy auth, and enforce phishing-resistant MFA for admins.",
            ))

    lifecycle_hits: List[Dict[str, Any]] = []
    for u in ad_data.get("users") or []:
        if not isinstance(u, dict) or u.get("enabled", True) is False:
            continue
        sam = str(u.get("sam_account_name") or u.get("name") or "")
        if u.get("is_leaver") is True:
            lifecycle_hits.append({"account": sam, "issue": "Active account flagged as terminated/leaver"})
        if u.get("admin_count") == 1 and u.get("is_current_tier0_member") is False:
            lifecycle_hits.append({"account": sam, "issue": "Orphaned adminCount=1 account outside Tier-0 groups"})
        if u.get("password_never_expires") is True and (u.get("admin_count") == 1 or u.get("is_privileged")):
            lifecycle_hits.append({"account": sam, "issue": "Privileged account has PasswordNeverExpires set"})

    if lifecycle_hits:
        findings.append(Finding(
            finding_id="TIRAD-LIFE-001", module="TIRAD-LIFE",
            title="Identity Lifecycle Weaknesses (Leavers / AdminCount Orphans / Non-Expiring Privileged)",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Found {len(lifecycle_hits)} identity lifecycle issue(s) in '{domain}'.",
            evidence={"domain": domain, "issues": lifecycle_hits[:30], "cvss": 7.5, "cwe": "CWE-269"},
            remediation="Disable leaver accounts immediately, clean orphaned adminCount=1 flags and ACLs, and rotate privileged credentials or migrate to gMSA.",
        ))
    return findings


def audit_hybrid_deep(ad_data: Dict[str, Any]) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Least-privilege offline adapter covering Entra ID Connect sync privileges,
    on-prem/cloud admin overlap, federation exposure, and sync-host hardening.
    """
    entra = ad_data.get("entra_hybrid") or {}
    if not isinstance(entra, dict) or not entra:
        return [], {"assessed": False, "required_least_priv_permissions": list(REQUIRED_LEAST_PRIV_PERMISSIONS)}

    tenant = str(entra.get("tenant") or ad_data.get("domain") or "entra-tenant")
    issues: List[Dict[str, str]] = []
    if entra.get("sync_account_excessive_privs") is True:
        issues.append({"area": "sync_account", "detail": "MSOL_/ADSync account holds excessive privileges beyond documented sync scope"})
    if entra.get("onprem_cloud_admin_overlap") is True:
        issues.append({"area": "admin_overlap", "detail": "Same identity holds both on-prem Tier-0 and cloud Global Admin roles"})
    if entra.get("federation_signing_cert_expiring_days") is not None and int(entra["federation_signing_cert_expiring_days"]) <= 30:
        issues.append({"area": "federation", "detail": f"ADFS/federation token-signing cert expires in {entra['federation_signing_cert_expiring_days']}d"})
    if entra.get("adfs_extranet_lockout_enabled") is False:
        issues.append({"area": "federation", "detail": "ADFS Extranet Smart Lockout is disabled"})
    if entra.get("sync_host_hardened") is False:
        issues.append({"area": "sync_infra", "detail": "Entra Connect host lacks Tier-0 PAW/hardening controls"})

    findings: List[Finding] = []
    if issues:
        findings.append(Finding(
            finding_id="TIRAD-ENTRA-002", module="TIRAD-ENTRA",
            title="Hybrid Identity Sync, Federation, or Admin-Overlap Exposure",
            asset=tenant, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="cloud_tier0",
            summary=f"Detected {len(issues)} deep hybrid identity risk(s) on '{tenant}'.",
            evidence={
                "tenant": tenant, "issues": issues,
                "least_priv_collection_profile": list(REQUIRED_LEAST_PRIV_PERMISSIONS),
                "detection_method": "hybrid_config_audit",
                "cvss": 8.4, "cwe": "CWE-269",
            },
            remediation="Separate on-prem and cloud admin accounts, harden Entra Connect as Tier-0, tighten sync ACLs, and rotate federation certificates.",
        ))

    summary = {
        "assessed": True,
        "tenant": tenant,
        "issues_count": len(issues),
        "required_least_priv_permissions": list(REQUIRED_LEAST_PRIV_PERMISSIONS),
    }
    return findings, summary
