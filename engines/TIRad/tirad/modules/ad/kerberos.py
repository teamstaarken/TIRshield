from __future__ import annotations

"""
TIRad v1.0.0 Strictly Read-Only Kerberos Attribute Exposure Assessment.

Evaluates directory attributes ONLY (SPNs, DONT_REQ_PREAUTH, weak etypes).
Never requests service tickets for cracking and never extracts hashes.
"""

from typing import Any, Dict, List

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

UAC_DONT_REQ_PREAUTH = 0x00400000
UAC_USE_DES_KEY_ONLY = 0x00200000
ETYPE_DES_CBC_CRC = 0x01
ETYPE_DES_CBC_MD5 = 0x02
ETYPE_RC4_HMAC = 0x04
ETYPE_AES128 = 0x08
ETYPE_AES256 = 0x10


def audit_kerberos_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    findings: List[Finding] = []
    domain = str(ad_data.get("domain") or "unknown.domain")
    users = ad_data.get("users") or []

    spn_accounts: List[Dict[str, Any]] = []
    asrep_accounts: List[Dict[str, Any]] = []
    weak_etype_accounts: List[Dict[str, Any]] = []

    for u in users:
        if not isinstance(u, dict) or u.get("enabled", True) is False:
            continue
        sam = str(u.get("sam_account_name") or u.get("name") or "")
        if not sam or sam.lower() == "krbtgt" or sam.endswith("$"):
            continue
        uac = int(u.get("user_account_control") or 0)
        spns = [str(s) for s in (u.get("service_principal_names") or []) if str(s).strip()]
        etypes = int(u.get("supported_encryption_types") or 0)
        is_gmsa = bool(u.get("is_gmsa", False))
        is_priv = bool(u.get("admin_count") or u.get("is_privileged"))

        if spns and not is_gmsa:
            rc4_allowed = (etypes == 0) or bool(etypes & ETYPE_RC4_HMAC)
            spn_accounts.append({
                "account": sam, "spns": spns[:5], "privileged": is_priv,
                "rc4_permitted": rc4_allowed, "password_age_days": u.get("password_age_days"),
            })
        if bool(u.get("dont_req_preauth")) or bool(uac & UAC_DONT_REQ_PREAUTH):
            asrep_accounts.append({"account": sam, "privileged": is_priv})
        has_des = bool(uac & UAC_USE_DES_KEY_ONLY) or bool(etypes & (ETYPE_DES_CBC_CRC | ETYPE_DES_CBC_MD5))
        rc4_only = bool(etypes & ETYPE_RC4_HMAC) and not bool(etypes & (ETYPE_AES128 | ETYPE_AES256))
        if has_des or rc4_only:
            weak_etype_accounts.append({"account": sam, "etypes_mask": etypes, "has_des": has_des, "rc4_only": rc4_only})

    if spn_accounts:
        has_priv = any(a["privileged"] for a in spn_accounts)
        findings.append(Finding(
            finding_id="TIRAD-KRB-001", module="TIRAD-KRB",
            title="Kerberoasting Exposure — User Accounts Configured with SPNs",
            asset=domain, severity=Severity.HIGH if has_priv else Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED,
            zone="tier0" if has_priv else "server_zone",
            summary=f"{len(spn_accounts)} enabled non-gMSA user account(s) have SPNs ({sum(1 for a in spn_accounts if a['privileged'])} privileged).",
            evidence={"domain": domain, "exposed_spn_accounts": spn_accounts[:30], "detection_method": "read_only_directory_attribute_query", "cvss": 8.1 if has_priv else 6.5, "cwe": "CWE-521"},
            remediation="Migrate service accounts to gMSA, remove Admin privileges from SPN accounts, use 25+ char secrets, and enforce AES256.",
        ))

    if asrep_accounts:
        findings.append(Finding(
            finding_id="TIRAD-KRB-002", module="TIRAD-KRB",
            title="AS-REP Roasting Exposure — Kerberos Pre-Authentication Disabled",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"{len(asrep_accounts)} enabled account(s) set DONT_REQ_PREAUTH (0x400000).",
            evidence={"domain": domain, "asrep_accounts": asrep_accounts[:30], "detection_method": "read_only_directory_attribute_query", "cvss": 7.5, "cwe": "CWE-287"},
            remediation="Clear DONT_REQ_PREAUTH (0x400000) on all affected accounts and reset their passwords.",
        ))

    if weak_etype_accounts:
        findings.append(Finding(
            finding_id="TIRAD-KRB-003", module="TIRAD-KRB",
            title="Weak Kerberos Encryption Types Configured (DES / RC4-Only)",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"{len(weak_etype_accounts)} account(s) permit legacy DES or RC4-only Kerberos encryption.",
            evidence={"domain": domain, "weak_etype_accounts": weak_etype_accounts[:30], "detection_method": "read_only_directory_attribute_query", "cvss": 5.9, "cwe": "CWE-327"},
            remediation="Disable DES/RC4 via Kerberos GPO policy and enforce AES128/AES256.",
        ))

    if not (spn_accounts or asrep_accounts or weak_etype_accounts) and users:
        findings.append(Finding(
            finding_id="TIRAD-KRB-001", module="TIRAD-KRB",
            title="Kerberos Account Configuration Meets Baseline",
            asset=domain, severity=Severity.INFO, confidence=Confidence.HIGH,
            status=FindingStatus.VERIFIED_PASS, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Audited {len(users)} user record(s); no SPN, AS-REP, or weak-etype exposures detected.",
            evidence={"domain": domain, "users_audited": len(users)},
        ))
    return findings
