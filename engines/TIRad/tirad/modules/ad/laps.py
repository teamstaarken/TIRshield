from __future__ import annotations

"""
TIRad M22 (A2) — Windows LAPS Security Assessment (Strictly Read-Only).

Assesses deployment coverage, legacy Microsoft LAPS vs Windows LAPS,
password-read ACL delegation, backup/encryption configuration, and privileged
account local-admin management posture.

HARD SAFETY BOUNDARY: NEVER reads, retrieves, stores, or exports actual
managed administrator passwords (ms-Mcs-AdmPwd / msLAPS-Password).
"""

from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

LOW_PRIV_OR_BROAD = {"domain users", "authenticated users", "everyone", "helpdesk", "users", "domain computers"}


def audit_windows_laps(ad_data: Dict[str, Any]) -> Tuple[List[Finding], Dict[str, Any]]:
    domain = str(ad_data.get("domain") or "unknown.domain")
    laps = ad_data.get("laps")
    computers = [c for c in (ad_data.get("computers") or []) if isinstance(c, dict) and not c.get("is_dc")]
    if not isinstance(laps, dict) and not any("laps_enabled" in c or "laps_mode" in c for c in computers):
        return [], {"assessed": False, "reason": "no_laps_metadata_in_snapshot"}

    cfg = laps if isinstance(laps, dict) else {}
    findings: List[Finding] = []
    mode = str(cfg.get("mode") or "").strip().lower()  # "windows_laps", "legacy_laps", "hybrid", "none"
    uncovered: List[str] = []
    legacy_hosts: List[str] = []

    for c in computers:
        cname = str(c.get("name") or c.get("sam_account_name") or "host")
        h_mode = str(c.get("laps_mode") or "").strip().lower()
        if c.get("laps_enabled") is False or (c.get("laps_enabled") is None and mode == "none"):
            uncovered.append(cname)
        elif h_mode == "legacy" or h_mode == "legacy_laps":
            legacy_hosts.append(cname)

    if mode == "none" or (not cfg.get("windows_laps_deployed", True) and not cfg.get("legacy_laps_deployed")):
        findings.append(Finding(
            finding_id="TIRAD-LAPS-001", module="TIRAD-LAPS",
            title="Windows LAPS Not Deployed Across Domain Systems",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary="No Windows LAPS or legacy LAPS deployment detected for local administrator password rotation.",
            evidence={"domain": domain, "mode": mode or "none", "detection_method": "laps_config_audit", "cvss": 7.8, "cwe": "CWE-798"},
            remediation="Deploy native Windows LAPS with AD/Entra backup encryption enabled across all servers and workstations.",
        ))

    if mode == "legacy_laps" or legacy_hosts:
        findings.append(Finding(
            finding_id="TIRAD-LAPS-002", module="TIRAD-LAPS",
            title="Legacy Microsoft LAPS Detected (Missing Native Encryption/Backup Controls)",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"Legacy Microsoft LAPS detected (hosts={len(legacy_hosts)}); legacy LAPS stores secrets without native AD password encryption.",
            evidence={"domain": domain, "legacy_hosts_sample": legacy_hosts[:25], "detection_method": "laps_config_audit", "cvss": 6.1, "cwe": "CWE-312"},
            remediation="Migrate from legacy Microsoft LAPS to native Windows LAPS with PasswordEncryptionEnabled=1.",
        ))

    if uncovered:
        findings.append(Finding(
            finding_id="TIRAD-LAPS-003", module="TIRAD-LAPS",
            title="Domain-Joined Systems Missing Expected LAPS Coverage",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"{len(uncovered)} non-DC system(s) lack active LAPS management coverage.",
            evidence={"domain": domain, "uncovered_hosts_sample": uncovered[:30], "uncovered_count": len(uncovered), "cvss": 7.2, "cwe": "CWE-521"},
            remediation="Enroll all uncovered servers/workstations into Windows LAPS GPO management and verify pwdLastSet rotation.",
        ))

    # Password-reading ACL delegation audit (NEVER reads password attribute values!)
    excessive_readers: List[Dict[str, str]] = []
    for entry in cfg.get("read_acl_principals") or []:
        if isinstance(entry, dict):
            principal = str(entry.get("principal") or "")
            scope_ou = str(entry.get("ou") or domain)
            low_p = principal.lower().split("\\", 1)[-1]
            if entry.get("is_non_tier0") or low_p in LOW_PRIV_OR_BROAD or "tier0" in scope_ou.lower() and "domain admins" not in low_p:
                excessive_readers.append({"principal": principal, "ou": scope_ou, "secret_accessed": "NEVER_READ"})
    if excessive_readers:
        findings.append(Finding(
            finding_id="TIRAD-LAPS-004", module="TIRAD-LAPS",
            title="Excessive Windows LAPS Password-Read Delegation Permissions",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(excessive_readers)} principal(s) hold broad/excessive LAPS read ACL delegation (zero passwords read or exported).",
            evidence={"domain": domain, "excessive_readers": excessive_readers[:25], "password_values_read": False, "cvss": 8.2, "cwe": "CWE-732"},
            remediation="Restrict LAPS read rights to dedicated tier-scoped admin groups (never Tier-0 reads for Helpdesk).",
        ))

    enc_issues: List[str] = []
    if cfg.get("encryption_enabled") is False:
        enc_issues.append("Windows LAPS AD password encryption disabled")
    if cfg.get("backup_directory_configured") is False:
        enc_issues.append("Windows LAPS backup directory not configured")
    if cfg.get("dsrm_or_privileged_coverage") is False:
        enc_issues.append("DSRM/privileged local-admin password management not covered")
    if enc_issues:
        findings.append(Finding(
            finding_id="TIRAD-LAPS-005", module="TIRAD-LAPS",
            title="Windows LAPS Encryption, Backup, or Privileged-Account Coverage Weakness",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"LAPS hardening gaps: {'; '.join(enc_issues)}.",
            evidence={"domain": domain, "issues": enc_issues, "password_values_read": False, "cvss": 7.5, "cwe": "CWE-311"},
            remediation="Enable Windows LAPS password encryption, configure authorized backup directory, and enforce DSRM/Tier-0 rotation policy.",
        ))

    summary = {
        "assessed": True,
        "mode": mode or "unknown",
        "non_dc_computers": len(computers),
        "uncovered_count": len(uncovered),
        "legacy_count": len(legacy_hosts),
        "excessive_readers_count": len(excessive_readers),
        "passwords_retrieved": False,
    }
    return findings, summary
