from __future__ import annotations

"""
TIRad v1.0.0 Unified GPO & SYSVOL Security Analysis Engine.

Read-only analysis covering:
  - Excessive GPO edit/DACL rights and indirect non-Tier-0 Tier-0 influence paths
  - Legacy GPP `cpassword` XML attribute presence (NEVER decrypts or stores values)
  - SYSVOL GPP preference XML metadata (`Groups.xml`, `Services.xml`,
    `ScheduledTasks.xml`, `Drives.xml`, `DataSources.xml`, `Registry.xml`)
  - Insecure startup/logon script permissions & unlinked/orphaned GPO hygiene
  - Inheritance weaknesses, cross-GPO setting conflicts, and high-risk policy
    settings (`AlwaysInstallElevated`, `WDigest UseLogonCredential`, LLMNR,
    NBT-NS, WPAD, password/audit/firewall/signing baselines)
"""

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

_CPASSWORD_PRESENCE_RE = re.compile(r"\bcpassword\s*=", re.IGNORECASE)
_LOCAL_ADMIN_GROUP_RE = re.compile(r'name\s*=\s*"([^"]*Administrators[^"]*)"', re.IGNORECASE)
_INTERESTING_GPP_FILES = {
    "groups.xml", "services.xml", "scheduledtasks.xml",
    "drives.xml", "datasources.xml", "registry.xml",
}

LOW_PRIV_NAMES = {"domain users", "authenticated users", "everyone", "users", "domain computers"}
EXPECTED_TIER0_GPO_EDITORS = {
    "system", "nt authority\\system", "domain admins", "enterprise admins",
    "administrators", "builtin\\administrators", "enterprise domain controllers",
    "creator owner",
}
WRITE_RIGHTS = {"genericall", "writedacl", "writeowner", "genericwrite", "editsettings", "writeproperty", "modify", "fullcontrol"}


def _norm_right(raw: Any) -> str:
    return str(raw or "").strip().lower().replace(" ", "").replace("_", "")


def _is_low_priv_or_non_t0(principal: str, ace: Dict[str, Any]) -> bool:
    if ace.get("is_non_tier0") is True:
        return True
    if ace.get("is_non_tier0") is False:
        return False
    raw = str(principal or "").strip().lower()
    short = raw.split("\\", 1)[-1]
    if short in LOW_PRIV_NAMES:
        return True
    return (raw not in EXPECTED_TIER0_GPO_EDITORS) and (short not in EXPECTED_TIER0_GPO_EDITORS)


def audit_gpo_and_sysvol(
    ad_data: Dict[str, Any],
    *,
    sysvol_dir: Optional[Path] = None,
) -> List[Finding]:
    """Audit GPO DACLs, legacy GPP `cpassword` presence, and SYSVOL preference XML metadata."""
    findings: List[Finding] = []
    domain = str(ad_data.get("domain") or "unknown.domain")

    gpo_acl_hits: List[Dict[str, Any]] = []
    for g in ad_data.get("gpos") or []:
        if not isinstance(g, dict):
            continue
        gname = str(g.get("name") or g.get("display_name") or "GPO")
        for ace in g.get("acls") or []:
            if not isinstance(ace, dict):
                continue
            principal = str(ace.get("principal") or "")
            low_p = principal.lower().split("\\", 1)[-1]
            right = _norm_right(ace.get("right"))
            if (low_p in LOW_PRIV_NAMES or ace.get("is_non_tier0")) and right in ("genericall", "writedacl", "writeowner", "genericwrite", "editsettings"):
                gpo_acl_hits.append({"gpo": gname, "principal": principal, "right": ace.get("right"), "linked_tier0": bool(g.get("linked_to_tier0"))})

    if gpo_acl_hits:
        has_t0 = any(h["linked_tier0"] for h in gpo_acl_hits)
        findings.append(Finding(
            finding_id="TIRAD-GPO-001", module="TIRAD-GPO",
            title="Excessive Write Permissions on Active Directory GPOs",
            asset=domain, severity=Severity.CRITICAL if has_t0 else Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0" if has_t0 else "server_zone",
            summary=f"{len(gpo_acl_hits)} GPO DACL entry(ies) allow non-Tier-0 modification.",
            evidence={"domain": domain, "gpo_acls": gpo_acl_hits[:20], "cvss": 9.0 if has_t0 else 7.5, "cwe": "CWE-732"},
            remediation="Restrict GPO edit rights exclusively to Tier-0 administrators under change control.",
        ))

    # cpassword metadata detection ONLY — never decrypt or store secret bytes!
    cpassword_files: List[Dict[str, Any]] = []
    for item in ad_data.get("gpp_cpassword_hits") or []:
        if isinstance(item, dict):
            cpassword_files.append({"file": str(item.get("file") or "SYSVOL XML"), "gpp_type": str(item.get("gpp_type") or "Preferences"), "value_stored": "[REDACTED_NOT_EXTRACTED]"})
        else:
            cpassword_files.append({"file": str(item), "gpp_type": "Preferences", "value_stored": "[REDACTED_NOT_EXTRACTED]"})

    gpp_xml_hits: List[Dict[str, Any]] = []
    for entry in ad_data.get("gpp_xml_findings") or []:
        if isinstance(entry, dict):
            gpp_xml_hits.append({
                "file": str(entry.get("file") or "SYSVOL XML"),
                "xml_type": str(entry.get("xml_type") or "Preferences"),
                "detail": str(entry.get("detail") or "Legacy GPP preference XML present"),
                "secrets_extracted": False,
            })

    if sysvol_dir and Path(sysvol_dir).exists():
        for xml_file in sorted(Path(sysvol_dir).rglob("*.xml")):
            try:
                content = xml_file.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                continue
            fname_low = xml_file.name.lower()
            if _CPASSWORD_PRESENCE_RE.search(content):
                cpassword_files.append({
                    "file": str(xml_file.name),
                    "gpp_type": xml_file.parent.name,
                    "value_stored": "[REDACTED_NOT_EXTRACTED]",
                })
            if fname_low in _INTERESTING_GPP_FILES:
                detail = f"Legacy GPP file '{xml_file.name}' discovered in SYSVOL"
                if fname_low == "groups.xml" and _LOCAL_ADMIN_GROUP_RE.search(content):
                    detail = "Groups.xml modifies local Administrators membership (review read-only)"
                gpp_xml_hits.append({
                    "file": xml_file.name,
                    "xml_type": xml_file.parent.name,
                    "detail": detail,
                    "secrets_extracted": False,
                })

    if cpassword_files:
        findings.append(Finding(
            finding_id="TIRAD-GPO-002", module="TIRAD-GPO",
            title="Legacy Group Policy Preferences (GPP) cpassword Attribute Present",
            asset=f"SYSVOL ({domain})", severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Detected {len(cpassword_files)} SYSVOL XML file(s) containing legacy cpassword attributes (values NOT extracted or decrypted).",
            evidence={"domain": domain, "affected_files": cpassword_files[:25], "detection_method": "read_only_xml_attribute_presence", "cvss": 9.3, "cwe": "CWE-312"},
            remediation="Remove legacy GPP password entries from SYSVOL immediately, rotate affected credentials, and deploy LAPS/gMSA.",
        ))

    if gpp_xml_hits:
        findings.append(Finding(
            finding_id="TIRAD-GPO-XML", module="TIRAD-GPO",
            title="Legacy SYSVOL GPP Preference XML Configurations Detected",
            asset=f"SYSVOL ({domain})", severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.OBSERVATION, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"Catalogued {len(gpp_xml_hits)} legacy GPP XML file(s) (Groups/Services/ScheduledTasks/Drives/Registry) for manual review without decrypting secrets.",
            evidence={"domain": domain, "gpp_xml_files": gpp_xml_hits[:30], "detection_method": "read_only_sysvol_xml_metadata", "cvss": 5.3, "cwe": "CWE-200"},
            remediation="Audit Groups.xml/Services.xml/ScheduledTasks.xml for broad local-admin mappings or stale references and replace with modern baselines.",
        ))

    return findings


def audit_gpo_deep(ad_data: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Finding], Dict[str, Any]]:
    """
    Deep GPO analysis returning (graph_edges, findings, gpo_summary):
    indirect Tier-0 control paths, script ACLs, inheritance/conflict checks,
    unlinked GPO hygiene, and high-risk endpoint policy settings.
    """
    domain = str(ad_data.get("domain") or "unknown.domain")
    gpos = [g for g in (ad_data.get("gpos") or []) if isinstance(g, dict)]
    if not gpos:
        return [], [], {"gpos_audited": 0, "tier0_gpos": 0, "indirect_paths_count": 0, "unlinked_gpos_count": 0}

    edges: List[Dict[str, Any]] = []
    findings: List[Finding] = []
    dc_policy_issues: List[Dict[str, Any]] = []
    harden_issues: List[Dict[str, Any]] = []
    script_issues: List[Dict[str, Any]] = []
    inheritance_issues: List[Dict[str, Any]] = []
    policy_inconsistencies: List[Dict[str, Any]] = []
    indirect_paths: List[Dict[str, Any]] = []
    unlinked_gpos: List[str] = []
    tier0_gpo_count = 0

    group_map = {
        str(k).strip().lower().split("\\", 1)[-1]: [str(m) for m in (v or [])]
        for k, v in (ad_data.get("group_memberships") or {}).items()
    }
    policy_by_setting: Dict[str, Dict[str, Set[str]]] = {}

    for g in gpos:
        gname = str(g.get("name") or g.get("display_name") or "Unnamed-GPO")
        links = [str(x) for x in (g.get("linked_ous") or g.get("links") or [])]
        is_t0 = bool(g.get("linked_to_tier0")) or any(
            any(tok in lk.lower() for tok in ("domain controllers", "tier0", "tier-0", "admin", "dc="))
            for lk in links
        )
        if is_t0:
            tier0_gpo_count += 1
        if g.get("unlinked") is True or (g.get("linked_ous") == [] and not g.get("linked_to_tier0") and "linked_ous" in g):
            unlinked_gpos.append(gname)

        for ace in g.get("acls") or []:
            if not isinstance(ace, dict):
                continue
            principal = str(ace.get("principal") or "").strip()
            right = _norm_right(ace.get("right"))
            if not principal or right not in WRITE_RIGHTS:
                continue
            if _is_low_priv_or_non_t0(principal, ace):
                gnode = f"GPO:{gname}"
                tgt = "Tier-0: Domain Controllers" if is_t0 else (links[0] if links else "OU:LinkedSystems")
                edges.append({
                    "source": principal,
                    "relation": f"GPOWrite({ace.get('right')})",
                    "target": gnode,
                    "evidence_state": "observed",
                    "evidence_ref": "TIRAD-GPO-DEEP-001" if is_t0 else "TIRAD-GPO-DEEP-002",
                })
                edges.append({
                    "source": gnode,
                    "relation": "AppliesConfigTo",
                    "target": tgt,
                    "evidence_state": "observed",
                    "evidence_ref": "TIRAD-GPO-DEEP-001" if is_t0 else "TIRAD-GPO-DEEP-002",
                })
                indirect_paths.append({
                    "principal": principal,
                    "gpo": gname,
                    "right": str(ace.get("right")),
                    "target": tgt,
                    "tier0_impact": is_t0,
                    "via_members": group_map.get(principal.lower().split("\\", 1)[-1], [])[:10],
                })

        for sc in g.get("scripts") or []:
            if not isinstance(sc, dict):
                continue
            spath = str(sc.get("path") or sc.get("name") or "script")
            stype = str(sc.get("type") or "logon")
            for wp in sc.get("writable_by") or []:
                if str(wp).strip().lower().split("\\", 1)[-1] in LOW_PRIV_NAMES or sc.get("non_tier0_writable"):
                    script_issues.append({
                        "gpo": gname, "script": spath, "script_type": stype,
                        "writable_by": str(wp), "linked_tier0": is_t0,
                    })

        if g.get("block_inheritance_on_tier0") is True:
            inheritance_issues.append({"gpo": gname, "issue": "Block Inheritance enabled on Tier-0/DC OU"})
        if g.get("enforced") is True and g.get("link_enabled") is False:
            inheritance_issues.append({"gpo": gname, "issue": "GPO marked Enforced while link is disabled"})
        if g.get("unverified_wmi_filter") is True:
            inheritance_issues.append({"gpo": gname, "issue": "GPO relies on permissive/unverified WMI filter"})

        settings = g.get("security_settings") or {}
        if isinstance(settings, dict):
            for k, v in settings.items():
                val_str = str(v).strip().lower()
                policy_by_setting.setdefault(str(k), {}).setdefault(val_str, set()).add(gname)

            if settings.get("min_password_length") is not None and int(settings["min_password_length"]) < 12:
                dc_policy_issues.append({"gpo": gname, "setting": "min_password_length", "actual": settings["min_password_length"], "expected": ">=12"})
            if settings.get("audit_logon_events") in (False, "none", "disabled"):
                dc_policy_issues.append({"gpo": gname, "setting": "audit_logon_events", "actual": settings["audit_logon_events"], "expected": "Success and Failure"})
            if settings.get("firewall_domain_enabled") is False:
                dc_policy_issues.append({"gpo": gname, "setting": "firewall_domain_enabled", "actual": False, "expected": True})
            if settings.get("smb_signing_required") is False:
                dc_policy_issues.append({"gpo": gname, "setting": "smb_signing_required", "actual": False, "expected": True})
            if settings.get("ldap_signing_required") is False and is_t0:
                dc_policy_issues.append({"gpo": gname, "setting": "ldap_signing_required", "actual": False, "expected": True})
            if settings.get("powershell_scriptblock_logging") is False:
                dc_policy_issues.append({"gpo": gname, "setting": "powershell_scriptblock_logging", "actual": False, "expected": True})

            # High-risk endpoint hardening settings often missed in automated checks
            if settings.get("always_install_elevated") is True:
                harden_issues.append({"gpo": gname, "setting": "AlwaysInstallElevated", "actual": True, "expected": False, "detail": "Allows non-admin users to run MSI installers with SYSTEM privileges"})
            if settings.get("wdigest_use_logon_credential") is True:
                harden_issues.append({"gpo": gname, "setting": "WDigest UseLogonCredential", "actual": True, "expected": False, "detail": "Enables plaintext credential caching in LSASS memory"})
            if settings.get("llmnr_enabled") is True:
                harden_issues.append({"gpo": gname, "setting": "LLMNR (EnableMulticast)", "actual": True, "expected": False, "detail": "GPO permits multicast LLMNR name resolution"})
            if settings.get("nbtns_enabled") is True:
                harden_issues.append({"gpo": gname, "setting": "NBT-NS", "actual": True, "expected": False, "detail": "GPO leaves NetBIOS over TCP/IP name resolution enabled"})
            if settings.get("wpad_enabled") is True:
                harden_issues.append({"gpo": gname, "setting": "WPAD", "actual": True, "expected": False, "detail": "GPO permits automatic proxy discovery (WPAD)"})

    for s_key, val_map in policy_by_setting.items():
        if len(val_map) > 1:
            policy_inconsistencies.append({
                "setting": s_key,
                "values": {val: sorted(gset) for val, gset in sorted(val_map.items())},
            })

    t0_indirect = [x for x in indirect_paths if x["tier0_impact"]]
    if t0_indirect:
        findings.append(Finding(
            finding_id="TIRAD-GPO-DEEP-001", module="TIRAD-GPO",
            title="Indirect Non-Tier-0 GPO Control Over Privileged / DC Systems",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(t0_indirect)} non-Tier-0 permission(s) allow modifying GPOs applied to Domain Controllers or Tier-0 OUs.",
            evidence={"domain": domain, "indirect_tier0_paths": t0_indirect[:25], "detection_method": "gpo_deep_acl_audit", "cvss": 9.3, "cwe": "CWE-732"},
            remediation="Restrict edit/DACL/GPO-link rights on all Tier-0 GPOs strictly to Tier-0 administrators and monitor Event ID 5136.",
        ))

    if script_issues:
        has_t0 = any(s["linked_tier0"] for s in script_issues)
        findings.append(Finding(
            finding_id="TIRAD-GPO-DEEP-003", module="TIRAD-GPO",
            title="Insecure GPO Startup / Logon Script Write Permissions",
            asset=f"SYSVOL ({domain})", severity=Severity.CRITICAL if has_t0 else Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0" if has_t0 else "server_zone",
            summary=f"{len(script_issues)} GPO startup/logon script(s) in SYSVOL are writable by non-Tier-0 principals.",
            evidence={"domain": domain, "scripts": script_issues[:25], "detection_method": "sysvol_script_acl_audit", "cvss": 9.0 if has_t0 else 7.8, "cwe": "CWE-732"},
            remediation="Lock down SYSVOL script NTFS ACLs to Domain Admins/SYSTEM only and sign PowerShell scripts.",
        ))

    if dc_policy_issues:
        findings.append(Finding(
            finding_id="TIRAD-GPO-DEEP-004", module="TIRAD-GPO",
            title="GPO Security Policy Gaps (Password / Audit / Firewall / Signing)",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Detected {len(dc_policy_issues)} weakened security setting(s) across GPO baselines.",
            evidence={"domain": domain, "policy_gaps": dc_policy_issues[:30], "detection_method": "gpo_settings_baseline_audit", "cvss": 7.4, "cwe": "CWE-16"},
            remediation="Align password, advanced audit, firewall, PowerShell logging, SMB, and LDAP signing GPOs to CIS/Microsoft baselines.",
        ))

    if harden_issues:
        has_priv_esc = any(i["setting"] in ("AlwaysInstallElevated", "WDigest UseLogonCredential") for i in harden_issues)
        findings.append(Finding(
            finding_id="TIRAD-GPO-HARDEN", module="TIRAD-GPO",
            title="High-Risk GPO Hardening Gaps (AlwaysInstallElevated / WDigest / Name Resolution)",
            asset=domain, severity=Severity.HIGH if has_priv_esc else Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"Detected {len(harden_issues)} dangerous GPO endpoint hardening setting(s) weakening privilege isolation or credential hygiene.",
            evidence={"domain": domain, "hardening_issues": harden_issues[:25], "detection_method": "gpo_registry_hardening_audit", "cvss": 8.2 if has_priv_esc else 5.8, "cwe": "CWE-16"},
            remediation="Disable AlwaysInstallElevated, set WDigest UseLogonCredential=0, and turn off LLMNR, NBT-NS, and WPAD via GPO.",
        ))

    if inheritance_issues or policy_inconsistencies or unlinked_gpos:
        findings.append(Finding(
            finding_id="TIRAD-GPO-DEEP-005", module="TIRAD-GPO",
            title="GPO Inheritance Weaknesses, Unlinked GPOs, or Conflicting Settings",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL if (inheritance_issues or policy_inconsistencies) else FindingStatus.OBSERVATION,
            evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=(
                f"Detected {len(inheritance_issues)} inheritance issue(s), "
                f"{len(policy_inconsistencies)} conflicting setting(s), and {len(unlinked_gpos)} unlinked/orphaned GPO(s)."
            ),
            evidence={"domain": domain, "inheritance_issues": inheritance_issues[:20], "conflicts": policy_inconsistencies[:20], "unlinked_gpos": unlinked_gpos[:20], "detection_method": "gpo_precedence_audit", "cvss": 5.8, "cwe": "CWE-16"},
            remediation="Resolve conflicting GPO security values, remove Block Inheritance on Tier-0 OUs, and archive/remove stale unlinked GPOs.",
        ))

    summary = {
        "gpos_audited": len(gpos),
        "tier0_gpos": tier0_gpo_count,
        "indirect_paths_count": len(indirect_paths),
        "script_issues_count": len(script_issues),
        "policy_gaps_count": len(dc_policy_issues),
        "hardening_issues_count": len(harden_issues),
        "conflicts_count": len(policy_inconsistencies),
        "unlinked_gpos_count": len(unlinked_gpos),
    }
    return edges, findings, summary
