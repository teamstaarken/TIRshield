from __future__ import annotations

"""
TIRad v1.0.0 Strictly Read-Only Active Directory ACL & Privilege Correlation Engine.

Assesses ACE metadata ONLY — never modifies DACLs, never executes DCSync,
never creates Shadow Credentials, never reads gMSA `msDS-ManagedPassword`,
and never abuses delegation.

Detects:
  - GenericAll, WriteDACL, WriteOwner, Owns, AllExtendedRights, GenericWrite,
    ForceChangePassword, AddMember / WriteProperty(member)
  - 2-right DCSync ACL pair (DS-Replication-Get-Changes + DS-Replication-Get-Changes-All)
  - Shadow Credentials write ACEs (AddKeyCredentialLink / msDS-KeyCredentialLink)
  - RBCD write ACEs (msDS-AllowedToActOnBehalfOfOtherIdentity) & configured RBCD
  - gMSA ReadGMSAPassword / PrincipalsAllowedToRetrieveManagedPassword metadata
  - Logon scriptPath / homeDirectory write ACEs
  - Delegation (`msDS-AllowedToDelegateTo`) & PKI flag (`msPKI-Certificate-Name-Flag`) write ACEs
  - Targeted Kerberoasting write ACEs (WriteProperty:servicePrincipalName)
  - UserAccountControl write ACEs and gpLink / GPO write ACEs
  - Transitive nested group memberships (cycle-protected) marked `inferred`
"""

from collections import defaultdict, deque
from typing import Any, Dict, List, Set, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

DANGEROUS_RIGHTS: Dict[str, Tuple[str, str]] = {
    "genericall": ("Critical", "Full control over AD object including DACL, password reset, and membership changes"),
    "writedacl": ("Critical", "Can grant arbitrary permissions (including replication or GenericAll) on target object"),
    "writeowner": ("Critical", "Can take ownership of AD object and alter its DACL"),
    "owns": ("Critical", "Owns AD object and implicitly holds WRITE_DAC privileges"),
    "allextendedrights": ("Critical", "Grants all extended rights including password reset and replication where applicable"),
    "genericwrite": ("High", "Can modify sensitive attributes such as SPNs, logon scripts, or RBCD"),
    "user-force-change-password": ("High", "Can reset target account password without knowing current secret"),
    "forcechangepassword": ("High", "Can reset target account password without knowing current secret"),
    "addmember": ("High", "Can add principals to the target AD group"),
    "writeproperty:member": ("High", "Can modify group membership"),
    "self-membership": ("Medium", "Can add self to the target group"),
    "writeproperty:useraccountcontrol": ("High", "Can toggle sensitive UAC flags (e.g., pre-auth or delegation)"),
    "writeproperty:gplink": ("High", "Can link arbitrary Group Policy Objects to target OU/domain"),
    "writeproperty:serviceprincipalname": ("High", "Targeted Kerberoasting risk: can set SPN on target account"),
    "writeproperty:msds-keycredentiallink": ("Critical", "Shadow Credentials risk: can write msDS-KeyCredentialLink"),
    "addkeycredentiallink": ("Critical", "Shadow Credentials risk: can write msDS-KeyCredentialLink"),
    "writeproperty:msds-allowedtoactonbehalfofotheridentity": ("Critical", "RBCD takeover risk on target computer/service object"),
    "readgmsapassword": ("High", "Delegated read access to gMSA password metadata (secret values NEVER read)"),
    "writeproperty:msds-groupmsamembership": ("Critical", "Can modify which principals may retrieve a gMSA password"),
    "writeproperty:scriptpath": ("High", "Can modify logon scriptPath to redirect script execution at user sign-in"),
    "writeproperty:homedirectory": ("Medium", "Can modify user homeDirectory attribute"),
    "writeproperty:msds-allowedtodelegateto": ("Critical", "Can alter constrained delegation target SPNs"),
    "writeproperty:mspki-certificate-name-flag": ("Critical", "Can weaken ADCS certificate template SAN flags (ESC4 prerequisite)"),
    "ds-replication-get-changes": ("High", "Partial replication right (forms DCSync ACL pair when combined with Get-Changes-All)"),
    "ds-replication-get-changes-all": ("Critical", "Replication secret right (DCSync ACL exposure; assessed read-only only)"),
}

# Well-known extended-right / attribute GUIDs (lowercased)
GUID_TO_RIGHT = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "ds-replication-get-changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "ds-replication-get-changes-all",
    "00299570-246d-11d0-a768-00aa006e0529": "user-force-change-password",
    "5b47d60f-6090-40b2-9f37-2a4de88f3063": "writeproperty:msds-keycredentiallink",
    "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "writeproperty:msds-allowedtoactonbehalfofotheridentity",
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "writeproperty:serviceprincipalname",
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "writeproperty:member",
    "bf967a68-0de6-11d0-a285-00aa003049e2": "writeproperty:useraccountcontrol",
    "f30e3bbe-9ff0-11d1-b603-0000f80367c1": "writeproperty:gplink",
    "bf967a0a-0de6-11d0-a285-00aa003049e2": "writeproperty:scriptpath",
    "bf967985-0de6-11d0-a285-00aa003049e2": "writeproperty:homedirectory",
    "73d01944-6e82-475e-9682-6c7f6f99f67e": "writeproperty:msds-allowedtodelegateto",
    "ea1dddc4-60ff-416e-8cc0-17cee534bce7": "writeproperty:mspki-certificate-name-flag",
    "888eedd6-ce04-df40-b462-b8a50e41ba38": "writeproperty:msds-groupmsamembership",
}

EXPECTED_TIER0_PRINCIPALS = {
    "system", "nt authority\\system", "domain admins", "enterprise admins",
    "administrators", "builtin\\administrators", "enterprise domain controllers",
    "domain controllers",
}
LOW_PRIV_GMSA_READERS = {"domain users", "authenticated users", "everyone", "users", "domain computers"}


def _norm_principal(name: str) -> str:
    low = str(name or "").strip().lower()
    return low.split("\\", 1)[1] if "\\" in low else low


def _normalize_right(ace: Dict[str, Any]) -> str:
    raw = str(ace.get("right") or "").strip().lower().replace(" ", "")
    guid = str(ace.get("object_type_guid") or ace.get("guid") or "").strip().lower()
    if guid in GUID_TO_RIGHT:
        return GUID_TO_RIGHT[guid]
    if raw in GUID_TO_RIGHT:
        return GUID_TO_RIGHT[raw]
    attr = str(ace.get("attribute") or "").strip().lower().replace(" ", "")
    if raw == "writeproperty" and attr:
        return f"writeproperty:{attr}"
    return raw


def _is_tier0_target(target_obj: str, ace: Dict[str, Any]) -> bool:
    if bool(ace.get("target_is_privileged", False)):
        return True
    low = target_obj.lower()
    return any(tok in low for tok in ("domain admins", "enterprise admins", "schema admins", "krbtgt", "adminsdholder", "dc=", "domain controllers"))


def _expand_nested_members(group_map: Dict[str, List[str]]) -> Dict[str, Set[str]]:
    norm_groups: Dict[str, List[str]] = {
        _norm_principal(k): [str(m) for m in (v or [])]
        for k, v in group_map.items()
    }
    resolved: Dict[str, Set[str]] = {}
    for grp_key in norm_groups:
        visited: Set[str] = set()
        visited_keys: Set[str] = set()
        q: deque[str] = deque(norm_groups.get(grp_key) or [])
        while q:
            m = q.popleft()
            mk = _norm_principal(m)
            if mk in visited_keys:
                continue
            visited_keys.add(mk)
            visited.add(m)
            for sub in norm_groups.get(mk) or []:
                if _norm_principal(sub) not in visited_keys:
                    q.append(sub)
        resolved[grp_key] = visited
    return resolved


def audit_ad_acls(ad_data: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Finding]]:
    findings: List[Finding] = []
    domain = str(ad_data.get("domain") or "unknown.domain")
    acl_entries = list(ad_data.get("acls") or [])
    group_map = dict(ad_data.get("group_memberships") or {})
    nested = _expand_nested_members(group_map)

    observed_direct: List[Dict[str, Any]] = []
    inferred_indirect: List[Dict[str, Any]] = []
    shadow_hits: List[Dict[str, Any]] = []
    rbcd_hits: List[Dict[str, Any]] = []
    gmsa_hits: List[Dict[str, Any]] = []
    script_hits: List[Dict[str, Any]] = []
    deleg_hits: List[Dict[str, Any]] = []
    repl_rights_by_principal: Dict[str, Set[str]] = defaultdict(set)
    graph_edges: List[Dict[str, str]] = []

    for grp, members in group_map.items():
        for mem in members or []:
            graph_edges.append({
                "source": str(mem), "relation": "MemberOf", "target": str(grp),
                "evidence_state": "observed", "evidence_ref": "AD-GROUP-MEMBERSHIP",
            })

    for ace in acl_entries:
        if not isinstance(ace, dict):
            continue
        if str(ace.get("access_type", "Allow")).lower() != "allow":
            continue
        principal = str(ace.get("principal") or "").strip()
        target_obj = str(ace.get("target_object") or "").strip()
        if not principal or not target_obj:
            continue
        if principal.lower() in EXPECTED_TIER0_PRINCIPALS or _norm_principal(principal) in EXPECTED_TIER0_PRINCIPALS:
            continue

        norm_right = _normalize_right(ace)
        if norm_right not in DANGEROUS_RIGHTS:
            continue

        if norm_right in ("ds-replication-get-changes", "ds-replication-get-changes-all"):
            repl_rights_by_principal[principal].add(norm_right)
            if norm_right == "ds-replication-get-changes-all":
                graph_edges.append({
                    "source": principal, "relation": "DCSyncACL:GetChangesAll", "target": f"Tier-0: {domain}",
                    "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-DCSYNC",
                })
            continue

        risk_level, impact = DANGEROUS_RIGHTS[norm_right]
        target_t0 = _is_tier0_target(target_obj, ace)
        raw_label = str(ace.get("right") or norm_right)
        entry = {
            "principal": principal,
            "target_object": target_obj,
            "permission": norm_right,
            "raw_right": raw_label,
            "impact": impact,
            "risk_level": risk_level if target_t0 else ("High" if risk_level == "Critical" else "Medium"),
            "is_inherited": bool(ace.get("is_inherited", False)),
            "target_is_privileged": target_t0,
        }

        if norm_right in ("addkeycredentiallink", "writeproperty:msds-keycredentiallink"):
            shadow_hits.append(entry)
            graph_edges.append({
                "source": principal, "relation": "ShadowCredACL", "target": target_obj,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-SHADOW",
            })
        elif norm_right == "writeproperty:msds-allowedtoactonbehalfofotheridentity":
            rbcd_hits.append(entry)
            graph_edges.append({
                "source": principal, "relation": "RBCDACL", "target": target_obj,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-RBCD",
            })
        elif norm_right in ("readgmsapassword", "writeproperty:msds-groupmsamembership"):
            gmsa_hits.append({**entry, "secret_value_read": False})
            graph_edges.append({
                "source": principal, "relation": "gMSAReadACL", "target": target_obj,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-GMSA",
            })
        elif norm_right in ("writeproperty:scriptpath", "writeproperty:homedirectory"):
            script_hits.append(entry)
            graph_edges.append({
                "source": principal, "relation": "ScriptPathACL", "target": target_obj,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-SCRIPT",
            })
        elif norm_right in ("writeproperty:msds-allowedtodelegateto", "writeproperty:mspki-certificate-name-flag"):
            deleg_hits.append(entry)
            graph_edges.append({
                "source": principal, "relation": "DelegationOrPKIFlagACL", "target": target_obj,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-DELEG",
            })
        elif bool(ace.get("effective_confirmed", True)):
            observed_direct.append(entry)
            graph_edges.append({
                "source": principal, "relation": norm_right, "target": target_obj,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-001",
            })
        else:
            inferred_indirect.append(entry)
            graph_edges.append({
                "source": principal, "relation": norm_right, "target": target_obj,
                "evidence_state": "inferred", "evidence_ref": "TIRAD-ACL-002",
            })

        norm_group_keys = {_norm_principal(g) for g in group_map}
        p_key = _norm_principal(principal)
        if p_key in nested:
            for member in sorted(nested[p_key]):
                mk = _norm_principal(member)
                if mk in EXPECTED_TIER0_PRINCIPALS or mk in norm_group_keys:
                    continue
                inferred_indirect.append({
                    "principal": member, "via_nested_group": principal,
                    "target_object": target_obj, "permission": norm_right,
                    "risk_level": "High" if target_t0 else "Medium",
                    "impact": f"Transitive {norm_right} inherited via '{principal}'",
                })
                graph_edges.append({
                    "source": member, "relation": f"Inferred:{norm_right}", "target": target_obj,
                    "evidence_state": "inferred", "evidence_ref": "TIRAD-ACL-002",
                })

    # Pre-populated RBCD attributes on computer objects (read-only).
    for comp in ad_data.get("computers") or []:
        if not isinstance(comp, dict):
            continue
        cname = str(comp.get("name") or comp.get("sam_account_name") or "")
        for delegate in comp.get("rbcd_principals") or []:
            rbcd_hits.append({
                "principal": str(delegate), "target_object": cname,
                "permission": "msDS-AllowedToActOnBehalfOfOtherIdentity(configured)",
                "risk_level": "Critical" if comp.get("is_dc") else "High",
            })
            graph_edges.append({
                "source": str(delegate), "relation": "RBCD:Configured", "target": cname,
                "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-RBCD",
            })

    # gMSA metadata: flag broad read delegation without ever touching msDS-ManagedPassword
    for u in ad_data.get("users") or []:
        if not isinstance(u, dict) or not u.get("is_gmsa"):
            continue
        gname = str(u.get("sam_account_name") or u.get("name") or "gMSA$")
        for reader in u.get("principals_allowed_to_retrieve_managed_password") or []:
            r_low = _norm_principal(str(reader))
            if r_low in LOW_PRIV_GMSA_READERS or u.get("gmsa_read_overbroad") is True:
                gmsa_hits.append({
                    "principal": str(reader), "target_object": gname,
                    "permission": "PrincipalsAllowedToRetrieveManagedPassword",
                    "risk_level": "High", "secret_value_read": False,
                })
                graph_edges.append({
                    "source": str(reader), "relation": "gMSAReadACL", "target": gname,
                    "evidence_state": "observed", "evidence_ref": "TIRAD-ACL-GMSA",
                })

    dcsync_pairs = [
        {"principal": p, "rights": sorted(rset), "full_dcsync_pair": len(rset) == 2}
        for p, rset in repl_rights_by_principal.items()
        if ("ds-replication-get-changes" in rset and "ds-replication-get-changes-all" in rset)
        or "ds-replication-get-changes-all" in rset
    ]
    if dcsync_pairs:
        has_full = any(x["full_dcsync_pair"] for x in dcsync_pairs)
        findings.append(Finding(
            finding_id="TIRAD-ACL-DCSYNC", module="TIRAD-ACL",
            title="Non-Tier-0 Principal Holds Directory Replication (DCSync) ACLs",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(dcsync_pairs)} non-Tier-0 principal(s) hold replication ACLs ({'full 2-right pair' if has_full else 'partial high-risk right'}) in '{domain}' (read-only ACL audit; zero DCSync executed).",
            evidence={"domain": domain, "replication_acl_hits": dcsync_pairs[:20], "detection_method": "read_only_acl_audit", "cvss": 9.8 if has_full else 8.8, "cwe": "CWE-732"},
            remediation="Remove DS-Replication-Get-Changes and DS-Replication-Get-Changes-All from all non-Tier-0 principals immediately.",
        ))

    if shadow_hits:
        findings.append(Finding(
            finding_id="TIRAD-ACL-SHADOW", module="TIRAD-ACL",
            title="Shadow Credentials Write ACLs on msDS-KeyCredentialLink",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Identified {len(shadow_hits)} non-Tier-0 write ACE(s) covering msDS-KeyCredentialLink in '{domain}'.",
            evidence={"domain": domain, "shadow_credential_acls": shadow_hits[:25], "detection_method": "read_only_acl_audit", "cvss": 9.1, "cwe": "CWE-732"},
            remediation="Revoke WriteProperty/AddKeyCredentialLink on msDS-KeyCredentialLink for non-Tier-0 trustees.",
        ))

    if rbcd_hits:
        findings.append(Finding(
            finding_id="TIRAD-ACL-RBCD", module="TIRAD-ACL",
            title="Resource-Based Constrained Delegation (RBCD) Exposure",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Detected {len(rbcd_hits)} RBCD write ACE(s) or configured delegate(s) in '{domain}'.",
            evidence={"domain": domain, "rbcd_exposures": rbcd_hits[:25], "detection_method": "read_only_acl_audit", "cvss": 8.9, "cwe": "CWE-269"},
            remediation="Remove unauthorized msDS-AllowedToActOnBehalfOfOtherIdentity entries and revoke write ACEs.",
        ))

    if gmsa_hits:
        findings.append(Finding(
            finding_id="TIRAD-ACL-GMSA", module="TIRAD-ACL",
            title="Overbroad gMSA Managed-Password Read Delegation (ACL Metadata Only)",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"Identified {len(gmsa_hits)} excessive gMSA read/modify ACL entry(ies) (msDS-ManagedPassword values NEVER retrieved).",
            evidence={"domain": domain, "gmsa_acls": gmsa_hits[:25], "secret_values_read": False, "detection_method": "read_only_acl_audit", "cvss": 8.1, "cwe": "CWE-732"},
            remediation="Restrict PrincipalsAllowedToRetrieveManagedPassword strictly to the designated application host computer accounts.",
        ))

    if script_hits:
        findings.append(Finding(
            finding_id="TIRAD-ACL-SCRIPT", module="TIRAD-ACL",
            title="Non-Tier-0 Write ACLs on User scriptPath / homeDirectory Attributes",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=f"Detected {len(script_hits)} ACE(s) permitting modification of logon scriptPath or homeDirectory attributes.",
            evidence={"domain": domain, "script_attr_acls": script_hits[:25], "detection_method": "read_only_acl_audit", "cvss": 7.6, "cwe": "CWE-732"},
            remediation="Revoke WriteProperty permissions on scriptPath and homeDirectory for non-Tier-0 principals.",
        ))

    if deleg_hits:
        findings.append(Finding(
            finding_id="TIRAD-ACL-DELEG", module="TIRAD-ACL",
            title="Non-Tier-0 Write ACLs on Delegation or Certificate Name-Flag Attributes",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Detected {len(deleg_hits)} ACE(s) permitting writes to msDS-AllowedToDelegateTo or msPKI-Certificate-Name-Flag.",
            evidence={"domain": domain, "delegation_or_pki_acls": deleg_hits[:25], "detection_method": "read_only_acl_audit", "cvss": 9.0, "cwe": "CWE-269"},
            remediation="Restrict write permissions on delegation and PKI template flag attributes strictly to Tier-0 administrators.",
        ))

    if observed_direct:
        has_crit = any(e["risk_level"] == "Critical" for e in observed_direct)
        findings.append(Finding(
            finding_id="TIRAD-ACL-001", module="TIRAD-ACL",
            title="Dangerous Active Directory Object Permissions (Direct ACEs)",
            asset=domain, severity=Severity.CRITICAL if has_crit else Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0" if has_crit else "server_zone",
            summary=f"Identified {len(observed_direct)} direct dangerous AD ACL permission(s) held by non-Tier-0 principals in '{domain}'.",
            evidence={"domain": domain, "direct_dangerous_acls": observed_direct[:30], "detection_method": "read_only_acl_audit", "cvss": 9.1 if has_crit else 7.8, "cwe": "CWE-732"},
            remediation="Revoke excessive non-Tier-0 control rights, review AdminSDHolder, and enforce Tier-0 delegation hygiene.",
        ))

    if inferred_indirect:
        findings.append(Finding(
            finding_id="TIRAD-ACL-002", module="TIRAD-ACL",
            title="Inferred Transitive / Nested-Group AD Privilege Escalation Paths",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
            status=FindingStatus.OBSERVATION, evidence_state=EvidenceState.INFERRED, zone="server_zone",
            summary=f"Derived {len(inferred_indirect)} transitive/indirect AD privilege path(s) via nested groups requiring review.",
            evidence={"domain": domain, "indirect_paths": inferred_indirect[:30], "detection_method": "nested_group_acl_correlation", "cwe": "CWE-269"},
            remediation="Flatten nested privileged groups and remove inherited excessive permissions.",
        ))

    if not findings and acl_entries:
        findings.append(Finding(
            finding_id="TIRAD-ACL-001", module="TIRAD-ACL",
            title="Active Directory ACL Posture Meets Baseline",
            asset=domain, severity=Severity.INFO, confidence=Confidence.HIGH,
            status=FindingStatus.VERIFIED_PASS, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Audited {len(acl_entries)} ACL entry(ies); no excessive non-Tier-0 control rights found.",
            evidence={"domain": domain, "acls_audited": len(acl_entries)},
        ))

    graph = {
        "domain": domain,
        "observed_direct_count": len(observed_direct) + len(dcsync_pairs) + len(shadow_hits) + len(rbcd_hits) + len(gmsa_hits) + len(script_hits) + len(deleg_hits),
        "inferred_indirect_count": len(inferred_indirect),
        "dcsync_acl_count": len(dcsync_pairs),
        "shadow_acl_count": len(shadow_hits),
        "rbcd_count": len(rbcd_hits),
        "gmsa_acl_count": len(gmsa_hits),
        "script_acl_count": len(script_hits),
        "deleg_pki_acl_count": len(deleg_hits),
        "edges": graph_edges,
    }
    return graph, findings
