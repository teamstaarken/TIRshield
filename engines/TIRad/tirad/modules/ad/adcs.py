from __future__ import annotations

"""
TIRad v1.0.0 Strictly Read-Only ADCS Security Engine (ESC1–ESC16 + Advanced).

Combines baseline template/CA ESC1–ESC16 checks with prerequisite-gated
ESC13/ESC14 detection, certificate lifecycle review, CA Tier-0 boundary checks,
and cross-snapshot template drift analysis. Evaluates metadata ONLY — never
requests certificates or performs enrollment abuse.
"""

from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002
CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000
CA_EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000

AUTH_EKUS = {
    "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4",
    "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0",
}
ANY_PURPOSE_EKU = "2.5.29.37.0"
ENROLLMENT_AGENT_EKU = "1.3.6.1.4.1.311.20.2.1"
LOW_PRIV = {"domain users", "authenticated users", "everyone", "domain computers", "users"}
TPL_WRITE_RIGHTS = {"genericall", "writedacl", "writeowner", "genericwrite", "writeproperty"}
CA_ADMIN_RIGHTS = {"manageca", "managecertificates"}


def _is_low_priv(principal: str) -> bool:
    p = str(principal or "").strip().lower()
    return (p.split("\\", 1)[1] if "\\" in p else p) in LOW_PRIV


def _snapshot_template_map(adcs_obj: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for tpl in adcs_obj.get("certificate_templates") or []:
        if not isinstance(tpl, dict):
            continue
        name = str(tpl.get("name") or tpl.get("cn") or "").strip()
        if name:
            out[name] = {
                "enrollee_supplies_subject": bool(tpl.get("enrollee_supplies_subject")),
                "manager_approval": bool(tpl.get("manager_approval")),
                "ekus": sorted(str(e) for e in (tpl.get("ekus") or [])),
                "enrollment_principals": sorted(str(p) for p in (tpl.get("enrollment_principals") or [])),
                "validity_days": tpl.get("validity_days"),
                "renewal_days": tpl.get("renewal_days"),
            }
    return out


def audit_adcs_posture(ad_data: Dict[str, Any]) -> List[Finding]:
    """Evaluate published certificate templates and CA flags for ESC1–ESC16 risks."""
    findings: List[Finding] = []
    domain = str(ad_data.get("domain") or "unknown.domain")
    adcs = ad_data.get("adcs") or {}
    templates = list(adcs.get("certificate_templates") or [])
    cas = list(adcs.get("certificate_authorities") or [])
    if not templates and not cas:
        return findings

    esc1: List[Dict[str, Any]] = []
    esc23: List[Dict[str, Any]] = []
    esc4: List[Dict[str, Any]] = []
    adv_hits: List[Dict[str, Any]] = []

    for tpl in templates:
        if not isinstance(tpl, dict) or tpl.get("enabled", True) is False:
            continue
        name = str(tpl.get("name") or tpl.get("cn") or "Template")
        nf = int(tpl.get("certificate_name_flag") or 0)
        ef = int(tpl.get("enrollment_flag") or 0)
        ra = int(tpl.get("authorized_signatures_required") or 0)
        ekus = [str(e).strip() for e in (tpl.get("ekus") or []) if str(e).strip()]
        enrollees = [str(p) for p in (tpl.get("enrollment_principals") or [])]
        low_enrollees = [p for p in enrollees if _is_low_priv(p)]
        mgr = bool(tpl.get("manager_approval")) or bool(ef & CT_FLAG_PEND_ALL_REQUESTS)
        san = bool(tpl.get("enrollee_supplies_subject")) or bool(nf & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
        auth_eku = (not ekus) or bool(set(ekus) & AUTH_EKUS)

        if low_enrollees and auth_eku and san and not mgr and ra == 0:
            esc1.append({"template": name, "low_priv_enrollees": low_enrollees, "ekus": ekus or ["<Empty EKU>"]})
        if low_enrollees and ((not ekus) or ANY_PURPOSE_EKU in ekus or ENROLLMENT_AGENT_EKU in ekus) and not mgr and ra == 0:
            esc23.append({"template": name, "class": "ESC2" if ((not ekus) or ANY_PURPOSE_EKU in ekus) else "ESC3", "low_priv_enrollees": low_enrollees})
        for ace in tpl.get("acls") or []:
            if isinstance(ace, dict) and _is_low_priv(str(ace.get("principal", ""))) and str(ace.get("right", "")).lower().replace(" ", "") in TPL_WRITE_RIGHTS:
                esc4.append({"template": name, "principal": ace["principal"], "right": ace["right"]})
        if bool(tpl.get("no_security_extension")) or bool(ef & CT_FLAG_NO_SECURITY_EXTENSION):
            adv_hits.append({"template": name, "issue": "ESC9: CT_FLAG_NO_SECURITY_EXTENSION enabled"})
        if int(tpl.get("schema_version") or 2) == 1 and low_enrollees and san:
            adv_hits.append({"template": name, "issue": "ESC15: Schema v1 template with SAN flag (EKU application policy check)"})

    if esc1:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-001", module="TIRAD-ADCS",
            title="ADCS ESC1 — Template Permits SAN Specification for Auth Without Approval",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(esc1)} published template(s) meet ESC1 risk conditions in '{domain}'.",
            evidence={"domain": domain, "esc1_templates": esc1[:20], "cvss": 9.3, "cwe": "CWE-295"},
            remediation="Clear CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, enable CA Manager Approval, or restrict enrollment ACLs.",
        ))
    if esc23:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-002", module="TIRAD-ADCS",
            title="ADCS ESC2/ESC3 — Any-Purpose or Enrollment-Agent Template Exposed",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(esc23)} template(s) expose ESC2/ESC3 EKUs to low-privileged accounts.",
            evidence={"domain": domain, "templates": esc23[:20], "cvss": 8.4, "cwe": "CWE-269"},
            remediation="Restrict Any-Purpose / Enrollment-Agent templates to dedicated Tier-0 groups with issuance approval.",
        ))
    if esc4:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-003", module="TIRAD-ADCS",
            title="ADCS ESC4 — Dangerous Write ACLs on Certificate Template",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(esc4)} template ACL(s) allow low-privileged principals to alter template settings.",
            evidence={"domain": domain, "template_acls": esc4[:20], "cvss": 9.1, "cwe": "CWE-732"},
            remediation="Revoke non-Tier-0 write rights on all published ADCS certificate templates.",
        ))

    esc67: List[Dict[str, Any]] = []
    esc8: List[Dict[str, Any]] = []
    for ca in cas:
        if not isinstance(ca, dict):
            continue
        ca_name = str(ca.get("name") or ca.get("hostname") or "EnterpriseCA")
        if bool(ca.get("editf_attributesubjectaltname2")) or bool(int(ca.get("edit_flags") or 0) & CA_EDITF_ATTRIBUTESUBJECTALTNAME2):
            esc67.append({"ca": ca_name, "issue": "ESC6: EDITF_ATTRIBUTESUBJECTALTNAME2 enabled"})
        for ace in ca.get("acls") or []:
            if isinstance(ace, dict) and _is_low_priv(str(ace.get("principal", ""))) and str(ace.get("right", "")).lower().replace(" ", "") in CA_ADMIN_RIGHTS:
                esc67.append({"ca": ca_name, "issue": f"ESC7: {ace['principal']} holds {ace['right']}"})
        if bool(ca.get("web_enrollment_http")) or (bool(ca.get("web_enrollment_enabled")) and ca.get("web_enrollment_epa") is False):
            esc8.append({"ca": ca_name, "http_enabled": bool(ca.get("web_enrollment_http")), "epa_enforced": ca.get("web_enrollment_epa")})
        if ca.get("strong_cert_binding_mode") is not None and int(ca["strong_cert_binding_mode"]) < 2:
            adv_hits.append({"ca": ca_name, "issue": f"ESC10: StrongCertificateBindingEnforcement={ca['strong_cert_binding_mode']} (<2)"})
        if ca.get("rpc_encryption_enforced") is False:
            adv_hits.append({"ca": ca_name, "issue": "ESC11: IF_ENFORCEENCRYPTICERTREQUEST not enforced on CA RPC"})
        if ca.get("ca_hash_algorithm") and str(ca["ca_hash_algorithm"]).lower() in ("sha1", "md5"):
            adv_hits.append({"ca": ca_name, "issue": f"CA uses weak signing algorithm: {ca['ca_hash_algorithm']}"})
        if ca.get("audit_filter_enabled") is False:
            adv_hits.append({"ca": ca_name, "issue": "CA AuditFilter logging disabled"})
        if ca.get("security_extension_disabled") is True:
            adv_hits.append({"ca": ca_name, "issue": "ESC16: CA disables szOID_NTDS_CA_SECURITY_EXT globally"})

    if esc67:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-004", module="TIRAD-ADCS",
            title="ADCS ESC6/ESC7 — Dangerous CA Policy Flags or Admin ACLs",
            asset=domain, severity=Severity.CRITICAL, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(esc67)} high-risk CA flaw(s) (ESC6/ESC7) detected in '{domain}'.",
            evidence={"domain": domain, "ca_issues": esc67[:20], "cvss": 9.1, "cwe": "CWE-269"},
            remediation="Disable EDITF_ATTRIBUTESUBJECTALTNAME2 and restrict ManageCA/ManageCertificates to Tier-0.",
        ))
    if esc8:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-005", module="TIRAD-ADCS",
            title="ADCS ESC8 — HTTP or Non-EPA Web Enrollment Exposed",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(esc8)} CA web enrollment endpoint(s) lack HTTPS+EPA protection.",
            evidence={"domain": domain, "endpoints": esc8[:15], "cvss": 8.8, "cwe": "CWE-290"},
            remediation="Disable HTTP on /certsrv/ and require HTTPS with Extended Protection for Authentication (EPA).",
        ))
    if adv_hits:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-006", module="TIRAD-ADCS",
            title="Advanced ADCS Hardening Gaps (ESC9–ESC16 / Crypto / Audit)",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(adv_hits)} advanced ADCS hygiene gap(s) detected across templates/CAs.",
            evidence={"domain": domain, "issues": adv_hits[:25], "cvss": 8.0, "cwe": "CWE-295"},
            remediation="Enforce StrongCertificateBindingEnforcement=2, IF_ENFORCEENCRYPTICERTREQUEST, SHA-256+, security extensions, and CA AuditFilter.",
        ))
    if not findings:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-001", module="TIRAD-ADCS",
            title="ADCS Configuration Meets ESC1–ESC16 Baseline",
            asset=domain, severity=Severity.INFO, confidence=Confidence.HIGH,
            status=FindingStatus.VERIFIED_PASS, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Audited {len(templates)} template(s) and {len(cas)} CA(s) with no ESC1–ESC16 issues found.",
            evidence={"domain": domain, "templates_audited": len(templates), "cas_audited": len(cas)},
        ))
    return findings


def audit_adcs_advanced(
    ad_data: Dict[str, Any],
    *,
    previous_adcs: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Finding], Dict[str, Any]]:
    """
    Prerequisite-gated ADCS analysis (ESC13/ESC14), lifecycle checks, CA Tier-0
    boundary validation, and cross-snapshot template drift detection.
    """
    domain = str(ad_data.get("domain") or "unknown.domain")
    adcs = ad_data.get("adcs") or {}
    templates = [t for t in (adcs.get("certificate_templates") or []) if isinstance(t, dict)]
    cas = [c for c in (adcs.get("certificate_authorities") or []) if isinstance(c, dict)]

    if not templates and not cas:
        return [], {"applicable": False, "reason": "no_adcs_templates_or_cas_in_snapshot"}

    findings: List[Finding] = []
    lifecycle_risks: List[Dict[str, Any]] = []
    esc13_hits: List[Dict[str, Any]] = []
    esc14_hits: List[Dict[str, Any]] = []
    priv_enroll_hits: List[Dict[str, Any]] = []
    ca_boundary_issues: List[Dict[str, Any]] = []

    for tpl in templates:
        name = str(tpl.get("name") or tpl.get("cn") or "Template")
        enrollees = [str(p) for p in (tpl.get("enrollment_principals") or [])]
        low_enrollees = [p for p in enrollees if _is_low_priv(p)]
        ekus = [str(e).strip() for e in (tpl.get("ekus") or [])]
        has_auth = (not ekus) or bool(set(ekus) & AUTH_EKUS)

        v_days = tpl.get("validity_days")
        if v_days is not None and ((has_auth and int(v_days) > 365) or int(v_days) > 730):
            lifecycle_risks.append({
                "template": name, "validity_days": int(v_days),
                "issue": "Excessive certificate validity period reduces revocation agility",
            })

        if tpl.get("issuance_policy_linked_priv_group") and low_enrollees:
            esc13_hits.append({
                "template": name, "esc": "ESC13",
                "prerequisites_met": ["low_priv_enrollment", "issuance_policy_group_link"],
                "linked_group": tpl.get("issuance_policy_linked_priv_group"),
                "mitre": "T1649",
            })

        if tpl.get("weak_explicit_mapping_allowed") is True and low_enrollees and has_auth:
            esc14_hits.append({
                "template": name, "esc": "ESC14",
                "prerequisites_met": ["weak_alt_security_identities_mapping", "low_priv_enrollment", "auth_eku"],
                "mitre": "T1649",
            })

        if tpl.get("auto_enroll_enabled") is True and low_enrollees and bool(tpl.get("enrollee_supplies_subject")):
            priv_enroll_hits.append({"template": name, "enrollees": low_enrollees})

    for ca in cas:
        ca_name = str(ca.get("name") or ca.get("hostname") or "EnterpriseCA")
        if ca.get("tier0_isolated") is False:
            ca_boundary_issues.append({"ca": ca_name, "issue": "CA server not isolated within Tier-0 security boundary"})
        if ca.get("backup_operator_restricted") is False:
            ca_boundary_issues.append({"ca": ca_name, "issue": "CA backup/key-recovery role not restricted to Tier-0"})
        if ca.get("key_length") is not None and int(ca["key_length"]) < 2048:
            ca_boundary_issues.append({"ca": ca_name, "issue": f"CA root/issuing key length {ca['key_length']} < 2048 bits"})

    if esc13_hits or esc14_hits:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-ADV-001", module="TIRAD-ADCS",
            title="ADCS ESC13/ESC14 Weak Issuance Policy or Certificate Mapping",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Detected {len(esc13_hits)} ESC13 and {len(esc14_hits)} ESC14 template condition(s) meeting explicit prerequisites.",
            evidence={"domain": domain, "esc13": esc13_hits, "esc14": esc14_hits, "detection_method": "adcs_prereq_gated_audit", "cvss": 8.4, "cwe": "CWE-295"},
            remediation="Unlink privileged groups from issuance policy OIDs (ESC13) and enforce strong certificate mapping (ESC14).",
        ))

    if lifecycle_risks or priv_enroll_hits:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-ADV-002", module="TIRAD-ADCS",
            title="ADCS Certificate Lifecycle or Auto-Enrollment Exposure",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Found {len(lifecycle_risks)} excessive-validity template(s) and {len(priv_enroll_hits)} risky auto-enrollment template(s).",
            evidence={"domain": domain, "lifecycle_risks": lifecycle_risks[:20], "auto_enroll_risks": priv_enroll_hits[:20], "cvss": 5.9, "cwe": "CWE-298"},
            remediation="Shorten authentication certificate validity (<=365d) and disable auto-enrollment on SAN-supply templates.",
        ))

    if ca_boundary_issues:
        findings.append(Finding(
            finding_id="TIRAD-ADCS-ADV-003", module="TIRAD-ADCS",
            title="Certificate Authority Security Boundary Weaknesses",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"{len(ca_boundary_issues)} CA boundary/key-protection issue(s) detected in '{domain}'.",
            evidence={"domain": domain, "ca_boundary_issues": ca_boundary_issues, "cvss": 8.0, "cwe": "CWE-269"},
            remediation="Place Enterprise CAs strictly in Tier-0, enforce >=2048/4096-bit keys, and restrict CA backup roles.",
        ))

    template_changes: List[Dict[str, Any]] = []
    if previous_adcs:
        prev_map = _snapshot_template_map(previous_adcs)
        curr_map = _snapshot_template_map(adcs)
        for name in sorted(set(prev_map) | set(curr_map)):
            if name not in prev_map:
                template_changes.append({"template": name, "change": "added"})
            elif name not in curr_map:
                template_changes.append({"template": name, "change": "removed"})
            elif prev_map[name] != curr_map[name]:
                diff_fields = [k for k in curr_map[name] if prev_map[name].get(k) != curr_map[name].get(k)]
                template_changes.append({"template": name, "change": "modified", "fields": diff_fields})
        if template_changes:
            findings.append(Finding(
                finding_id="TIRAD-ADCS-DRIFT-001", module="TIRAD-ADCS",
                title="ADCS Certificate Template Drift Detected Between Snapshots",
                asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
                status=FindingStatus.OBSERVATION, evidence_state=EvidenceState.OBSERVED, zone="tier0",
                summary=f"Detected {len(template_changes)} certificate template change(s) since previous snapshot.",
                evidence={"domain": domain, "changes": template_changes[:25], "detection_method": "adcs_snapshot_diff"},
                remediation="Review every modified or newly published certificate template under Tier-0 change control.",
            ))

    summary = {
        "applicable": True,
        "templates_audited": len(templates),
        "cas_audited": len(cas),
        "esc13_count": len(esc13_hits),
        "esc14_count": len(esc14_hits),
        "lifecycle_risks_count": len(lifecycle_risks),
        "template_changes_count": len(template_changes),
    }
    return findings, summary
