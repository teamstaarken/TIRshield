from __future__ import annotations

"""
TIRad M27 (B4) — Cross-Module Identity Exposure Correlation Engine.

Identifies users, service accounts, and computer objects where multiple
individually moderate weaknesses combine into a high/critical identity risk
(SPNs, ACLs, groups, delegation, ADCS, GPOs, trusts, auth posture).
"""

from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def correlate_identity_exposure(
    *,
    ad_data: Dict[str, Any],
    findings: List[Finding],
) -> Tuple[Dict[str, Any], List[Finding]]:
    signals: Dict[str, Set[str]] = defaultdict(set)

    for u in ad_data.get("users") or []:
        if not isinstance(u, dict) or u.get("enabled", True) is False:
            continue
        sam = str(u.get("sam_account_name") or u.get("name") or "").strip().lower()
        if not sam:
            continue
        if u.get("service_principal_names"):
            signals[sam].add("has_spn")
        if u.get("dont_req_preauth"):
            signals[sam].add("asrep_no_preauth")
        if u.get("password_never_expires"):
            signals[sam].add("password_never_expires")
        if u.get("admin_count") == 1 or u.get("is_privileged"):
            signals[sam].add("privileged_or_admincount")
        if u.get("supported_encryption_types") in (1, 2, 4):
            signals[sam].add("weak_kerberos_etype")
        if u.get("unconstrained_delegation") or u.get("trusted_to_auth_for_delegation"):
            signals[sam].add("risky_delegation")
        if u.get("sid_history"):
            signals[sam].add("sid_history")
        if u.get("is_leaver"):
            signals[sam].add("active_leaver")

    for c in ad_data.get("computers") or []:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name") or c.get("sam_account_name") or "").strip().lower()
        if not cname:
            continue
        if c.get("unconstrained_delegation") and not c.get("is_dc"):
            signals[cname].add("unconstrained_delegation")
        if c.get("rbcd_principals"):
            signals[cname].add("rbcd_configured")
        if c.get("laps_enabled") is False:
            signals[cname].add("no_laps")

    for ace in ad_data.get("acls") or []:
        if isinstance(ace, dict) and str(ace.get("access_type", "Allow")).lower() == "allow":
            p = str(ace.get("principal") or "").strip().lower().split("\\", 1)[-1]
            if p and p not in ("system", "domain admins", "enterprise admins", "administrators"):
                signals[p].add("dangerous_outbound_acl")

    for f in findings or []:
        if f.status != FindingStatus.FAIL:
            continue
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        if f.finding_id == "TIRAD-GPO-DEEP-001":
            for item in ev.get("indirect_tier0_paths") or []:
                p = str(item.get("principal") or "").strip().lower().split("\\", 1)[-1]
                if p:
                    signals[p].add("tier0_gpo_write")
        if f.finding_id == "TIRAD-ADCS-003":
            for item in ev.get("template_acls") or []:
                p = str(item.get("principal") or "").strip().lower().split("\\", 1)[-1]
                if p:
                    signals[p].add("adcs_template_write")

    compounds = [
        {
            "identity": ident,
            "signal_count": len(sigs),
            "signals": sorted(sigs),
            "compound_severity": "Critical" if len(sigs) >= 4 else "High",
        }
        for ident, sigs in sorted(signals.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        if len(sigs) >= 2
    ]

    out_findings: List[Finding] = []
    if compounds:
        has_crit = any(c["compound_severity"] == "Critical" for c in compounds)
        out_findings.append(Finding(
            finding_id="TIRAD-CORR-001", module="TIRAD-CORR",
            title="Compound Identity Exposure Detected Across Multiple AD Planes",
            asset=str(ad_data.get("domain") or "domain"),
            severity=Severity.CRITICAL if has_crit else Severity.HIGH,
            confidence=Confidence.HIGH, status=FindingStatus.FAIL,
            evidence_state=EvidenceState.INFERRED, zone="tier0",
            summary=f"{len(compounds)} identity/account(s) accumulate >=2 correlated security weaknesses (top: {compounds[0]['identity']} with {compounds[0]['signal_count']} signals).",
            evidence={
                "compound_identities": compounds[:25],
                "detection_method": "cross_module_identity_correlation",
                "cvss": 9.1 if has_crit else 8.0, "cwe": "CWE-269",
            },
            remediation="Prioritize reducing stacked exposures on top compound identities (remove SPN/delegation/ACLs, enforce AES256/gMSA, disable leavers).",
        ))

    return {"schema": "tirad.identity_correlation.v1", "compound_count": len(compounds), "identities": compounds}, out_findings
