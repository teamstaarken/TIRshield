from __future__ import annotations

"""
TIRad M23 (A6) — Configurable AD Object Lifecycle Assessment.

Identifies stale computers, inactive users, unused service accounts, expired or
inappropriate configs, missing ownership metadata, orphaned computer objects,
duplicate/suspicious SPNs, and disabled accounts retaining privileges.
"""

from collections import defaultdict
from typing import Any, Dict, List, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity


def audit_object_lifecycle_configurable(
    ad_data: Dict[str, Any],
    *,
    user_inactive_days: int = 90,
    computer_stale_days: int = 90,
    service_unused_days: int = 180,
) -> Tuple[List[Finding], Dict[str, Any]]:
    domain = str(ad_data.get("domain") or "unknown.domain")
    users = [u for u in (ad_data.get("users") or []) if isinstance(u, dict)]
    computers = [c for c in (ad_data.get("computers") or []) if isinstance(c, dict)]

    inactive_users: List[str] = []
    unused_svc: List[str] = []
    missing_owner: List[str] = []
    disabled_privileged: List[str] = []
    spn_owners: Dict[str, List[str]] = defaultdict(list)

    for u in users:
        sam = str(u.get("sam_account_name") or u.get("name") or "")
        enabled = u.get("enabled", True) is not False
        days = int(u.get("inactive_days") or 0)
        spns = [str(s).strip() for s in (u.get("service_principal_names") or []) if str(s).strip()]
        is_svc = bool(spns) or sam.lower().startswith(("svc_", "svc-"))
        is_priv = bool(u.get("admin_count") == 1 or u.get("is_privileged") or u.get("is_current_tier0_member"))

        for spn in spns:
            spn_owners[spn.lower()].append(sam)

        if not enabled and is_priv:
            disabled_privileged.append(sam)
        if enabled and is_svc and days >= service_unused_days:
            unused_svc.append(sam)
        elif enabled and not is_svc and days >= user_inactive_days:
            inactive_users.append(sam)
        if enabled and is_svc and "owner" in u and not str(u.get("owner") or "").strip():
            missing_owner.append(sam)

    stale_computers: List[str] = []
    orphaned_computers: List[str] = []
    for c in computers:
        cname = str(c.get("name") or c.get("sam_account_name") or "")
        days = int(c.get("inactive_days") or 0)
        if c.get("enabled", True) is not False and days >= computer_stale_days:
            stale_computers.append(cname)
        if c.get("orphaned") is True:
            orphaned_computers.append(cname)

    duplicate_spns = {spn: owners for spn, owners in spn_owners.items() if len(set(owners)) > 1}

    findings: List[Finding] = []
    if inactive_users or stale_computers or unused_svc or orphaned_computers:
        findings.append(Finding(
            finding_id="TIRAD-LIFE-002", module="TIRAD-LIFE",
            title="AD Object Lifecycle Hygiene Gaps (Stale Users / Computers / Service Accounts)",
            asset=domain, severity=Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="server_zone",
            summary=(
                f"Inactive users(>={user_inactive_days}d)={len(inactive_users)}, "
                f"stale computers(>={computer_stale_days}d)={len(stale_computers)}, "
                f"unused service(>={service_unused_days}d)={len(unused_svc)}, "
                f"orphaned={len(orphaned_computers)}."
            ),
            evidence={
                "domain": domain,
                "thresholds": {"user_inactive_days": user_inactive_days, "computer_stale_days": computer_stale_days, "service_unused_days": service_unused_days},
                "inactive_users": inactive_users[:25],
                "stale_computers": stale_computers[:25],
                "unused_service_accounts": unused_svc[:25],
                "orphaned_computers": orphaned_computers[:25],
                "missing_owner_service_accounts": missing_owner[:25],
                "cvss": 5.5, "cwe": "CWE-287",
            },
            remediation="Assign owners to all service accounts, disable/archive stale users and computers, and remove orphaned AD objects.",
        ))

    if duplicate_spns or disabled_privileged:
        findings.append(Finding(
            finding_id="TIRAD-LIFE-003", module="TIRAD-LIFE",
            title="Duplicate SPNs or Disabled Accounts Retaining Privileged Flags",
            asset=domain, severity=Severity.HIGH if duplicate_spns else Severity.MEDIUM, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Found {len(duplicate_spns)} duplicate SPN(s) and {len(disabled_privileged)} disabled privileged account(s).",
            evidence={"domain": domain, "duplicate_spns": duplicate_spns, "disabled_privileged": disabled_privileged[:25], "cvss": 7.1 if duplicate_spns else 5.8, "cwe": "CWE-269"},
            remediation="Resolve duplicate SPNs immediately and strip privileged group memberships/adminCount from disabled accounts.",
        ))

    summary = {
        "thresholds": {"user_inactive_days": user_inactive_days, "computer_stale_days": computer_stale_days, "service_unused_days": service_unused_days},
        "inactive_users": len(inactive_users),
        "stale_computers": len(stale_computers),
        "unused_service_accounts": len(unused_svc),
        "orphaned_computers": len(orphaned_computers),
        "missing_owner_count": len(missing_owner),
        "duplicate_spn_count": len(duplicate_spns),
        "disabled_privileged_count": len(disabled_privileged),
    }
    return findings, summary
