from __future__ import annotations

"""
TIRad M23 (A3) — AD Group Membership & Privilege Drift Intelligence.

Compares current privileged group memberships & nesting against a previous
snapshot, detecting changes in Domain Admins, Enterprise Admins, Schema Admins,
unexpected nesting, newly privileged accounts, and role-change lingering admins.
"""

from typing import Any, Dict, List, Optional, Set, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity

TRACKED_TIER0_GROUPS = {
    "domain admins": "Domain Admins",
    "enterprise admins": "Enterprise Admins",
    "schema admins": "Schema Admins",
    "administrators": "Administrators",
}


def _norm_groups(ad_data: Dict[str, Any]) -> Dict[str, Set[str]]:
    merged: Dict[str, Set[str]] = {}
    for src_key in ("privileged_groups", "group_memberships"):
        for gname, members in (ad_data.get(src_key) or {}).items():
            gk = str(gname).strip().lower().split("@", 1)[0]
            merged.setdefault(gk, set()).update(str(m).strip() for m in (members or []) if str(m).strip())
    return merged


def analyze_privilege_drift(
    current_ad: Dict[str, Any],
    *,
    baseline_ad: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], List[Finding]]:
    domain = str(current_ad.get("domain") or "unknown.domain")
    curr_groups = _norm_groups(current_ad)
    all_group_keys = set(curr_groups.keys())

    # Detect unexpected nested groups inside Tier-0 groups even without baseline
    unexpected_nesting: List[Dict[str, str]] = []
    for gk, label in TRACKED_TIER0_GROUPS.items():
        for member in sorted(curr_groups.get(gk, set())):
            mk = member.strip().lower().split("\\", 1)[-1]
            if mk in all_group_keys and mk not in TRACKED_TIER0_GROUPS:
                unexpected_nesting.append({"tier0_group": label, "nested_group": member})

    # Detect accounts flagged as role-changed yet retaining privileged status
    role_drift_accounts: List[str] = []
    for u in current_ad.get("users") or []:
        if not isinstance(u, dict):
            continue
        if u.get("role_changed") is True and (u.get("admin_count") == 1 or u.get("is_current_tier0_member") or u.get("is_privileged")):
            role_drift_accounts.append(str(u.get("sam_account_name") or u.get("name") or ""))

    group_diffs: Dict[str, Dict[str, List[str]]] = {}
    newly_privileged: Set[str] = set()
    removed_privileged: Set[str] = set()
    if baseline_ad:
        base_groups = _norm_groups(baseline_ad)
        for gk, label in TRACKED_TIER0_GROUPS.items():
            prev_m = base_groups.get(gk, set())
            curr_m = curr_groups.get(gk, set())
            added = sorted(curr_m - prev_m)
            removed = sorted(prev_m - curr_m)
            if added or removed:
                group_diffs[label] = {"added": added, "removed": removed}
                newly_privileged.update(added)
                removed_privileged.update(removed)

    findings: List[Finding] = []
    if newly_privileged or role_drift_accounts:
        findings.append(Finding(
            finding_id="TIRAD-DRIFT-001", module="TIRAD-DRIFT",
            title="Privileged Group Membership Drift or Lingering Role-Change Privilege",
            asset=domain, severity=Severity.HIGH if newly_privileged else Severity.MEDIUM,
            confidence=Confidence.HIGH, status=FindingStatus.FAIL,
            evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=(
                f"Detected {len(newly_privileged)} newly privileged principal(s), "
                f"{len(removed_privileged)} removed, and {len(role_drift_accounts)} lingering role-change privileged account(s)."
            ),
            evidence={
                "domain": domain,
                "group_diffs": group_diffs,
                "newly_privileged": sorted(newly_privileged),
                "removed_privileged": sorted(removed_privileged),
                "role_changed_still_privileged": role_drift_accounts[:25],
                "detection_method": "ad_membership_drift_diff",
                "cvss": 8.0 if newly_privileged else 6.2,
                "cwe": "CWE-269",
            },
            remediation="Validate all newly added Tier-0 members against approved PAM change tickets and revoke stale role-change privileges.",
        ))

    if unexpected_nesting:
        findings.append(Finding(
            finding_id="TIRAD-DRIFT-002", module="TIRAD-DRIFT",
            title="Unexpected Nested Group Detected Inside Tier-0 Privileged Group",
            asset=domain, severity=Severity.HIGH, confidence=Confidence.HIGH,
            status=FindingStatus.FAIL, evidence_state=EvidenceState.OBSERVED, zone="tier0",
            summary=f"Detected {len(unexpected_nesting)} non-standard nested group(s) inside Domain/Enterprise/Schema Admins.",
            evidence={"domain": domain, "unexpected_nesting": unexpected_nesting[:25], "cvss": 7.8, "cwe": "CWE-269"},
            remediation="Remove non-standard nested groups from Tier-0 groups and manage access directly via JIT PAM.",
        ))

    drift_report = {
        "schema": "tirad.privilege_drift_report.v1",
        "domain": domain,
        "has_baseline": baseline_ad is not None,
        "group_diffs": group_diffs,
        "newly_privileged": sorted(newly_privileged),
        "removed_privileged": sorted(removed_privileged),
        "unexpected_nesting": unexpected_nesting,
        "role_changed_still_privileged": role_drift_accounts,
    }
    return drift_report, findings
