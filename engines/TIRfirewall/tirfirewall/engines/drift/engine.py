"""Semantic configuration drift detection engine (Gap 13 / SOW 12.2).

Classifies every detected change into:
- Security Improving
- Security Degrading
- Operational Change
- Informational Change
- Unknown Impact
"""

from __future__ import annotations

from typing import Any

from tirfirewall.core.constants import DriftClassification
from tirfirewall.core.models import NormalizedFirewallConfig


def _drift_entry(
    category: str,
    change_type: str,
    target: str,
    before: Any,
    after: Any,
    classification: DriftClassification,
    summary: str,
) -> dict[str, Any]:
    return {
        "category": category,
        "change_type": change_type,
        "target": target,
        "before": before,
        "after": after,
        "classification": classification.value,
        "security_impact": classification.value,
        "summary": summary,
    }


def compute_config_drift(
    baseline: NormalizedFirewallConfig,
    current: NormalizedFirewallConfig,
) -> dict[str, Any]:
    """Compare two normalized configs semantically, distinguishing real risk from harmless edits."""
    changes: list[dict[str, Any]] = []

    # Firmware change
    if baseline.asset.firmware_version != current.asset.firmware_version:
        cls = DriftClassification.UNKNOWN_IMPACT if not current.asset.firmware_version else DriftClassification.OPERATIONAL_CHANGE
        changes.append(_drift_entry(
            "firmware", "modified", current.asset.hostname,
            baseline.asset.firmware_version, current.asset.firmware_version,
            cls, f"Firmware changed from {baseline.asset.firmware_version} to {current.asset.firmware_version}",
        ))

    # Rules diff (semantic classification!)
    base_rules = {r.rule_id: r for r in baseline.rules}
    curr_rules = {r.rule_id: r for r in current.rules}
    for rid, r in curr_rules.items():
        if rid not in base_rules:
            cls = DriftClassification.SECURITY_DEGRADING if (r.action == "allow" and r.enabled) else (
                DriftClassification.SECURITY_IMPROVING if r.action == "deny" and r.enabled else DriftClassification.INFORMATIONAL_CHANGE
            )
            changes.append(_drift_entry(
                "firewall_rule", "added", f"{rid} ({r.name})", None,
                f"{r.action} {r.source_addresses}->{r.destination_addresses} {r.services}",
                cls, f"New rule '{r.name}' added ({r.action})",
            ))
        else:
            b = base_rules[rid]
            # Detect pure comment/formatting changes separately
            sec_diffs: list[str] = []
            for attr in ("action", "enabled", "source_addresses", "destination_addresses", "services", "logging_enabled", "source_zones", "destination_zones"):
                bv, cv = getattr(b, attr), getattr(r, attr)
                if bv != cv:
                    sec_diffs.append(f"{attr}: {bv} -> {cv}")
            if sec_diffs:
                if b.logging_enabled is True and r.logging_enabled is False:
                    cls = DriftClassification.SECURITY_DEGRADING
                elif b.logging_enabled is False and r.logging_enabled is True:
                    cls = DriftClassification.SECURITY_IMPROVING
                elif b.action == "deny" and r.action == "allow":
                    cls = DriftClassification.SECURITY_DEGRADING
                elif b.action == "allow" and r.action == "deny":
                    cls = DriftClassification.SECURITY_IMPROVING
                elif b.enabled and not r.enabled and b.action == "allow":
                    cls = DriftClassification.SECURITY_IMPROVING
                elif not b.enabled and r.enabled and r.action == "allow":
                    cls = DriftClassification.SECURITY_DEGRADING
                elif len(r.source_addresses) > len(b.source_addresses) or len(r.services) > len(b.services):
                    cls = DriftClassification.SECURITY_DEGRADING
                else:
                    cls = DriftClassification.OPERATIONAL_CHANGE
                changes.append(_drift_entry(
                    "firewall_rule", "modified", f"{rid} ({r.name})",
                    "; ".join(d.split(" -> ")[0] for d in sec_diffs),
                    "; ".join(d.split(": ", 1)[1].split(" -> ", 1)[1] for d in sec_diffs if " -> " in d),
                    cls, f"Rule '{r.name}' modified: {'; '.join(sec_diffs)}",
                ))
            elif b.comment != r.comment:
                changes.append(_drift_entry(
                    "firewall_rule", "modified", f"{rid} ({r.name})",
                    b.comment, r.comment, DriftClassification.INFORMATIONAL_CHANGE,
                    f"Rule '{r.name}' comment/metadata updated (no policy impact).",
                ))
    for rid, b in base_rules.items():
        if rid not in curr_rules:
            cls = DriftClassification.SECURITY_IMPROVING if b.action == "allow" else DriftClassification.SECURITY_DEGRADING
            changes.append(_drift_entry(
                "firewall_rule", "deleted", f"{rid} ({b.name})",
                f"{b.action} {b.source_addresses}->{b.destination_addresses} {b.services}", None,
                cls, f"Rule '{b.name}' removed",
            ))

    # Admin accounts diff
    base_adm = {a.username: a for a in baseline.admin.accounts}
    curr_adm = {a.username: a for a in current.admin.accounts}
    for u, a in curr_adm.items():
        if u not in base_adm:
            changes.append(_drift_entry(
                "admin_account", "added", u, None, f"role={a.role}, mfa={a.mfa_enabled}",
                DriftClassification.SECURITY_DEGRADING if a.is_super_admin or a.mfa_enabled is False else DriftClassification.OPERATIONAL_CHANGE,
                f"New admin account '{u}' created (role={a.role})",
            ))
        else:
            ba = base_adm[u]
            if ba.mfa_enabled != a.mfa_enabled:
                cls = DriftClassification.SECURITY_IMPROVING if a.mfa_enabled else DriftClassification.SECURITY_DEGRADING
                changes.append(_drift_entry("admin_account", "modified", u, f"mfa={ba.mfa_enabled}", f"mfa={a.mfa_enabled}", cls, f"MFA changed for '{u}'"))
            elif ba.trusted_hosts != a.trusted_hosts or ba.is_super_admin != a.is_super_admin:
                cls = DriftClassification.SECURITY_DEGRADING if (a.is_super_admin and not ba.is_super_admin) or not a.trusted_hosts else DriftClassification.SECURITY_IMPROVING
                changes.append(_drift_entry("admin_account", "modified", u, f"th={ba.trusted_hosts}", f"th={a.trusted_hosts}", cls, f"Privileges/trusted hosts changed for '{u}'"))
    for u in base_adm:
        if u not in curr_adm:
            changes.append(_drift_entry("admin_account", "deleted", u, base_adm[u].role, None, DriftClassification.SECURITY_IMPROVING, f"Admin account '{u}' removed"))

    # Insecure admin services diff
    if set(baseline.admin.insecure_services_enabled) != set(current.admin.insecure_services_enabled):
        added = sorted(set(current.admin.insecure_services_enabled) - set(baseline.admin.insecure_services_enabled))
        removed = sorted(set(baseline.admin.insecure_services_enabled) - set(current.admin.insecure_services_enabled))
        cls = DriftClassification.SECURITY_DEGRADING if added else DriftClassification.SECURITY_IMPROVING
        changes.append(_drift_entry("admin_services", "modified", "insecure_services", baseline.admin.insecure_services_enabled, current.admin.insecure_services_enabled, cls, f"Insecure admin protocols added={added}, removed={removed}"))

    # Logging diff
    if baseline.logging.siem_destinations != current.logging.siem_destinations or baseline.logging.siem_transport != current.logging.siem_transport:
        if not current.logging.siem_destinations and baseline.logging.siem_destinations:
            cls = DriftClassification.SECURITY_DEGRADING
        elif current.logging.siem_transport and "tls" in current.logging.siem_transport and "udp" in baseline.logging.siem_transport:
            cls = DriftClassification.SECURITY_IMPROVING
        else:
            cls = DriftClassification.OPERATIONAL_CHANGE
        changes.append(_drift_entry("logging", "modified", "siem_forwarding", f"{baseline.logging.siem_destinations} ({baseline.logging.siem_transport})", f"{current.logging.siem_destinations} ({current.logging.siem_transport})", cls, "SIEM destinations or transport protocol changed"))

    # NAT rules diff
    base_nat = {n.rule_id for n in baseline.nat_rules}
    curr_nat = {n.rule_id for n in current.nat_rules}
    if base_nat != curr_nat:
        added_n = sorted(curr_nat - base_nat)
        cls = DriftClassification.SECURITY_DEGRADING if added_n else DriftClassification.SECURITY_IMPROVING
        changes.append(_drift_entry("nat_policy", "modified", "nat_rules", sorted(base_nat), sorted(curr_nat), cls, f"NAT rules added={added_n}, removed={sorted(base_nat - curr_nat)}"))

    # VPN tunnels diff
    base_vpn = {v.name: v for v in baseline.vpn_tunnels}
    curr_vpn = {v.name: v for v in current.vpn_tunnels}
    for vn in set(base_vpn) | set(curr_vpn):
        if vn not in base_vpn:
            changes.append(_drift_entry("vpn", "added", vn, None, curr_vpn[vn].ike_version, DriftClassification.OPERATIONAL_CHANGE, f"VPN tunnel '{vn}' added"))
        elif vn not in curr_vpn:
            changes.append(_drift_entry("vpn", "deleted", vn, base_vpn[vn].ike_version, None, DriftClassification.OPERATIONAL_CHANGE, f"VPN tunnel '{vn}' removed"))
        elif base_vpn[vn].phase1_encryption != curr_vpn[vn].phase1_encryption or base_vpn[vn].ike_mode != curr_vpn[vn].ike_mode:
            degraded = any(c.lower() in ("des", "3des", "md5") for c in curr_vpn[vn].phase1_encryption) or curr_vpn[vn].ike_mode == "aggressive"
            cls = DriftClassification.SECURITY_DEGRADING if degraded else DriftClassification.SECURITY_IMPROVING
            changes.append(_drift_entry("vpn", "modified", vn, f"{base_vpn[vn].ike_version}/{base_vpn[vn].ike_mode}/{base_vpn[vn].phase1_encryption}", f"{curr_vpn[vn].ike_version}/{curr_vpn[vn].ike_mode}/{curr_vpn[vn].phase1_encryption}", cls, f"VPN crypto settings changed for '{vn}'"))

    counts = {c.value: sum(1 for x in changes if x["classification"] == c.value) for c in DriftClassification}
    return {
        "baseline_hostname": baseline.asset.hostname,
        "current_hostname": current.asset.hostname,
        "baseline_sha256": baseline.raw_sha256,
        "current_sha256": current.raw_sha256,
        "total_changes": len(changes),
        "classification_summary": counts,
        "changes": changes,
    }
