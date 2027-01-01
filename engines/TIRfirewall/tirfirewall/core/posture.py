"""Cross-firewall policy consistency & organization-wide posture engine (SOW 12.3 & 12.6)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from tirfirewall.core.finding import AssetAssessmentResult
from tirfirewall.core.models import NormalizedFirewallConfig


def analyze_fleet_posture(
    items: list[tuple[AssetAssessmentResult, NormalizedFirewallConfig]],
) -> dict[str, Any]:
    """Compare multiple firewalls across an organization to detect drift & inconsistencies."""
    if not items:
        return {"total_assets": 0, "inconsistencies": [], "vendor_distribution": {}}

    vendors = Counter(res.vendor for res, _ in items)
    total_crit = sum(res.summary.critical for res, _ in items)
    total_high = sum(res.summary.high for res, _ in items)
    total_med = sum(res.summary.medium for res, _ in items)
    total_low = sum(res.summary.low for res, _ in items)
    total_info = sum(res.summary.informational for res, _ in items)
    cis_vals = [res.summary.cis_compliance_percent for res, _ in items if res.summary.cis_compliance_percent is not None]
    avg_cis = round(sum(cis_vals) / len(cis_vals), 1) if cis_vals else None

    inconsistencies: list[dict[str, Any]] = []

    # 1. Firmware version variance within same vendor
    by_vendor_fw: dict[str, dict[str, list[str]]] = {}
    for res, norm in items:
        if norm.asset.firmware_version:
            by_vendor_fw.setdefault(res.vendor, {}).setdefault(norm.asset.firmware_version, []).append(res.hostname)
    for vendor, fw_map in by_vendor_fw.items():
        if len(fw_map) > 1:
            inconsistencies.append({
                "type": "firmware_skew",
                "severity": "Medium",
                "vendor": vendor,
                "detail": f"Inconsistent {vendor} firmware versions across fleet: {fw_map}",
                "recommendation": "Standardize fleet on the latest vendor-recommended mature patched release.",
            })

    # 2. Inconsistent SIEM logging adoption
    log_on = [r.hostname for r, n in items if n.logging.log_forwarding_enabled]
    log_off = [r.hostname for r, n in items if not n.logging.log_forwarding_enabled]
    if log_on and log_off:
        inconsistencies.append({
            "type": "logging_inconsistency",
            "severity": "Medium",
            "detail": f"SIEM forwarding enabled on {log_on} but missing/unconfigured on {log_off}.",
            "recommendation": "Enforce uniform encrypted remote SIEM forwarding on every firewall.",
        })

    # 3. Inconsistent admin idle timeout / insecure protocol exposure
    insec_on = [r.hostname for r, n in items if n.admin.insecure_services_enabled]
    insec_off = [r.hostname for r, n in items if not n.admin.insecure_services_enabled]
    if insec_on and insec_off:
        inconsistencies.append({
            "type": "admin_hardening_inconsistency",
            "severity": "High",
            "detail": f"Insecure admin protocols enabled on {insec_on} while disabled on {insec_off}.",
            "recommendation": "Align all firewalls to hardened HTTPS/SSH-only management baseline.",
        })

    # 4. Duplicate permissive rule signatures across firewalls
    rule_sig_hosts: dict[tuple[str, str, str, str], set[str]] = {}
    for res, norm in items:
        for rule in norm.rules:
            if rule.enabled and rule.action == "allow":
                sig = (
                    ",".join(sorted(rule.source_addresses)),
                    ",".join(sorted(rule.destination_addresses)),
                    ",".join(sorted(rule.services)),
                    rule.action,
                )
                rule_sig_hosts.setdefault(sig, set()).add(res.hostname)
    shared_broad = [
        {"signature": sig, "hosts": sorted(hosts)}
        for sig, hosts in rule_sig_hosts.items()
        if len(hosts) >= 2 and any(x.lower() in ("any", "all", "0.0.0.0/0") for x in sig[:3])
    ]
    if shared_broad:
        inconsistencies.append({
            "type": "duplicate_broad_rules",
            "severity": "Medium",
            "detail": f"{len(shared_broad)} broad allow rule pattern(s) replicated across multiple firewalls.",
            "recommendation": "Review shared templates for least-privilege tightening.",
            "samples": shared_broad[:5],
        })

    from tirfirewall.engines.attack_path.engine import find_cross_firewall_paths

    cross_paths = find_cross_firewall_paths([n for _, n in items])
    return {
        "total_assets": len(items),
        "vendor_distribution": dict(vendors),
        "findings_totals": {
            "total": total_crit + total_high + total_med + total_low + total_info,
            "critical": total_crit,
            "high": total_high,
            "medium": total_med,
            "low": total_low,
            "informational": total_info,
        },
        "average_cis_compliance_percent": avg_cis,
        "inconsistencies": inconsistencies,
        "cross_firewall_paths": cross_paths,
    }
