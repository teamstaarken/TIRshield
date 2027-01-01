"""M54 — Hybrid Infrastructure Coverage Matrix (on-prem, virtual, cloud, WAF, SASE, L2/L3, microseg)."""

from __future__ import annotations

from typing import Any

from tirfirewall.core.models import NormalizedFirewallConfig


def evaluate_hybrid_coverage(norms: list[NormalizedFirewallConfig]) -> dict[str, Any]:
    counts = {
        "enterprise_ngfw": sum(1 for n in norms if not n.asset.is_cloud and not n.asset.is_virtual and n.asset.assessment_profile.value == "network_firewall"),
        "virtual_firewall": sum(1 for n in norms if n.asset.is_virtual and not n.asset.is_cloud),
        "cloud_firewall": sum(1 for n in norms if n.asset.is_cloud or n.cloud is not None),
        "waf": sum(1 for n in norms if n.asset.assessment_profile.value == "waf"),
        "microsegmentation_nsx": sum(1 for n in norms if n.cloud and n.cloud.provider == "vmware_nsx"),
    }
    domains = [
        {"domain": "Enterprise Perimeter / DC NGFW", "assets": counts["enterprise_ngfw"], "support_status": "PRODUCTION_READY"},
        {"domain": "Virtual Firewalls (VM/ASAv/vSRX/CloudGuard)", "assets": counts["virtual_firewall"], "support_status": "PRODUCTION_READY"},
        {"domain": "Web Application Firewall (F5 BIG-IP AWAF)", "assets": counts["waf"], "support_status": "PRODUCTION_READY"},
        {"domain": "Cloud-Native Firewalls (AWS/Azure/GCP/Cloudflare)", "assets": counts["cloud_firewall"], "support_status": "BETA_OFFLINE_EXPORT"},
        {"domain": "Microsegmentation (VMware NSX DFW)", "assets": counts["microsegmentation_nsx"], "support_status": "BETA_OFFLINE_EXPORT"},
        {"domain": "SASE / SSE (Zscaler / Netskope / Prisma Access)", "assets": 0, "support_status": "NOT_COVERED_PLANNED"},
        {"domain": "Routers & Switches (IOS-XE / NX-OS / EOS)", "assets": 0, "support_status": "NOT_COVERED_PLANNED"},
    ]
    covered = sum(1 for d in domains if d["support_status"] in ("PRODUCTION_READY", "BETA_OFFLINE_EXPORT"))
    return {
        "total_domains": len(domains),
        "supported_domains": covered,
        "platform_coverage_percent": round((covered / len(domains)) * 100.0, 1),
        "asset_counts": counts,
        "domains": domains,
    }
