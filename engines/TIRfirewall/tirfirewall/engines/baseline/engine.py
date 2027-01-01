"""Security Baseline Profile evaluator (M30 / Sec 3.4)."""

from __future__ import annotations

from typing import Any

from tirfirewall.core.constants import BaselineProfile
from tirfirewall.core.finding import Finding

# Required/priority check groups per reusable firewall role profile
BASELINE_PROFILES: dict[BaselineProfile, dict[str, Any]] = {
    BaselineProfile.ENTERPRISE_PERIMETER: {
        "label": "Enterprise Perimeter Firewall",
        "critical_checks": ["RB-001", "RB-002", "ADM-001", "ADM-005", "VPN-009", "LOG-001", "RB-024", "NAT-001"],
    },
    BaselineProfile.DATA_CENTER: {
        "label": "Data Centre Firewall",
        "critical_checks": ["RB-001", "RB-015", "RB-026", "LOG-001", "HA-001", "HA-007", "BAK-001", "SEG-002"],
    },
    BaselineProfile.BRANCH_OFFICE: {
        "label": "Branch Office Firewall",
        "critical_checks": ["RB-001", "ADM-001", "ADM-002", "VPN-001", "VPN-003", "VPN-005", "LOG-001"],
    },
    BaselineProfile.INTERNAL_SEGMENTATION: {
        "label": "Internal Segmentation Firewall",
        "critical_checks": ["RB-001", "RB-015", "RB-029", "RB-037", "RB-040", "SEG-001", "SEG-002"],
    },
    BaselineProfile.CLOUD_PERIMETER: {
        "label": "Cloud Perimeter Firewall",
        "critical_checks": ["CLD-001", "CLD-002", "CLD-007", "CLD-010", "CLD-020", "CLD-021", "CLD-022"],
    },
    BaselineProfile.REMOTE_ACCESS_VPN: {
        "label": "Remote-Access VPN Firewall",
        "critical_checks": ["VPN-001", "VPN-003", "VPN-005", "VPN-008", "VPN-009", "VPN-010", "VPN-012", "VPN-014"],
    },
    BaselineProfile.WAF: {
        "label": "Web Application Firewall (WAF) Profile",
        "critical_checks": ["WAF-001", "WAF-002", "WAF-004", "WAF-005", "WAF-006", "WAF-011", "WAF-012"],
    },
}


def evaluate_baseline_profile(
    profile: BaselineProfile,
    findings: list[Finding],
) -> dict[str, Any]:
    spec = BASELINE_PROFILES[profile]
    hit_ids = {f.check_id for f in findings}
    crit_list: list[str] = spec["critical_checks"]
    violated = [cid for cid in crit_list if cid in hit_ids]
    passed = [cid for cid in crit_list if cid not in hit_ids]
    score = round((len(passed) / len(crit_list)) * 100.0, 1) if crit_list else 100.0
    return {
        "profile": profile.value,
        "label": spec["label"],
        "baseline_score": score,
        "controls_checked": len(crit_list),
        "violated_checks": violated,
        "clean_checks": passed,
    }
