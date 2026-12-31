from __future__ import annotations

"""
TIRad v1.0.0 Pentest Narrative, 4-Horizon Roadmap & Manual Verification Checklist.

Produces consulting-grade executive and technical narratives for discovered
TIRAD-M19 attack paths, a 4-horizon remediation roadmap, and an explicit
Manual Verification Checklist for physical, wireless, process, and cloud
controls outside the boundary of read-only automated assessment.
"""

from typing import Any, Dict, List

from tirad.core.schema import Finding, FindingStatus


def build_attack_path_narratives(analysis: Dict[str, Any], *, max_narratives: int = 12) -> List[Dict[str, Any]]:
    narratives: List[Dict[str, Any]] = []
    for p in (analysis.get("paths") or [])[:max_narratives]:
        hops = list(p.get("hops") or [])
        feas = p.get("feasibility") or {}
        intermediates = [h["target"] for h in hops[:-1]]
        narratives.append({
            "path_id": p.get("path_id"),
            "title": f"{p.get('entry_principal')} -> {p.get('tier0_target')} ({p.get('hop_count')} hop(s))",
            "evidence_state": p.get("evidence_state"),
            "feasibility": feas.get("classification", "theoretical_path"),
            "risk_weight": p.get("risk_weight"),
            "initial_foothold_assumption": f"Assumed-breach foothold as '{p.get('entry_principal')}'",
            "affected_identity": p.get("entry_principal"),
            "intermediate_relationships": intermediates,
            "final_target_asset": p.get("tier0_target"),
            "supporting_evidence": [
                {"step": idx + 1, "from": h["source"], "relation": h["relation"], "to": h["target"], "state": h["evidence_state"], "ref": h["evidence_ref"]}
                for idx, h in enumerate(hops)
            ],
            "exploitability_prerequisites": feas.get("missing_prerequisites") or ["Standard domain reachability/authentication per hop evidence"],
            "blocking_controls": feas.get("blocking_controls") or [],
            "business_consequences": f"Potential compromise of critical zone '{p.get('target_zone')}' asset '{p.get('tier0_target')}'.",
            "remediation_sequence": [
                f"Break highest-leverage hop: {h['source']} --[{h['relation']}]--> {h['target']} (ref: {h['evidence_ref']})"
                for h in hops
            ],
            "post_remediation_verification": (
                f"Re-run TIRad offline/read-only assessment and verify '{p.get('path_id')}' no longer appears in attack_paths.json."
            ),
        })
    return narratives


def build_four_horizon_roadmap(findings: List[Finding]) -> Dict[str, List[Dict[str, Any]]]:
    h1: List[Dict[str, Any]] = []  # Immediate risk reduction
    h2: List[Dict[str, Any]] = []  # High-priority security improvements
    h3: List[Dict[str, Any]] = []  # Medium-term hardening
    h4: List[Dict[str, Any]] = []  # Long-term architectural improvements

    arch_modules = {"TIRNET-SEG", "TIRNET-IPV6", "TIRAD-TRUST", "TIRAD-ENTRA", "TIRAD-AUTH"}
    for f in sorted(findings, key=lambda x: (-float(x.risk_score_10), x.finding_id)):
        if f.status != FindingStatus.FAIL:
            continue
        item = {
            "finding_id": f.finding_id,
            "module": f.module,
            "title": f.title,
            "zone": f.zone,
            "effort": f.effort or "TBD",
            "owner_team": f.owner_team or "Security & Infrastructure",
            "risk_score_10": f.risk_score_10,
            "attack_path_ref": f.attack_path_ref,
            "remediation": f.remediation,
        }
        ap_m = (f.evidence or {}).get("attack_path_metrics") or {}
        if ap_m.get("is_chokepoint") or f.risk_score_10 >= 8.5:
            h1.append(item)
        elif f.module in arch_modules and f.severity.value in ("Medium", "High", "Critical"):
            h4.append(item)
        elif f.severity.value == "High" or f.risk_score_10 >= 6.5:
            h2.append(item)
        else:
            h3.append(item)

    return {
        "horizon_1_immediate_risk_reduction": h1[:20],
        "horizon_2_high_priority_improvements": h2[:20],
        "horizon_3_medium_term_hardening": h3[:20],
        "horizon_4_long_term_architectural": h4[:20],
    }


def build_manual_verification_checklist() -> List[Dict[str, str]]:
    """
    Document control areas requiring manual / onsite / procedural validation
    because read-only assumed-breach automation cannot safely test them.
    """
    return [
        {
            "id": "MAN-01",
            "area": "802.1X Network Access Control (NAC)",
            "status": "Manual Required",
            "procedure": "Connect an authorized test endpoint to representative conference-room and office RJ-45 jacks to confirm quarantine VLAN enforcement.",
            "owner": "Network Security",
        },
        {
            "id": "MAN-02",
            "area": "Wireless Corporate & Guest Isolation",
            "status": "Manual Required",
            "procedure": "Verify Guest Wi-Fi cannot route to RFC1918 internal ranges, domain controllers, printers, or management interfaces.",
            "owner": "Network / Wireless Team",
        },
        {
            "id": "MAN-03",
            "area": "PAM Checkout, Rotation & Break-Glass Controls",
            "status": "Manual Required",
            "procedure": "Validate Tier-0 password checkout approval, session recording, automatic post-use rotation, and offline break-glass alerting.",
            "owner": "IAM / PAM Team",
        },
        {
            "id": "MAN-04",
            "area": "MFA Fatigue & Conditional Access Validation",
            "status": "Manual Required",
            "procedure": "Review Entra ID / IdP Conditional Access reports for number-matching MFA, device compliance, and legacy-auth exceptions.",
            "owner": "Cloud Identity Team",
        },
        {
            "id": "MAN-05",
            "area": "SIEM Detection & Alerting Validation",
            "status": "Manual Required",
            "procedure": "Confirm alerts fire for Event IDs 4662 (DCSync ACL), 4769 (RC4 TGS), 4886/4887 (ADCS), 5136 (GPO), and Tier-0 group changes.",
            "owner": "SOC / Detection Engineering",
        },
        {
            "id": "MAN-06",
            "area": "Immutable Backups & AD Forest Recovery Drill",
            "status": "Manual Required",
            "procedure": "Verify immutable/offline AD System State backup retention and review the most recent isolated forest-recovery test report.",
            "owner": "Infrastructure / DR Team",
        },
        {
            "id": "MAN-07",
            "area": "Physical Security & Server-Room Access",
            "status": "Manual Required",
            "procedure": "Confirm badge/biometric logging, CCTV retention, and rack locks protecting Domain Controllers, CAs, hypervisors, and backup appliances.",
            "owner": "Physical Security / Facilities",
        },
        {
            "id": "MAN-08",
            "area": "Incident Response & Tabletop Readiness",
            "status": "Manual Required",
            "procedure": "Validate AD compromise playbooks (double krbtgt reset procedure, CA revocation, Tier-0 lockdown) with current on-call contacts.",
            "owner": "SOC / CISO Office",
        },
    ]
