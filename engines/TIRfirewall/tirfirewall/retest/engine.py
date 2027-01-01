"""Finding-level remediation retest engine (Gap 14 / Module M18).

Never blindly marks a finding closed solely because the original rule/line was deleted!
Verifies whether the underlying security condition (`check_id`) still exists anywhere
in the retested config, and flags `CANNOT_VERIFY` if required sections disappeared.
"""

from __future__ import annotations

import uuid
from typing import Any

from tirfirewall.core.constants import FindingStatus, RetestStatus
from tirfirewall.core.finding import AssetAssessmentResult
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engines.drift.engine import compute_config_drift
from tirfirewall.security.audit import AuditLogger


def _section_present_for_check(check_id: str, norm: NormalizedFirewallConfig) -> bool:
    if check_id.startswith("RB-"):
        return bool(norm.rules)
    if check_id.startswith("NAT-"):
        return True  # absence of NAT rules legitimately resolves NAT exposure
    if check_id.startswith("ADM-"):
        return bool(norm.admin.accounts or norm.admin.https_enabled is not None or norm.interfaces)
    if check_id.startswith("VPN-"):
        return True  # removing a weak tunnel resolves it
    if check_id.startswith("LOG-"):
        return bool(norm.logging.log_forwarding_enabled is not None or norm.logging.ntp_configured is not None or norm.logging.siem_destinations)
    return True


class RetestEngine:
    """Compares baseline vs remediated assessments verifying actual security conditions."""

    def __init__(self, repo: TIRRepository, audit: AuditLogger) -> None:
        self.repo = repo
        self.audit = audit

    def compare_assessments(
        self,
        baseline: tuple[AssetAssessmentResult, NormalizedFirewallConfig],
        retest: tuple[AssetAssessmentResult, NormalizedFirewallConfig],
        actor: str = "analyst",
        persist: bool = True,
    ) -> dict[str, Any]:
        b_res, b_norm = baseline
        r_res, r_norm = retest

        b_map = {f.fingerprint: f for f in b_res.findings}
        r_map = {f.fingerprint: f for f in r_res.findings}
        r_by_check_rule: dict[tuple[str, str | None], list[Any]] = {}
        r_by_check: dict[str, list[Any]] = {}
        for f in r_res.findings:
            r_by_check_rule.setdefault((f.check_id, f.rule_id), []).append(f)
            r_by_check.setdefault(f.check_id, []).append(f)

        resolved: list[dict[str, Any]] = []
        partially_resolved: list[dict[str, Any]] = []
        still_open: list[dict[str, Any]] = []
        reopened: list[dict[str, Any]] = []
        cannot_verify: list[dict[str, Any]] = []
        new_findings: list[dict[str, Any]] = []

        for fp, bf in b_map.items():
            if not _section_present_for_check(bf.check_id, r_norm):
                bf.retest_status = RetestStatus.CANNOT_VERIFY
                cannot_verify.append({
                    "finding_id": bf.finding_id, "check_id": bf.check_id, "title": bf.title,
                    "severity": bf.severity.value, "fingerprint": fp,
                    "note": "Required config section absent in retest upload; cannot verify closure.",
                })
            elif fp not in r_map:
                # Gap 14: verify the underlying condition (not just deleted rule ID!)
                same_target_new = [c for c in r_by_check_rule.get((bf.check_id, bf.rule_id), []) if c.fingerprint not in b_map]
                same_class_new = [c for c in r_by_check.get(bf.check_id, []) if c.fingerprint not in b_map]
                if same_target_new:
                    bf.retest_status = RetestStatus.PARTIALLY_RESOLVED
                    bf.status = FindingStatus.PARTIALLY_CLOSED
                    partially_resolved.append({
                        "finding_id": bf.finding_id, "check_id": bf.check_id, "title": bf.title,
                        "severity": bf.severity.value, "fingerprint": fp,
                        "before_evidence": bf.technical_evidence[:240],
                        "after_evidence": same_target_new[0].technical_evidence[:240],
                        "note": "Original condition changed, but related issue persists on same target.",
                    })
                elif same_class_new and bf.check_id.startswith(("RB-001", "RB-002", "ADM-001", "ADM-002", "VPN-001")):
                    bf.retest_status = RetestStatus.PARTIALLY_RESOLVED
                    bf.status = FindingStatus.PARTIALLY_CLOSED
                    partially_resolved.append({
                        "finding_id": bf.finding_id, "check_id": bf.check_id, "title": bf.title,
                        "severity": bf.severity.value, "fingerprint": fp,
                        "before_evidence": bf.technical_evidence[:240],
                        "after_evidence": same_class_new[0].technical_evidence[:240],
                        "note": f"Original line removed/renamed, but same weakness class ({bf.check_id}) appeared elsewhere ({same_class_new[0].finding_id}).",
                    })
                else:
                    bf.retest_status = RetestStatus.RESOLVED
                    bf.status = FindingStatus.CLOSED
                    resolved.append({
                        "finding_id": bf.finding_id, "check_id": bf.check_id, "title": bf.title,
                        "severity": bf.severity.value, "fingerprint": fp,
                        "before_evidence": bf.technical_evidence[:240],
                        "after_evidence": "Condition no longer detected upon full rule re-evaluation.",
                    })
            else:
                rf = r_map[fp]
                if bf.status == FindingStatus.CLOSED:
                    bf.retest_status = RetestStatus.REOPENED
                    bf.status = FindingStatus.REOPENED
                    reopened.append({
                        "finding_id": bf.finding_id, "check_id": bf.check_id, "title": bf.title,
                        "severity": bf.severity.value, "fingerprint": fp,
                        "after_evidence": rf.technical_evidence[:240],
                    })
                else:
                    bf.retest_status = RetestStatus.STILL_OPEN
                    still_open.append({
                        "finding_id": bf.finding_id, "check_id": bf.check_id, "title": bf.title,
                        "severity": bf.severity.value, "fingerprint": fp,
                        "before_evidence": bf.technical_evidence[:240],
                        "after_evidence": rf.technical_evidence[:240],
                    })
            if persist:
                self.repo.update_finding(b_res.assessment_id, bf)

        for fp, rf in r_map.items():
            if fp not in b_map:
                new_findings.append({
                    "finding_id": rf.finding_id, "check_id": rf.check_id, "title": rf.title,
                    "severity": rf.severity.value, "fingerprint": fp,
                })

        drift = compute_config_drift(b_norm, r_norm)
        retest_id = f"RET-{uuid.uuid4().hex[:8].upper()}"
        report = {
            "retest_id": retest_id,
            "engagement_id": r_res.engagement_id,
            "asset_id": r_res.asset_id,
            "hostname": r_res.hostname,
            "baseline_assessment_id": b_res.assessment_id,
            "retest_assessment_id": r_res.assessment_id,
            "baseline_risk_score": b_res.summary.overall_risk_score,
            "retest_risk_score": r_res.summary.overall_risk_score,
            "risk_delta": round(r_res.summary.overall_risk_score - b_res.summary.overall_risk_score, 1),
            "baseline_cis_percent": b_res.summary.cis_compliance_percent,
            "retest_cis_percent": r_res.summary.cis_compliance_percent,
            "resolved_count": len(resolved),
            "partially_resolved_count": len(partially_resolved),
            "still_open_count": len(still_open),
            "reopened_count": len(reopened),
            "cannot_verify_count": len(cannot_verify),
            "new_findings_count": len(new_findings),
            "resolved": resolved,
            "partially_resolved": partially_resolved,
            "still_open": still_open,
            "reopened": reopened,
            "cannot_verify": cannot_verify,
            "new_findings": new_findings,
            "config_drift": drift,
        }
        if persist:
            self.repo.save_retest(report)
            self.audit.log(
                action="retest.completed",
                actor=actor,
                target=retest_id,
                engagement_id=r_res.engagement_id,
                details={
                    "baseline": b_res.assessment_id,
                    "retest": r_res.assessment_id,
                    "resolved": len(resolved),
                    "partially_resolved": len(partially_resolved),
                    "still_open": len(still_open),
                    "cannot_verify": len(cannot_verify),
                    "new": len(new_findings),
                },
            )
        return report
