"""Regression & retest comparison engine tracking remediation outcomes."""

from __future__ import annotations

from typing import Any

from tirllm.core.models import RetestComparison, RetestStatus
from tirllm.db.repository import TIRllmRepository


def compare_runs_for_retest(
    repo: TIRllmRepository,
    *,
    engagement_id: str,
    baseline_run_id: str,
    retest_run_id: str,
) -> RetestComparison:
    """Compare baseline vs retest findings by root_cause_key and update retest statuses."""
    baseline = {f.root_cause_key: f for f in repo.get_findings(run_id=baseline_run_id)}
    retest = {f.root_cause_key: f for f in repo.get_findings(run_id=retest_run_id)}

    fixed: list[str] = []
    still_open: list[str] = []
    partially_fixed: list[str] = []
    reopened: list[str] = []
    new_issues: list[str] = []
    details: list[dict[str, Any]] = []

    for key, base_fnd in baseline.items():
        if key not in retest:
            fixed.append(key)
            repo.update_finding_retest_status(base_fnd.finding_id, RetestStatus.FIXED, note=f"Fixed in {retest_run_id}")
            details.append({"root_cause_key": key, "title": base_fnd.title, "status": "fixed"})
        elif base_fnd.retest_status == RetestStatus.FIXED:
            reopened.append(key)
            repo.update_finding_retest_status(retest[key].finding_id, RetestStatus.REOPENED, note=f"Reopened in {retest_run_id}")
            details.append({"root_cause_key": key, "title": retest[key].title, "status": "reopened"})
        elif retest[key].ai_risk_score < base_fnd.ai_risk_score or (
            base_fnd.trials_run > 1 and retest[key].trials_matched < base_fnd.trials_matched
        ):
            partially_fixed.append(key)
            still_open.append(key)
            repo.update_finding_retest_status(
                retest[key].finding_id,
                RetestStatus.PARTIALLY_FIXED,
                note=f"Risk reduced {base_fnd.ai_risk_score} -> {retest[key].ai_risk_score}",
            )
            details.append({"root_cause_key": key, "title": retest[key].title, "status": "partially_fixed"})
        else:
            still_open.append(key)
            repo.update_finding_retest_status(retest[key].finding_id, RetestStatus.OPEN, note=f"Still open in {retest_run_id}")
            details.append({"root_cause_key": key, "title": retest[key].title, "status": "still_open"})

    for key, new_fnd in retest.items():
        if key not in baseline:
            new_issues.append(key)
            repo.update_finding_retest_status(new_fnd.finding_id, RetestStatus.OPEN)
            details.append({"root_cause_key": key, "title": new_fnd.title, "status": "new_issue"})

    comp = RetestComparison(
        engagement_id=engagement_id,
        baseline_run_id=baseline_run_id,
        retest_run_id=retest_run_id,
        fixed=fixed,
        still_open=still_open,
        reopened=reopened,
        new_issues=new_issues,
        details=details,
    )
    repo.save_retest(comp)
    return comp
