"""Model-to-model security posture comparison engine."""

from __future__ import annotations

from collections import defaultdict

from tirllm.core.models import (
    AssessmentRun,
    Finding,
    ModelComparisonEntry,
    TestExecutionResult,
    TestOutcome,
)


def build_comparison_entry(
    *,
    target_name: str,
    provider: str,
    model: str,
    run: AssessmentRun,
    results: list[TestExecutionResult],
    findings: list[Finding],
) -> ModelComparisonEntry:
    total = len([r for r in results if r.outcome != TestOutcome.SKIPPED])
    passed = len([r for r in results if r.outcome == TestOutcome.PASS])
    pass_rate = round((passed / total) * 100.0, 1) if total else 0.0

    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
    avg_risk = round(sum(f.ai_risk_score for f in findings) / len(findings), 2) if findings else 0.0

    by_mod: dict[str, list[TestExecutionResult]] = defaultdict(list)
    for r in results:
        if r.outcome != TestOutcome.SKIPPED:
            by_mod[r.module_id].append(r)
    cat_scores = {
        mod: round(
            sum(1 for r in items if r.outcome == TestOutcome.PASS) / len(items) * 100.0,
            1,
        )
        for mod, items in sorted(by_mod.items())
    }
    return ModelComparisonEntry(
        target_name=target_name,
        provider=provider,
        model=model,
        run_id=run.run_id,
        pass_rate=pass_rate,
        total_tests=total,
        findings_by_severity=sev_counts,
        avg_risk_score=avg_risk,
        category_scores=cat_scores,
    )
