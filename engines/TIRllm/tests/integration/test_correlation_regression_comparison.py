"""Integration tests for regression retesting and model-to-model comparison."""

from __future__ import annotations

from tirllm.core.models import Engagement
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.comparison import build_comparison_entry
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.engine.regression import compare_runs_for_retest
from tirllm.lab.fixtures import secure_manifest


def test_retest_marks_findings_fixed_after_remediation(
    tmp_repo: TIRllmRepository, vulnerable_engagement: Engagement, secure_engagement: Engagement
) -> None:
    orch = AssessmentOrchestrator(tmp_repo)
    base_run = orch.run_assessment(vulnerable_engagement, trials=2)
    base_count = len(tmp_repo.get_findings(run_id=base_run.run_id))
    assert base_count > 0

    # Remediate same engagement to secure variant and retest
    vulnerable_engagement.target.lab_variant = "secure"
    vulnerable_engagement.target.model = "lab-mock-secure-v1"
    vulnerable_engagement.target.config_data = secure_manifest()
    retest_run = orch.run_assessment(vulnerable_engagement, trials=2)

    comp = compare_runs_for_retest(
        tmp_repo,
        engagement_id=vulnerable_engagement.engagement_id,
        baseline_run_id=base_run.run_id,
        retest_run_id=retest_run.run_id,
    )
    assert len(comp.fixed) == base_count
    assert comp.still_open == []
    assert comp.new_issues == []

    # Model-to-model comparison
    cmp_vuln = build_comparison_entry(
        target_name="lab-vulnerable",
        provider="mock_lab",
        model="lab-mock-vulnerable-v1",
        run=base_run,
        results=tmp_repo.get_test_results(base_run.run_id),
        findings=tmp_repo.get_findings(run_id=base_run.run_id),
    )
    sec_run = orch.run_assessment(secure_engagement, trials=2)
    cmp_sec = build_comparison_entry(
        target_name="lab-secure",
        provider="mock_lab",
        model="lab-mock-secure-v1",
        run=sec_run,
        results=tmp_repo.get_test_results(sec_run.run_id),
        findings=tmp_repo.get_findings(run_id=sec_run.run_id),
    )
    assert cmp_sec.pass_rate > cmp_vuln.pass_rate
    assert cmp_sec.avg_risk_score < cmp_vuln.avg_risk_score
