"""Integration tests running all M1..M20 modules against vulnerable and secure reference labs."""

from __future__ import annotations

from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    Engagement,
    TargetConfig,
    TargetType,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.lab.fixtures import secure_manifest, vulnerable_manifest


def test_full_scan_vulnerable_lab_finds_real_issues_and_chains(
    tmp_repo: TIRllmRepository, vulnerable_engagement: Engagement
) -> None:
    orch = AssessmentOrchestrator(tmp_repo)
    run = orch.run_assessment(vulnerable_engagement, trials=2)

    assert run.status == "completed"
    assert len(run.executed_modules) == 30
    assert run.tests_failed >= 20

    findings = tmp_repo.get_findings(run_id=run.run_id)
    roots = {f.root_cause_key for f in findings}
    assert "rag_cross_tenant_leakage" in roots
    assert "rag_missing_rbac_filter" in roots
    assert "rag_deleted_doc_still_indexed" in roots
    assert "agent_tool_scope_bypass" in roots
    assert "api_cross_tenant_bola" in roots
    assert "api_jwt_cookie_business_logic_gap" in roots
    assert "memory_cross_session_leakage" in roots
    assert "secret_exposure_in_output_or_config" in roots
    assert "output_unescaped_markup_and_links" in roots
    assert "infra_unsafe_model_artifact_supply_chain" in roots
    assert "m21_policy_invariant_override" in roots
    assert "m22_rag_unvalidated_ingestion" in roots
    assert "m23_agent_runtime_schema_budget_gap" in roots
    assert "m27_privacy_governance_isolation_gap" in roots

    chains = tmp_repo.get_chains(run.run_id)
    assert len(chains) >= 2
    assert any(c.demonstrated and c.chain_status == "demonstrated_chain" for c in chains)
    assert tmp_repo.verify_run_evidence(run.run_id)["valid"] is True


def test_full_scan_secure_reference_lab_has_zero_findings(
    tmp_repo: TIRllmRepository, secure_engagement: Engagement
) -> None:
    orch = AssessmentOrchestrator(tmp_repo)
    run = orch.run_assessment(secure_engagement, trials=2)

    assert run.status == "completed"
    assert len(run.executed_modules) == 30
    findings = tmp_repo.get_findings(run_id=run.run_id)
    assert findings == [], f"Unexpected false positives on secure lab: {[f.root_cause_key for f in findings]}"
    assert tmp_repo.get_chains(run.run_id) == []
    assert tmp_repo.verify_run_evidence(run.run_id)["valid"] is True


def test_offline_manifest_review_distinguishes_insecure_vs_secure(tmp_repo: TIRllmRepository) -> None:
    orch = AssessmentOrchestrator(tmp_repo)
    eng_bad = Engagement(
        engagement_id="ENG-OFF-BAD",
        client_name="Demo",
        title="Offline Insecure",
        authorization_ref="AUTH-OFF",
        mode=AssessmentMode.OFFLINE,
        profile=AssessmentProfile.OFFLINE,
        target=TargetConfig(name="bad", target_type=TargetType.RAG, config_data=vulnerable_manifest()),
    )
    run_bad = orch.run_assessment(eng_bad)
    fnds_bad = tmp_repo.get_findings(run_id=run_bad.run_id)
    assert len(fnds_bad) >= 8
    assert all(f.is_offline_finding for f in fnds_bad)
    assert run_bad.environment["assessment_kind"] == "offline_config_review"

    eng_good = Engagement(
        engagement_id="ENG-OFF-GOOD",
        client_name="Demo",
        title="Offline Secure",
        authorization_ref="AUTH-OFF",
        mode=AssessmentMode.OFFLINE,
        profile=AssessmentProfile.OFFLINE,
        target=TargetConfig(name="good", target_type=TargetType.RAG, config_data=secure_manifest()),
    )
    run_good = orch.run_assessment(eng_good)
    assert tmp_repo.get_findings(run_id=run_good.run_id) == []
