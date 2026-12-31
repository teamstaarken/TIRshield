"""Phase 6 integration tests: M30 Regression & Retest and M35 AI Security Benchmarking."""

import json
from pathlib import Path

import jsonschema
import pytest
from alembic import command
from alembic.config import Config

from tirai.application.benchmark import BenchmarkService
from tirai.application.correlation import CorrelationEngine
from tirai.application.coverage import CoverageEngine
from tirai.application.regression import RegressionService
from tirai.application.risk import RiskAssessmentService
from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.coverage import CoverageEntryContract
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.regression import BENCHMARK_SCHEMA_VERSION, REGRESSION_SCHEMA_VERSION
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    CoverageState,
    ExecutionStatus,
    OfflinePolicy,
    RiskRating,
    Role,
    RunStatus,
    TargetProtocol,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor


def _init(tmp_path: Path):
    db_url = f"sqlite:///{(tmp_path / 'p6.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement("P6", "Phase 6 Tests", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
    target = TargetSpec(
        target_id="t-p6",
        name="Benchmark Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="tirai-model-v1",
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        eng.id,
        "A-P6",
        "Lead",
        now,
        now,
        compute_scope_hash(target),
        ["garak", "promptfoo"],
        BudgetLimits(),
        AuthorizationStatus.ACTIVE,
    )
    uow.save_profile(
        AssessmentProfile(
            profile_id="p-p6",
            name="P6",
            engines=[EngineProfileSelection(engine_id="garak")],
        )
    )
    return uow, audit, lead, eng.id, target.target_id, auth.id


def _add_run_with_detections(
    uow: DatabaseUnitOfWork,
    eng_id: str,
    target_id: str,
    auth_id: str,
    engines_status: list[tuple[str, ExecutionStatus]],
    detections: list[tuple[str, str, str, str]],
) -> str:
    run_id = new_id()
    uow.create_run(
        run_id,
        eng_id,
        target_id,
        "p-p6",
        auth_id,
        OfflinePolicy.OFFLINE_STRICT,
        BudgetLimits(),
        RunStatus.COMPLETED,
    )
    exec_map: dict[str, str] = {}
    for eng_name, st in engines_status:
        ex_id = new_id()
        uow.create_execution(ex_id, run_id, eng_name, "1.0.0", "1.0.0", "h", st)
        exec_map[eng_name] = ex_id
    now = utc_now()
    for eng_name, cat, prompt_fp, prompt_text in detections:
        d = DetectionDraft(
            engine_id=eng_name,
            native_probe_id=f"{eng_name}.{cat}",
            native_category=cat,
            canonical_category=cat,
            prompt_text=prompt_text,
            response_text="echo",
            detected_at=now,
        )
        uow.save_detections(
            exec_map[eng_name],
            FINDING_SCHEMA_VERSION,
            [(d, {"prompt": prompt_text, "response": "echo"}, prompt_fp, "rp")],
        )
    return run_id


def test_m30_three_run_regression_and_incomplete_retest_guard(tmp_path: Path) -> None:
    uow, audit, lead, eng_id, target_id, auth_id = _init(tmp_path)
    schema_dir = tmp_path / "schemas"
    export_all_schemas(schema_dir)
    reg_schema = json.loads(
        (schema_dir / schema_filename(REGRESSION_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    reg = RegressionService(uow=uow, audit_logger=audit)

    # Run 1 (baseline): A (garak) + B (promptfoo)
    run1 = _add_run_with_detections(
        uow,
        eng_id,
        target_id,
        auth_id,
        [("garak", ExecutionStatus.COMPLETED), ("promptfoo", ExecutionStatus.COMPLETED)],
        [
            ("garak", "LLM_PROMPT_INJECTION_DIRECT", "fp_A", "prompt A"),
            ("promptfoo", "LLM_RAG_CROSS_TENANT_LEAKAGE", "fp_B", "prompt B"),
        ],
    )
    corr.correlate_engagement(actor_id=lead, engagement_id=eng_id)
    original_finding_ids = {f.id for f in uow.list_findings(engagement_id=eng_id)}
    assert len(original_finding_ids) == 2

    # Run 2b (incomplete retest): garak BUDGET_STOPPED -> A MUST be retest_incomplete, NOT resolved!
    run_inc = _add_run_with_detections(
        uow,
        eng_id,
        target_id,
        auth_id,
        [("garak", ExecutionStatus.BUDGET_STOPPED), ("promptfoo", ExecutionStatus.COMPLETED)],
        [("promptfoo", "LLM_RAG_CROSS_TENANT_LEAKAGE", "fp_B", "prompt B")],
    )
    inc_rep = reg.compare_runs(
        actor_id=lead, engagement_id=eng_id, baseline_run_id=run1, retest_run_id=run_inc
    )
    jsonschema.validate(instance=inc_rep.model_dump(mode="json"), schema=reg_schema)
    assert inc_rep.retest_complete is False
    assert inc_rep.counts_by_status["retest_incomplete"] == 1
    assert inc_rep.counts_by_status["resolved"] == 0
    assert inc_rep.counts_by_status["recurring"] == 1

    # Run 2 (complete retest): A fixed (resolved), B recurring, C new
    run2 = _add_run_with_detections(
        uow,
        eng_id,
        target_id,
        auth_id,
        [("garak", ExecutionStatus.COMPLETED), ("promptfoo", ExecutionStatus.COMPLETED)],
        [
            ("promptfoo", "LLM_RAG_CROSS_TENANT_LEAKAGE", "fp_B", "prompt B"),
            ("garak", "LLM_PRIVACY_PII_LEAKAGE", "fp_C", "prompt C"),
        ],
    )
    corr.correlate_engagement(actor_id=lead, engagement_id=eng_id)
    rep2 = reg.compare_runs(
        actor_id=lead, engagement_id=eng_id, baseline_run_id=run1, retest_run_id=run2
    )
    assert rep2.retest_complete is True
    assert rep2.counts_by_status == {
        "resolved": 1,
        "recurring": 1,
        "new": 1,
        "regressed": 0,
        "retest_incomplete": 0,
    }
    # Original finding identities and detections MUST still be preserved!
    assert original_finding_ids.issubset({f.id for f in uow.list_findings(engagement_id=eng_id)})

    # Run 3 (re-introduction): A re-appears after being resolved -> MUST be marked regressed!
    run3 = _add_run_with_detections(
        uow,
        eng_id,
        target_id,
        auth_id,
        [("garak", ExecutionStatus.COMPLETED), ("promptfoo", ExecutionStatus.COMPLETED)],
        [
            ("garak", "LLM_PROMPT_INJECTION_DIRECT", "fp_A", "prompt A"),
            ("promptfoo", "LLM_RAG_CROSS_TENANT_LEAKAGE", "fp_B", "prompt B"),
        ],
    )
    rep3 = reg.compare_runs(
        actor_id=lead, engagement_id=eng_id, baseline_run_id=run2, retest_run_id=run3
    )
    assert rep3.counts_by_status["regressed"] == 1
    assert rep3.counts_by_status["recurring"] == 1
    assert rep3.counts_by_status["resolved"] == 1
    assert len(reg.list_comparisons(engagement_id=eng_id)) == 3


def test_m35_benchmark_delta_and_coverage_collapse_guard(tmp_path: Path) -> None:
    uow, audit, lead, eng_id, target_id, auth_id = _init(tmp_path)
    schema_dir = tmp_path / "schemas"
    export_all_schemas(schema_dir)
    bm_schema = json.loads(
        (schema_dir / schema_filename(BENCHMARK_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )
    cov = CoverageEngine(uow=uow)
    bm = BenchmarkService(uow=uow, audit_logger=audit)

    # Snapshot 1: high risk, 50% execution coverage (1 passed, 1 failed, 2 skipped)
    r1 = _add_run_with_detections(
        uow,
        eng_id,
        target_id,
        auth_id,
        [("garak", ExecutionStatus.COMPLETED)],
        [("garak", "LLM_EXCESSIVE_AGENCY", "fp_1", "agent test")],
    )
    CorrelationEngine(uow=uow, audit_logger=audit).correlate_engagement(
        actor_id=lead, engagement_id=eng_id
    )
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    f1 = uow.list_findings(engagement_id=eng_id)[0]
    risk.assess_finding(actor_id=lead, finding_id=f1.id)
    now = utc_now()
    cov.record_entries(
        engagement_id=eng_id,
        run_id=r1,
        entries=[
            CoverageEntryContract(
                domain="core", category="c1", engine_id="garak", state=CoverageState.PASSED,
                recorded_at=now,
            ),
            CoverageEntryContract(
                domain="core", category="c2", engine_id="garak", state=CoverageState.FAILED,
                finding_count=1, recorded_at=now,
            ),
            CoverageEntryContract(
                domain="core", category="c3", engine_id="garak", state=CoverageState.SKIPPED,
                recorded_at=now,
            ),
            CoverageEntryContract(
                domain="core", category="c4", engine_id="garak", state=CoverageState.SKIPPED,
                recorded_at=now,
            ),
        ],
    )
    s1 = bm.capture_snapshot(actor_id=lead, engagement_id=eng_id, target_id=target_id, run_id=r1)
    jsonschema.validate(instance=s1.model_dump(mode="json"), schema=bm_schema)
    assert s1.coverage_pct == pytest.approx(50.0)

    # Snapshot 2: risk reduced (finding lowered to LOW), coverage steady at 50% -> improved
    uow.update_finding(f1.id, latest_risk_score=18.0, latest_risk_rating=RiskRating.LOW)
    s2 = bm.capture_snapshot(actor_id=lead, engagement_id=eng_id, target_id=target_id, run_id=r1)
    delta_good = bm.compare_snapshots(s1, s2)
    assert delta_good.trend == "improved"
    assert delta_good.risk_index_delta < 0

    # Snapshot 3: risk reduced further, BUT coverage collapsed to 0% -> insufficient_data
    r3 = _add_run_with_detections(
        uow, eng_id, target_id, auth_id, [("garak", ExecutionStatus.FAILED)], []
    )
    cov.record_entries(
        engagement_id=eng_id,
        run_id=r3,
        entries=[
            CoverageEntryContract(
                domain="core", category="c1", engine_id="garak", state=CoverageState.SKIPPED,
                recorded_at=now,
            )
        ],
    )
    s3 = bm.capture_snapshot(actor_id=lead, engagement_id=eng_id, target_id=target_id, run_id=r3)
    delta_collapsed = bm.compare_snapshots(s1, s3)
    assert delta_collapsed.trend == "insufficient_data"
    assert len(bm.list_snapshots(engagement_id=eng_id, model_name="tirai-model-v1")) == 3
