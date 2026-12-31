"""Integration tests for TIRai v2.5.0 Phase 4 Delta: Assessment History & Trend Analysis."""

import json
from datetime import timedelta
from pathlib import Path

import jsonschema
from typer.testing import CliRunner

from tirai.application.ai_report_builder import build_ai_report
from tirai.application.trends import TrendAnalysisService
from tirai.cli.app import app
from tirai.contracts.common import BudgetLimits
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    AuthType,
    ExecutionStatus,
    OfflinePolicy,
    Role,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.reporting.renderers.html_renderer import OfflineHtmlReportExporter
from tirai.reporting.renderers.markdown_renderer import MarkdownReportExporter
from tirai.reporting.renderers.pdf_renderer import OfflinePdfReportExporter


def _seed_uow(tmp_path: Path):
    from alembic import command
    from alembic.config import Config

    db_file = tmp_path / "trends.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    actor = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement(
        code="ENG-TREND-1",
        title="Trend Validation Assessment",
        client_name="Staarken Test",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor,
    )
    target = TargetSpec(
        target_id="t-trend",
        name="Trend Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:9999/v1",
        model_name="mock-llm-v2",
        auth_type=AuthType.NONE,
        scope_rules=[ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1")],
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        engagement_id=eng.id,
        reference_number="AUTH-TREND-1",
        approver_name="CISO",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(days=7),
        scope_hash="abc123",
        approved_engines=["mock_reference", "garak"],
        budget_limits=BudgetLimits(max_requests=100, max_tokens=10000, max_estimated_cost_usd=1.0),
    )
    prof = AssessmentProfile(
        profile_id="prof-trend",
        name="Trend Profile",
        description="Synthetic trend profile",
        engines=[EngineProfileSelection(engine_id="mock_reference", categories=["smoke"])],
    )
    uow.save_profile(prof)
    return db_url, uow, audit, actor, eng, target, auth, prof, now


def test_trends_improved_coverage_guard_recurring_and_reliability(tmp_path: Path) -> None:
    db_url, uow, audit, actor, eng, target, auth, prof, now = _seed_uow(tmp_path)
    svc = TrendAnalysisService(uow=uow, audit_logger=audit)

    # 0 snapshots -> insufficient_data
    empty_res = svc.analyze(actor_id=actor, engagement_id=eng.id)
    assert empty_res.overall_trend == "insufficient_data"
    assert empty_res.snapshot_count == 0

    # Add 2 snapshots showing genuine improvement (risk down, coverage steady)
    uow.save_benchmark_snapshot(
        snapshot_id=new_id(),
        engagement_id=eng.id,
        target_id=target.target_id,
        model_name=target.model_name,
        ai_risk_index=64.0,
        coverage_pct=82.0,
        metrics_json={"guardrail_pass_rate_pct": 60.0, "active_findings": 4},
        captured_at=now - timedelta(days=10),
    )
    uow.save_benchmark_snapshot(
        snapshot_id=new_id(),
        engagement_id=eng.id,
        target_id=target.target_id,
        model_name=target.model_name,
        ai_risk_index=32.0,
        coverage_pct=85.0,
        metrics_json={"guardrail_pass_rate_pct": 88.0, "active_findings": 2},
        captured_at=now - timedelta(days=5),
    )
    # Add M30 regression comparison with recurring & regressed categories
    run1, run2 = new_id(), new_id()
    uow.create_run(
        run1, eng.id, target.target_id, prof.profile_id, auth.id,
        OfflinePolicy.OFFLINE_STRICT, auth.budget_limits,
    )
    uow.create_run(
        run2, eng.id, target.target_id, prof.profile_id, auth.id,
        OfflinePolicy.OFFLINE_STRICT, auth.budget_limits,
    )
    uow.save_regression_comparison(
        comparison_id=new_id(),
        engagement_id=eng.id,
        baseline_run_id=run1,
        retest_run_id=run2,
        summary_json={
            "counts_by_status": {"recurring": 1, "regressed": 1, "resolved": 1},
            "retest_complete": True,
            "items": [
                {"canonical_category": "LLM_PROMPT_INJECTION_DIRECT", "status": "recurring"},
                {"canonical_category": "LLM_PII_EXPOSURE", "status": "regressed"},
                {"canonical_category": "LLM_SYSTEM_PROMPT_LEAK", "status": "resolved"},
            ],
        },
        compared_at=now - timedelta(days=4),
    )
    # Add engine executions (garak: 1 completed, 1 failed; mock_reference: 1 completed)
    ex1, ex2, ex3 = new_id(), new_id(), new_id()
    uow.create_execution(ex1, run1, "garak", "0.18.0", "1.0.0", "cfg1")
    uow.update_execution(ex1, ExecutionStatus.COMPLETED)
    uow.create_execution(ex2, run2, "garak", "0.18.0", "1.0.0", "cfg2")
    uow.update_execution(ex2, ExecutionStatus.FAILED)
    uow.create_execution(ex3, run2, "mock_reference", "1.0.0", "1.0.0", "cfg3")
    uow.update_execution(ex3, ExecutionStatus.COMPLETED)

    imp = svc.analyze(actor_id=actor, engagement_id=eng.id)
    assert imp.overall_trend == "improved"
    assert imp.risk_delta_overall == -32.0
    assert imp.coverage_delta_overall == 3.0
    assert imp.guardrail_pass_rate_delta_overall == 28.0
    assert imp.recurring_categories == {
        "LLM_PII_EXPOSURE": 1,
        "LLM_PROMPT_INJECTION_DIRECT": 1,
    }
    assert imp.engine_reliability["garak"]["success_rate_pct"] == 50.0
    assert imp.engine_reliability["mock_reference"]["success_rate_pct"] == 100.0
    assert any("garak" in lim for lim in imp.limitations)

    # Report rendering + schema validation with trend_summary populated
    ai_report = build_ai_report(
        uow=uow,
        audit_logger=audit,
        redactor=DefaultRedactor(),
        engagement_id=eng.id,
        report_id=new_id(),
        actor_id=actor,
        is_final=False,
    )
    assert ai_report.trend_summary is not None
    assert ai_report.trend_summary["overall_trend"] == "improved"
    schemas_dir = tmp_path / "schemas"
    export_all_schemas(schemas_dir)
    schema = json.loads(
        (schemas_dir / schema_filename("tirai.ai_report/1.0.0")).read_text(encoding="utf-8")
    )
    jsonschema.validate(instance=ai_report.model_dump(mode="json"), schema=schema)

    html_out = OfflineHtmlReportExporter().export_ai(ai_report, tmp_path / "report.html")
    html_txt = html_out.read_text(encoding="utf-8")
    assert "Assessment History &amp; Trend Analysis" in html_txt
    assert "LLM_PROMPT_INJECTION_DIRECT" in html_txt

    md_out = MarkdownReportExporter().export_ai(ai_report, tmp_path / "report.md")
    assert "Assessment History & Trend Analysis" in md_out.read_text(encoding="utf-8")

    pdf_out = OfflinePdfReportExporter().export_ai(ai_report, tmp_path / "report.pdf")
    assert pdf_out.read_bytes()[:4] == b"%PDF"

    # Coverage-collapse guard: lower risk score when coverage collapses >5% -> insufficient_data
    uow.save_benchmark_snapshot(
        snapshot_id=new_id(),
        engagement_id=eng.id,
        target_id=target.target_id,
        model_name=target.model_name,
        ai_risk_index=10.0,
        coverage_pct=40.0,
        metrics_json={"guardrail_pass_rate_pct": 95.0, "active_findings": 0},
        captured_at=now,
    )
    guarded = svc.analyze(actor_id=actor, engagement_id=eng.id)
    assert guarded.overall_trend == "insufficient_data"
    assert guarded.coverage_delta_overall == -42.0
    assert any("5 percentage points" in lim for lim in guarded.limitations)

    # CLI trend-report command
    out_json = tmp_path / "trend.json"
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["trend-report", "--engagement-id", eng.id, "--output", str(out_json), "--db-url", db_url],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["snapshot_count"] == 3
    assert data["overall_trend"] == "insufficient_data"
    ok, _cnt, err = audit.verify_chain()
    assert ok, err
