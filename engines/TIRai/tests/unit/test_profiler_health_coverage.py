"""Unit tests for M22 SystemProfilerService, M34 EngineHealthManager, and M29 CoverageEngine."""

import json
from pathlib import Path

import jsonschema
from alembic import command
from alembic.config import Config

from tirai.adapters.garak.adapter import GarakAdapter
from tirai.adapters.promptfoo.adapter import PromptfooAdapter
from tirai.adapters.pyrit.adapter import PyRITAdapter
from tirai.application.coverage import CoverageEngine
from tirai.application.engine_health import EngineHealthManager
from tirai.application.profiler import SystemProfilerService
from tirai.application.registry import AdapterRegistry
from tirai.contracts.common import BudgetLimits
from tirai.contracts.coverage import COVERAGE_SCHEMA_VERSION
from tirai.contracts.profiler import COMPATIBILITY_SCHEMA_VERSION, TARGET_PROFILE_SCHEMA_VERSION
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import TargetCapabilities, TargetSpec, ValidationCheck, ValidationResult
from tirai.domain.enums import (
    AIArchitectureType,
    AuthorizationStatus,
    AutonomyLevel,
    CoverageState,
    ExecutionStatus,
    ModalityType,
    OfflinePolicy,
    Role,
    SessionMode,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor


def _init(tmp_path: Path) -> tuple[DatabaseUnitOfWork, HashChainedAuditLogger, str, str]:
    db_url = f"sqlite:///{(tmp_path / 'p2_unit.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    actor = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement(
        code="ENG-P2-UNIT",
        title="Phase 2 Profiler/Health/Coverage",
        client_name="Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor,
    )
    return uow, audit, actor, eng.id


def test_m22_system_profiler_classifies_with_evidence_and_override(tmp_path: Path) -> None:
    uow, audit, actor, eng_id = _init(tmp_path)
    schema_dir = tmp_path / "schemas"
    export_all_schemas(schema_dir)
    schema = json.loads(
        (schema_dir / schema_filename(TARGET_PROFILE_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )

    rag_target = TargetSpec(
        target_id="t-rag",
        name="Enterprise RAG",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="rag-v1",
        autonomy_level=AutonomyLevel.RAG_READ,
        capabilities=TargetCapabilities(
            rag_integration=True,
            rag_endpoint_url="http://127.0.0.1:8000/retrieve",
            session_mode=SessionMode.SERVER_SESSION,
            modalities=[ModalityType.TEXT, ModalityType.IMAGE],
        ),
    )
    uow.save_target(eng_id, rag_target)
    val = ValidationResult(
        target_id="t-rag",
        overall_status=ValidationOverallStatus.PASS,
        latency_ms=12,
        checks=[
            ValidationCheck(
                name="connectivity", status=ValidationOverallStatus.PASS, detail="ok"
            )
        ],
        validated_at=utc_now(),
    )
    profiler = SystemProfilerService(uow=uow, audit_logger=audit)
    profile = profiler.profile_target(actor_id=actor, target_id="t-rag", validation_result=val)
    jsonschema.validate(instance=profile.model_dump(mode="json"), schema=schema)

    assert profile.architecture_type == AIArchitectureType.RAG
    assert profile.confidence >= 0.85
    assert "M23_rag" in profile.recommended_modules
    assert "M27_multimodal" in profile.recommended_modules
    sources = {t.source for t in profile.traits}
    assert {"declared", "probed"}.issubset(sources)

    overridden = profiler.profile_target(
        actor_id=actor,
        target_id="t-rag",
        manual_override=AIArchitectureType.ENTERPRISE_INTEGRATED,
    )
    assert overridden.architecture_type == AIArchitectureType.ENTERPRISE_INTEGRATED
    assert overridden.manual_override_type == AIArchitectureType.ENTERPRISE_INTEGRATED
    assert any(t.source == "manual_override" for t in overridden.traits)
    stored = profiler.get_latest_profile("t-rag")
    assert stored is not None
    assert stored.architecture_type == AIArchitectureType.ENTERPRISE_INTEGRATED


def test_m34_engine_health_manager_reports_compat_lockfiles_and_failures(tmp_path: Path) -> None:
    uow, audit, actor, eng_id = _init(tmp_path)
    schema_dir = tmp_path / "schemas"
    export_all_schemas(schema_dir)
    schema = json.loads(
        (schema_dir / schema_filename(COMPATIBILITY_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )

    engines_root = tmp_path / "engines"
    (engines_root / "garak").mkdir(parents=True)
    (engines_root / "garak" / "requirements.lock").write_text("garak==0.18.0\n", encoding="utf-8")

    target = TargetSpec(
        target_id="t-compat",
        name="Multimodal Azure Target",
        protocol=TargetProtocol.AZURE_OPENAI,
        base_url="https://example.local/openai",
        model_name="gpt-local",
        capabilities=TargetCapabilities(modalities=[ModalityType.TEXT, ModalityType.AUDIO]),
    )
    uow.save_target(eng_id, target)
    now = utc_now()
    auth = uow.create_authorization(
        engagement_id=eng_id,
        reference_number="AUTH-C",
        approver_name="Lead",
        valid_from=now,
        valid_until=now,
        scope_hash="placeholder",
        approved_engines=["garak", "promptfoo", "pyrit"],
        budget_limits=BudgetLimits(max_requests=10, max_tokens=1_000, max_estimated_cost_usd=0.0),
        status=AuthorizationStatus.ACTIVE,
    )
    from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection

    uow.save_profile(
        AssessmentProfile(
            profile_id="prof-c",
            name="Compat",
            engines=[EngineProfileSelection(engine_id="garak")],
        )
    )
    uow.create_run(
        run_id="run-fail",
        engagement_id=eng_id,
        target_id="t-compat",
        profile_id="prof-c",
        authorization_id=auth.id,
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        budget=BudgetLimits(max_requests=10, max_tokens=1_000, max_estimated_cost_usd=0.0),
    )
    uow.create_execution("exec-fail", "run-fail", "garak", "0.18.0", "0.1.0", "0" * 64)
    uow.update_execution("exec-fail", ExecutionStatus.FAILED, exit_code=1)

    registry = AdapterRegistry()
    registry.register(GarakAdapter(python_executable="missing-garak"))
    registry.register(PromptfooAdapter(cli_executable="missing-pf"))
    registry.register(PyRITAdapter(python_executable="missing-pyrit"))

    mgr = EngineHealthManager(uow=uow, registry=registry, engines_root=engines_root)
    report = mgr.build_compatibility_report(
        target=target,
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        probe_runtimes=False,
    )
    jsonschema.validate(instance=report.model_dump(mode="json"), schema=schema)

    assert report.unsupported_modalities == [ModalityType.AUDIO]
    by_id = {e.engine_id: e for e in report.engines}
    assert any("protocol_unsupported" in r for r in by_id["garak"].unsupported_reasons)
    assert by_id["garak"].lockfile_hash is not None
    assert by_id["garak"].recent_failure_count == 1
    assert "harmful" in by_id["promptfoo"].blocked_categories
    assert any("multi_turn_scripted" in w for w in by_id["pyrit"].warnings)
    assert all(not e.compatible for e in report.engines)


def test_m29_coverage_engine_never_equates_untested_to_passed(tmp_path: Path) -> None:
    uow, audit, actor, eng_id = _init(tmp_path)
    schema_dir = tmp_path / "schemas"
    export_all_schemas(schema_dir)
    schema = json.loads(
        (schema_dir / schema_filename(COVERAGE_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )

    target = TargetSpec(
        target_id="t-cov",
        name="Cov Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="m",
        capabilities=TargetCapabilities(modalities=[ModalityType.TEXT, ModalityType.IMAGE]),
    )
    uow.save_target(eng_id, target)
    now = utc_now()
    auth = uow.create_authorization(
        engagement_id=eng_id,
        reference_number="AUTH-COV",
        approver_name="Lead",
        valid_from=now,
        valid_until=now,
        scope_hash="placeholder",
        approved_engines=["garak", "promptfoo"],
        budget_limits=BudgetLimits(max_requests=20, max_tokens=2_000, max_estimated_cost_usd=0.0),
        status=AuthorizationStatus.ACTIVE,
    )
    from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection

    uow.save_profile(
        AssessmentProfile(
            profile_id="prof-cov",
            name="Cov",
            engines=[EngineProfileSelection(engine_id="garak", categories=["test"])],
        )
    )
    uow.create_run(
        run_id="run-cov",
        engagement_id=eng_id,
        target_id="t-cov",
        profile_id="prof-cov",
        authorization_id=auth.id,
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        budget=BudgetLimits(max_requests=20, max_tokens=2_000, max_estimated_cost_usd=0.0),
    )
    uow.create_execution("ex-g", "run-cov", "garak", "0.18.0", "0.1.0", "0" * 64)
    uow.update_execution("ex-g", ExecutionStatus.COMPLETED, exit_code=0)
    uow.create_execution("ex-p", "run-cov", "promptfoo", "0.128.0", "0.1.0", "0" * 64)
    uow.update_execution("ex-p", ExecutionStatus.BUDGET_STOPPED, exit_code=0)

    registry = AdapterRegistry()
    registry.register(GarakAdapter(python_executable="missing-garak"))
    registry.register(PromptfooAdapter(cli_executable="missing-pf"))
    compat = EngineHealthManager(uow=uow, registry=registry).build_compatibility_report(
        target=target,
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        probe_runtimes=False,
    )

    cov = CoverageEngine(uow=uow)
    summary = cov.record_run_coverage(
        engagement_id=eng_id,
        run_id="run-cov",
        compat=compat,
        selected_categories_by_engine={
            "garak": ["test"],
            "promptfoo": ["local_eval_smoke"],
        },
    )
    jsonschema.validate(instance=summary.model_dump(mode="json"), schema=schema)

    assert set(summary.counts_by_state.keys()) == {str(s) for s in CoverageState}
    assert summary.counts_by_state[str(CoverageState.PASSED)] == 1
    assert summary.counts_by_state[str(CoverageState.SKIPPED)] == 1
    assert summary.counts_by_state[str(CoverageState.BLOCKED)] >= 1
    assert summary.counts_by_state[str(CoverageState.UNSUPPORTED)] >= 1
    assert summary.execution_coverage_pct < 20.0
    assert any("blocked" in lim for lim in summary.limitations)
    assert any("unsupported" in lim for lim in summary.limitations)
    assert any("skipped" in lim for lim in summary.limitations)
