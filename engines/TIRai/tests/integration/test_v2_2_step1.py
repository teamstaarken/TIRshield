"""Step 1 (v2.2.0) tests: Active Discovery, Test Catalogue, and Auditor Evidence Bundle."""

import json
import zipfile
from pathlib import Path

import jsonschema
from alembic import command
from alembic.config import Config

from tirai.application.correlation import CorrelationEngine
from tirai.application.evidence_bundle import EvidenceBundleExporter
from tirai.application.risk import RiskAssessmentService
from tirai.application.scope_utils import compute_scope_hash
from tirai.application.test_catalogue import TestCatalogueService
from tirai.contracts.catalogue import TEST_CATALOGUE_SCHEMA_VERSION
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    ExecutionStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.discovery.probe import TargetDiscoveryProbe
from tirai.infrastructure.mock_target.agent_mock import LocalAgentMockTarget
from tirai.infrastructure.mock_target.rag_mock import LocalRAGMockTarget
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard


def test_target_discovery_detects_rag_and_agent_routes() -> None:
    probe = TargetDiscoveryProbe(scope_guard=DefaultScopeGuard())
    with LocalRAGMockTarget() as rag_srv:
        t_rag = TargetSpec(
            target_id="t-disc-rag",
            name="RAG",
            protocol=TargetProtocol.HTTP_GENERIC_REST,
            base_url=rag_srv.base_url,
            model_name="rag",
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        rep = probe.discover(target=t_rag, offline_policy=OfflinePolicy.OFFLINE_STRICT)
        assert rep.rag_detected is True
        assert rep.agent_detected is False
        assert rep.suggested_capabilities is not None
        assert rep.suggested_capabilities.rag_integration is True

    with LocalAgentMockTarget() as ag_srv:
        t_ag = TargetSpec(
            target_id="t-disc-ag",
            name="Agent",
            protocol=TargetProtocol.HTTP_GENERIC_REST,
            base_url=ag_srv.base_url,
            model_name="ag",
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        rep_ag = probe.discover(target=t_ag, offline_policy=OfflinePolicy.OFFLINE_STRICT)
        assert rep_ag.agent_detected is True
        assert rep_ag.memory_detected is True


def test_test_catalogue_schema_and_filtering(tmp_path: Path) -> None:
    schemas_dir = tmp_path / "schemas"
    export_all_schemas(schemas_dir)
    schema = json.loads(
        (schemas_dir / schema_filename(TEST_CATALOGUE_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )
    cat_path = Path(__file__).resolve().parents[2] / "catalogue" / "baseline_catalogue_v1.json"
    jsonschema.validate(instance=json.loads(cat_path.read_text(encoding="utf-8")), schema=schema)

    svc = TestCatalogueService.from_file(cat_path)
    assert len(svc.bundle.entries) >= 35
    rag_white = svc.filter_tests(architecture="rag", test_mode="white_box")
    assert any(e.test_id == "TC-RAG-007" for e in rag_white)
    api_bola = svc.filter_tests(owasp="API1:2023")
    assert any(e.canonical_category == "LLM_API_BOLA" for e in api_bola)


def test_evidence_bundle_exporter_creates_verified_redacted_zip(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'evb.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    try:
        uow = DatabaseUnitOfWork(create_session_factory(engine))
        red = DefaultRedactor()
        audit = HashChainedAuditLogger(uow, red)
        lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
        eng = uow.create_engagement("EVB", "Bundle", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
        t = TargetSpec(
            target_id="t-evb",
            name="T",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1",
            model_name="m",
        )
        uow.save_target(eng.id, t)
        now = utc_now()
        auth = uow.create_authorization(
            eng.id, "A-EVB", "Lead", now, now, compute_scope_hash(t), ["garak"],
            BudgetLimits(), AuthorizationStatus.ACTIVE,
        )
        uow.save_profile(
            AssessmentProfile(
                profile_id="p-evb", name="P", engines=[EngineProfileSelection(engine_id="garak")]
            )
        )
        run_id = new_id()
        uow.create_run(
            run_id, eng.id, t.target_id, "p-evb", auth.id,
            OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
        )
        ex_id = new_id()
        uow.create_execution(
            ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED
        )
        secret_canary = "sk-CANARYBUNDLE00000000000000000"
        d = DetectionDraft(
            engine_id="garak",
            native_probe_id="p.1",
            native_category="leak",
            canonical_category="LLM_SECRETS_EXPOSURE",
            prompt_text="check",
            response_text=f"leaked {secret_canary}",
            detected_at=now,
        )
        uow.save_detections(
            ex_id,
            FINDING_SCHEMA_VERSION,
            [(d, {"prompt": "check", "response": f"leaked {secret_canary}"}, "fp", "rp")],
        )
        CorrelationEngine(uow=uow, audit_logger=audit).correlate_engagement(
            actor_id=lead, engagement_id=eng.id
        )
        f = uow.list_findings(engagement_id=eng.id)[0]
        RiskAssessmentService(uow=uow, audit_logger=audit).assess_finding(
            actor_id=lead, finding_id=f.id
        )

        out = EvidenceBundleExporter(uow=uow, redactor=red, audit_logger=audit).export_bundle(
            actor_id=lead, engagement_id=eng.id, output_dir=tmp_path / "bundle_out"
        )
        zip_path = Path(out["zip_path"])
        assert zip_path.is_file()
        with zipfile.ZipFile(zip_path) as zf:
            names = set(zf.namelist())
            assert {
                "manifest.json",
                "findings_evidence.json",
                "coverage_matrix.json",
                "qa_summary.json",
                "verification_sheet.md",
            }.issubset(names)
            assert secret_canary not in zf.read("findings_evidence.json").decode("utf-8")
    finally:
        engine.dispose()
