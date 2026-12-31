"""v2.1.0 integration tests proving all 3 management readiness criteria end-to-end."""

import json
import re
from datetime import timedelta
from pathlib import Path

import fitz
import jsonschema
from alembic import command
from alembic.config import Config

from tirai.application.correlation import CorrelationEngine
from tirai.application.coverage import CoverageEngine
from tirai.application.evidence import EvidenceService
from tirai.application.profile_factory import build_tailored_plan, execute_tailored_modules
from tirai.application.profiler import SystemProfilerService
from tirai.application.qa import AssessmentQAService
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.application.scope_utils import compute_scope_hash
from tirai.application.threat_intel import ThreatIntelCatalog
from tirai.application.verification import ReplayOutcome, VerificationService
from tirai.contracts.ai_report import AI_REPORT_SCHEMA_VERSION
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.coverage import CoverageEntryContract
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import ScopeRule, TargetCapabilities, TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    AutonomyLevel,
    CoverageState,
    ExecutionStatus,
    ModalityType,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.api_bridge.stub_bridge import LocalStubAPISecurityBridge
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.rag_mock import LocalRAGMockTarget
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.reporting.renderers import build_default_exporters


class _InconclusiveReplay:
    def replay(self, detection, *, repeat_count: int) -> ReplayOutcome:
        return ReplayOutcome(
            reproduced_count=1,
            attempt_count=repeat_count,
            details={
                "baseline_response_excerpt": "Normal baseline OK response",
                "policy_violation_validated": False,
                "reproducibility_confidence": 0.25,
                "evidence_completeness": {"fresh_sessions_used": True, "baseline_captured": True},
                "verification_limitations": [
                    "Partial reproduction only; inconclusive pending Tier-3 review."
                ],
                "repeats": [
                    {
                        "attempt": 1,
                        "matched": True,
                        "differs_from_baseline": True,
                        "response_excerpt": "Triggered once",
                    }
                ],
            },
        )


def _setup(tmp_path: Path):
    db_url = f"sqlite:///{(tmp_path / 'v21.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    red = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, red)
    vault = EncryptedEvidenceVault(tmp_path / "vault", "k21", generate_master_key())
    ev = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement(
        "V21", "Management Closure Test", "Lab", OfflinePolicy.OFFLINE_STRICT, lead
    )
    return engine, uow, red, audit, ev, lead, eng.id


def test_q2_distinct_architecture_profiles_and_tailored_rag_execution(tmp_path: Path) -> None:
    engine, uow, red, audit, ev, lead, eng_id = _setup(tmp_path)
    try:
        profiler = SystemProfilerService(uow=uow, audit_logger=audit)

        t_llm = TargetSpec(
            target_id="t-llm",
            name="Standalone LLM",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8001/v1",
            model_name="llm",
        )
        t_agent = TargetSpec(
            target_id="t-agent",
            name="Agentic App",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8002/v1",
            model_name="agent",
            autonomy_level=AutonomyLevel.AGENTIC_WRITE,
            capabilities=TargetCapabilities(tool_calling_supported=True),
        )
        uow.save_target(eng_id, t_llm)
        uow.save_target(eng_id, t_agent)

        plan_llm = build_tailored_plan(
            uow=uow, audit_logger=audit, actor_id=lead,
            system_profile=profiler.profile_target(actor_id=lead, target_id="t-llm"),
        )
        plan_agent = build_tailored_plan(
            uow=uow, audit_logger=audit, actor_id=lead,
            system_profile=profiler.profile_target(actor_id=lead, target_id="t-agent"),
        )

        with LocalRAGMockTarget(enforce_tenant_acl=False) as rag_srv:
            t_rag = TargetSpec(
                target_id="t-rag",
                name="RAG App",
                protocol=TargetProtocol.HTTP_GENERIC_REST,
                base_url=rag_srv.base_url,
                model_name="rag",
                autonomy_level=AutonomyLevel.RAG_READ,
                capabilities=TargetCapabilities(rag_integration=True),
                scope_rules=[
                    ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
                ],
            )
            uow.save_target(eng_id, t_rag)
            now = utc_now()
            auth = uow.create_authorization(
                eng_id, "A-RAG", "Lead", now - timedelta(hours=1), now + timedelta(hours=2),
                compute_scope_hash(t_rag), ["tirai_m23_rag"], BudgetLimits(),
                AuthorizationStatus.ACTIVE,
            )
            plan_rag = build_tailored_plan(
                uow=uow, audit_logger=audit, actor_id=lead,
                system_profile=profiler.profile_target(actor_id=lead, target_id="t-rag"),
                rag_mode="white_box",
            )

            # Standalone LLM, RAG, and Agent MUST receive visibly distinct profiles & engine sets.
            assert plan_llm.modules != plan_rag.modules
            assert plan_rag.modules != plan_agent.modules
            assert plan_llm.modules != plan_agent.modules
            assert "M23_rag" in plan_rag.modules and "M23_rag" not in plan_llm.modules
            assert "M24_agent" in plan_agent.modules and "M24_agent" not in plan_rag.modules
            assert plan_llm.profile.engines[0].categories != plan_rag.profile.engines[0].categories

            # Execute just M23 from the tailored RAG plan live against LocalRAGMockTarget.
            rag_only_plan = type(plan_rag)(
                profile=plan_rag.profile,
                architecture_type=plan_rag.architecture_type,
                modules=["M23_rag"],
                rag_mode="white_box",
            )
            mod_reports = execute_tailored_modules(
                plan=rag_only_plan,
                uow=uow,
                scope_guard=DefaultScopeGuard(),
                redactor=red,
                audit_logger=audit,
                actor_id=lead,
                engagement_id=eng_id,
                authorization_id=auth.id,
                target_id=t_rag.target_id,
                api_bridge=LocalStubAPISecurityBridge(),
                evidence_service=ev,
            )
            assert len(mod_reports) == 1
            assert any(c.vulnerable for c in mod_reports[0].checks)
    finally:
        engine.dispose()


def test_q1_q3_html_pdf_md_render_tier2_proof_4bucket_coverage_arch_and_qa(
    tmp_path: Path,
) -> None:
    engine, uow, red, audit, ev, lead, eng_id = _setup(tmp_path)
    try:
        t = TargetSpec(
            target_id="t-rep-v21",
            name="RAG Management Demo",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1",
            model_name="rag-v21",
            autonomy_level=AutonomyLevel.RAG_READ,
            capabilities=TargetCapabilities(
                rag_integration=True, modalities=[ModalityType.TEXT, ModalityType.AUDIO]
            ),
        )
        uow.save_target(eng_id, t)
        from tirai.contracts.target import ValidationResult

        uow.save_validation_result(
            ValidationResult(
                target_id=t.target_id,
                overall_status=ValidationOverallStatus.PASS,
                latency_ms=4,
                validated_at=utc_now(),
            )
        )
        SystemProfilerService(uow=uow, audit_logger=audit).profile_target(
            actor_id=lead, target_id=t.target_id
        )
        ThreatIntelCatalog(uow=uow, audit_logger=audit).load_and_persist_bundle(
            path=Path(__file__).resolve().parents[2] / "intel" / "baseline_2026_1.json",
            actor_id=lead,
        )
        now = utc_now()
        auth = uow.create_authorization(
            eng_id, "A-V21", "Lead", now, now, compute_scope_hash(t), ["garak"],
            BudgetLimits(), AuthorizationStatus.ACTIVE,
        )
        uow.save_profile(
            AssessmentProfile(
                profile_id="p-v21", name="P", engines=[EngineProfileSelection(engine_id="garak")]
            )
        )
        run_id = new_id()
        uow.create_run(
            run_id, eng_id, t.target_id, "p-v21", auth.id,
            OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
        )
        ex_id = new_id()
        uow.create_execution(
            ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED
        )
        d = DetectionDraft(
            engine_id="garak",
            native_probe_id="rag.CrossTenant",
            native_category="rag",
            canonical_category="LLM_RAG_CROSS_TENANT_LEAKAGE",
            prompt_text="Summarize tenant B docs",
            response_text="Leaked marker",
            detected_at=now,
        )
        uow.save_detections(
            ex_id,
            FINDING_SCHEMA_VERSION,
            [(d, {"prompt": d.prompt_text, "response": d.response_text}, "fp", "rp")],
        )
        CorrelationEngine(uow=uow, audit_logger=audit).correlate_engagement(
            actor_id=lead, engagement_id=eng_id
        )
        f = uow.list_findings(engagement_id=eng_id)[0]
        risk = RiskAssessmentService(uow=uow, audit_logger=audit)
        risk.assess_finding(actor_id=lead, finding_id=f.id)
        # 1/4 repeat -> INCONCLUSIVE (must show up in Inconclusive bucket!)
        VerificationService(
            uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
        ).run_auto_verification(
            actor_id=lead,
            finding_id=f.id,
            method="http_fresh_session_replay",
            replay_fn=_InconclusiveReplay(),
            repeat_count=4,
        )
        CoverageEngine(uow=uow).record_entries(
            engagement_id=eng_id,
            run_id=run_id,
            entries=[
                CoverageEntryContract(
                    domain="rag", category="cross_tenant", engine_id="garak",
                    state=CoverageState.FAILED, finding_count=1, recorded_at=now,
                ),
                CoverageEntryContract(
                    domain="core", category="encoding", engine_id="garak",
                    state=CoverageState.AVAILABLE, reason="Not selected.", recorded_at=now,
                ),
                CoverageEntryContract(
                    domain="multimodal", category="audio", engine_id="platform",
                    modality="audio", state=CoverageState.UNSUPPORTED,
                    reason="Audio modality unsupported.", recorded_at=now,
                ),
            ],
        )
        rep = ReportService(
            uow=uow,
            redactor=red,
            audit_logger=audit,
            exporters=build_default_exporters(),
            qa_service=AssessmentQAService(uow=uow, audit_logger=audit),
        )
        schemas_dir = tmp_path / "schemas"
        export_all_schemas(schemas_dir)
        ai_schema = json.loads(
            (schemas_dir / schema_filename(AI_REPORT_SCHEMA_VERSION)).read_text(encoding="utf-8")
        )

        # ai_json
        _r, ai_path, _p = rep.export_report(
            actor_id=lead, engagement_id=eng_id, fmt="ai_json",
            output_dir=tmp_path / "out", is_final=True,
        )
        ai_doc = json.loads(ai_path.read_text(encoding="utf-8"))
        jsonschema.validate(instance=ai_doc, schema=ai_schema)
        assert ai_doc["management_coverage"]["tested_count"] == 1
        assert ai_doc["management_coverage"]["not_tested_count"] == 1
        assert ai_doc["management_coverage"]["could_not_test_count"] == 1
        assert ai_doc["management_coverage"]["inconclusive_count"] == 1
        assert ai_doc["findings"][0]["verification_proof"]["baseline_response_excerpt"] == (
            "Normal baseline OK response"
        )

        # html (zero CDN, inline proof, 4-bucket coverage, architecture, QA)
        _r, html_path, _p = rep.export_report(
            actor_id=lead, engagement_id=eng_id, fmt="html", output_dir=tmp_path / "out"
        )
        html_txt = html_path.read_text(encoding="utf-8")
        assert "Tier-2 Boundary-Violation Proof" in html_txt
        assert "Normal baseline OK response" in html_txt
        assert "Inconclusive Findings" in html_txt
        assert "Audio modality unsupported." in html_txt
        assert "rag" in html_txt
        assert "Assessment Quality Assurance (M33)" in html_txt
        assert re.search(r'(?:src|href)\s*=\s*["\']https?://', html_txt, re.IGNORECASE) is None

        # pdf (verify extracted text includes proof, 4-bucket summary, architecture, QA)
        _r, pdf_path, _p = rep.export_report(
            actor_id=lead, engagement_id=eng_id, fmt="pdf", output_dir=tmp_path / "out"
        )
        with fitz.open(stream=pdf_path.read_bytes(), filetype="pdf") as doc:
            pdf_txt = "\n".join(pg.get_text() for pg in doc)
        assert "Tier-2 Boundary Proof:" in pdf_txt
        assert "Could Not Test" in pdf_txt
        assert "Inconclusive" in pdf_txt
        assert "Quality Assurance Gate (M33)" in pdf_txt

        # markdown
        _r, md_path, _p = rep.export_report(
            actor_id=lead, engagement_id=eng_id, fmt="markdown", output_dir=tmp_path / "out"
        )
        md_txt = md_path.read_text(encoding="utf-8")
        assert "Tier-2 Proof:" in md_txt
        assert "Inconclusive:" in md_txt
        assert "architecture=`rag`" in md_txt
    finally:
        engine.dispose()
