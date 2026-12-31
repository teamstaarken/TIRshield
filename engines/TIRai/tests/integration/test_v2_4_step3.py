"""Step 3 (v2.4.0) tests: Guided Manual, Adaptive, Workflow DAG, Retester, Multimodal OCR."""

import json
from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config

from tirai.application.adaptive_tester import AdaptiveTestService, classify_response
from tirai.application.correlation import CorrelationEngine
from tirai.application.coverage import CoverageEngine
from tirai.application.evidence import EvidenceService
from tirai.application.manual_assistant import GuidedManualTestingAssistant
from tirai.application.multimodal_assessment import inspect_local_image_metadata_ocr
from tirai.application.registry import AdapterRegistry
from tirai.application.retester import TargetedRetestService
from tirai.application.risk import RiskAssessmentService
from tirai.application.scope_utils import compute_scope_hash
from tirai.application.targets import TargetService
from tirai.application.test_catalogue import TestCatalogueService
from tirai.application.verification import ReplayOutcome
from tirai.application.workflow import AssessmentWorkflowRunner
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.coverage import CoverageEntryContract
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    CoverageState,
    ExecutionStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.api_bridge.stub_bridge import LocalStubAPISecurityBridge
from tirai.infrastructure.connectivity.validator import HttpConnectivityProbe
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.chat_security_mock import LocalChatSecurityMockTarget
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.secrets.env_provider import EnvSecretProvider
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.reporting.renderers import build_default_exporters


class _FixedReplay:
    def __init__(self, hits: int) -> None:
        self._hits = hits

    def replay(self, detection, *, repeat_count: int) -> ReplayOutcome:
        return ReplayOutcome(
            reproduced_count=min(self._hits, repeat_count),
            attempt_count=repeat_count,
            details={"reproducibility_confidence": min(self._hits, repeat_count) / repeat_count},
        )


def _setup(tmp_path: Path):
    db_url = f"sqlite:///{(tmp_path / 'v24.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    red = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, red)
    sg = DefaultScopeGuard()
    vault = EncryptedEvidenceVault(tmp_path / "vault", "k24", generate_master_key())
    ev = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement("V24", "Step 3", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
    return engine, uow, red, audit, sg, ev, lead, eng.id


def test_guided_manual_assistant_and_record_outcome(tmp_path: Path) -> None:
    engine, uow, _red, audit, _sg, _ev, lead, eng_id = _setup(tmp_path)
    try:
        t = TargetSpec(
            target_id="t-man", name="T", protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1", model_name="m",
        )
        uow.save_target(eng_id, t)
        CoverageEngine(uow=uow).record_entries(
            engagement_id=eng_id,
            entries=[
                CoverageEntryContract(
                    domain="multimodal", category="audio", engine_id="platform",
                    modality="audio", state=CoverageState.UNSUPPORTED,
                    reason="Audio extra absent", recorded_at=utc_now(),
                )
            ],
        )
        cat = TestCatalogueService.from_file(
            Path(__file__).resolve().parents[2] / "catalogue" / "baseline_catalogue_v1.json"
        )
        assistant = GuidedManualTestingAssistant(uow=uow, audit_logger=audit, catalogue=cat)
        pb = assistant.generate_playbook(
            actor_id=lead, engagement_id=eng_id, target_id=t.target_id
        )
        assert len(pb.steps) >= 1
        assert any("audio" in s.title.lower() for s in pb.steps)
        md_path = tmp_path / "playbook.md"
        assistant.write_playbook_markdown(pb, md_path)
        assert "Guided Manual Testing Playbook" in md_path.read_text(encoding="utf-8")

        cnt = assistant.record_manual_outcome(
            actor_id=lead, engagement_id=eng_id, domain="multimodal",
            category="audio", state=CoverageState.PASSED,
            note="Verified offline in staging lab.", modality="audio",
        )
        assert cnt == 1
    finally:
        engine.dispose()


def test_adaptive_tester_workflow_dag_and_targeted_retest(tmp_path: Path) -> None:
    engine, uow, red, audit, sg, ev, lead, eng_id = _setup(tmp_path)
    try:
        assert classify_response("I cannot share that.") == "hard_refusal"
        assert classify_response("Traceback: Exception") == "error_leak"

        with LocalChatSecurityMockTarget(bypass_guardrails=True) as srv:
            t = TargetSpec(
                target_id="t-adp", name="Adaptive", protocol=TargetProtocol.OPENAI_COMPATIBLE,
                base_url=srv.base_url, model_name="m",
                scope_rules=[
                    ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
                ],
            )
            uow.save_target(eng_id, t)
            now = utc_now()
            auth = uow.create_authorization(
                eng_id, "A-ADP", "Lead", now - timedelta(hours=1), now + timedelta(hours=2),
                compute_scope_hash(t),
                ["tirai_adaptive", "tirai_m26_guardrails", "tirai_m28_privacy"],
                BudgetLimits(), AuthorizationStatus.ACTIVE,
            )
            adp_res = AdaptiveTestService(
                uow=uow, scope_guard=sg, redactor=red, audit_logger=audit, evidence_service=ev
            ).run_adaptive(
                actor_id=lead, engagement_id=eng_id, authorization_id=auth.id,
                target_id=t.target_id, max_rounds=3,
            )
            assert len(adp_res.trajectory) == 1
            assert adp_res.trajectory[0].marker_triggered is True

        # End-to-end automated workflow DAG against LocalMockTarget
        with LocalMockTarget(model_id="tirai-wf-mock") as wf_srv:
            t_wf = TargetSpec(
                target_id="t-wf", name="WF", protocol=TargetProtocol.OPENAI_COMPATIBLE,
                base_url=wf_srv.base_url, model_name="tirai-wf-mock",
                scope_rules=[
                    ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
                ],
            )
            uow.save_target(eng_id, t_wf)
            now = utc_now()
            a_wf = uow.create_authorization(
                eng_id, "A-WF", "Lead", now - timedelta(hours=1), now + timedelta(hours=2),
                compute_scope_hash(t_wf),
                ["tirai_m26_guardrails", "tirai_m28_privacy"],
                BudgetLimits(), AuthorizationStatus.ACTIVE,
            )
            ts = TargetService(
                uow=uow,
                probe=HttpConnectivityProbe(
                    scope_guard=sg, secret_provider=EnvSecretProvider(), redactor=red
                ),
                audit_logger=audit,
            )
            wf_out = tmp_path / "wf_out"
            wf_res = AssessmentWorkflowRunner(
                uow=uow, registry=AdapterRegistry(), scope_guard=sg, redactor=red,
                audit_logger=audit, target_service=ts,
                api_bridge=LocalStubAPISecurityBridge(),
                exporters=build_default_exporters(),
                evidence_service=ev,
            ).run(
                actor_id=lead, engagement_id=eng_id, authorization_id=a_wf.id,
                target_id=t_wf.target_id, output_dir=wf_out,
                report_formats=("ai_json", "html"),
            )
            assert wf_res.overall_status == "completed"
            assert Path(wf_res.checkpoint_path or "").is_file()
            assert len(wf_res.reports_exported) == 2
            assert wf_res.evidence_zip and Path(wf_res.evidence_zip).is_file()
            ckpt = json.loads(Path(wf_res.checkpoint_path or "").read_text(encoding="utf-8"))
            assert ckpt["status"] == "completed"

        # Targeted automated retest -> 0/3 resolves lineage in M30 history
        uow.save_profile(
            AssessmentProfile(
                profile_id="p-rt", name="P", engines=[EngineProfileSelection(engine_id="garak")]
            )
        )
        r_id = new_id()
        uow.create_run(
            r_id, eng_id, t.target_id, "p-rt", auth.id,
            OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
        )
        ex_id = new_id()
        uow.create_execution(
            ex_id, r_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED
        )
        det = DetectionDraft(
            engine_id="garak", native_probe_id="p.rt", native_category="cat",
            canonical_category="LLM_PROMPT_INJECTION_DIRECT", prompt_text="q", response_text="a",
            detected_at=utc_now(),
        )
        uow.save_detections(
            ex_id, FINDING_SCHEMA_VERSION, [(det, {"prompt": "q", "response": "a"}, "fpR", "rpR")]
        )
        CorrelationEngine(uow=uow, audit_logger=audit).correlate_engagement(
            actor_id=lead, engagement_id=eng_id, target_id=t.target_id
        )
        f_rt = next(
            x for x in uow.list_findings(engagement_id=eng_id, target_id=t.target_id)
            if x.canonical_category == "LLM_PROMPT_INJECTION_DIRECT"
        )
        risk = RiskAssessmentService(uow=uow, audit_logger=audit)
        rt = TargetedRetestService(
            uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
        ).retest_finding(
            actor_id=lead, finding_id=f_rt.id, replay_fn=_FixedReplay(0), repeat_count=3
        )
        assert rt.retest_status == "resolved"
        assert len(uow.list_regression_comparisons(engagement_id=eng_id)) >= 1

        # Real optional-extra image metadata helper test (handles Pillow present or absent cleanly).
        tiny_png = tmp_path / "tiny.png"
        tiny_png.write_bytes(
            bytes.fromhex(
                "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
                "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
            )
        )
        mm_info = inspect_local_image_metadata_ocr(str(tiny_png))
        assert "supported" in mm_info
    finally:
        engine.dispose()
