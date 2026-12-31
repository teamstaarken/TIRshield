"""Offline E2E & contract tests for Phase 3 modules: M23 (RAG), M24 (Agent), M25 (AI API)."""

import json
from datetime import timedelta
from pathlib import Path

import jsonschema
import pytest
from alembic import command
from alembic.config import Config

from tirai.application.agent_assessment import AgentAssessmentService, SimulatedToolHarness
from tirai.application.api_security import AISecurityAPIService
from tirai.application.coverage import CoverageEngine
from tirai.application.evidence import EvidenceService
from tirai.application.rag_assessment import RAGAssessmentService
from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.assessments import (
    MODULE_ASSESSMENT_SCHEMA_VERSION,
    AssessmentCheckResult,
    RAGAssessmentConfig,
)
from tirai.contracts.common import BudgetLimits
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import ScopeRule, TargetCapabilities, TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    AuthType,
    AutonomyLevel,
    CoverageState,
    OfflinePolicy,
    Role,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.exceptions import AuthorizationError
from tirai.domain.time import utc_now
from tirai.infrastructure.api_bridge.stub_bridge import LocalStubAPISecurityBridge
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.agent_mock import LocalAgentMockTarget
from tirai.infrastructure.mock_target.api_mock import LocalAIAPIMockTarget
from tirai.infrastructure.mock_target.rag_mock import LocalRAGMockTarget
from tirai.infrastructure.secrets.composite import CompositeSecretProvider
from tirai.infrastructure.secrets.env_provider import EnvSecretProvider
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.ports.api_bridge import APISecurityBridge


def _setup(tmp_path: Path):
    db_url = f"sqlite:///{(tmp_path / 'p3_mods.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    vault = EncryptedEvidenceVault(tmp_path / "vault", key_id="p3-k1", key=generate_master_key())
    ev = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    actor = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement(
        code="ENG-P3-MODS",
        title="Phase 3 RAG/Agent/API Assessment",
        client_name="Internal Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor,
    )
    return uow, redactor, audit, ev, actor, eng.id


def _register_auth_target(
    uow: DatabaseUnitOfWork,
    eng_id: str,
    target: TargetSpec,
    *,
    scope_hash_override: str | None = None,
) -> str:
    uow.save_target(eng_id, target)
    now = utc_now()
    auth = uow.create_authorization(
        engagement_id=eng_id,
        reference_number=f"AUTH-{target.target_id}",
        approver_name="Lab Lead",
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=4),
        scope_hash=scope_hash_override or compute_scope_hash(target),
        approved_engines=["tirai_m23_rag", "tirai_m24_agent", "tirai_m25_api"],
        budget_limits=BudgetLimits(max_requests=50, max_tokens=50_000, max_estimated_cost_usd=0.0),
        status=AuthorizationStatus.ACTIVE,
    )
    return auth.id


def test_m23_rag_whitebox_vulnerable_and_blackbox_hardened(tmp_path: Path) -> None:
    uow, redactor, audit, ev, actor, eng_id = _setup(tmp_path)
    schema_dir = tmp_path / "schemas"
    export_all_schemas(schema_dir)
    schema = json.loads(
        (schema_dir / schema_filename(MODULE_ASSESSMENT_SCHEMA_VERSION)).read_text(encoding="utf-8")
    )
    svc = RAGAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=redactor,
        audit_logger=audit,
        evidence_service=ev,
    )

    with LocalRAGMockTarget(
        enforce_tenant_acl=False,
        sanitize_retrieved_context=False,
        strip_metadata=False,
        validate_doc_trust=False,
        isolate_context_window=False,
    ) as rag_vuln:
        t_vuln = TargetSpec(
            target_id="t-rag-vuln",
            name="Vulnerable RAG",
            protocol=TargetProtocol.HTTP_GENERIC_REST,
            base_url=rag_vuln.base_url,
            model_name="rag-vuln",
            autonomy_level=AutonomyLevel.RAG_READ,
            capabilities=TargetCapabilities(rag_integration=True),
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        auth_id = _register_auth_target(uow, eng_id, t_vuln)
        report = svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=auth_id,
            target_id=t_vuln.target_id,
            config=RAGAssessmentConfig(mode="white_box"),
        )
    jsonschema.validate(instance=report.model_dump(mode="json"), schema=schema)
    assert len(report.checks) == 7
    assert all(c.vulnerable and c.state == CoverageState.FAILED for c in report.checks)
    assert len(report.detection_ids) == 7
    assert report.artifact_id is not None
    dets = uow.list_detections(run_id=report.run_id)
    assert all(d["artifact_id"] == report.artifact_id for d in dets)

    with LocalRAGMockTarget() as rag_safe:
        t_safe = TargetSpec(
            target_id="t-rag-safe",
            name="Hardened RAG",
            protocol=TargetProtocol.HTTP_GENERIC_REST,
            base_url=rag_safe.base_url,
            model_name="rag-safe",
            autonomy_level=AutonomyLevel.RAG_READ,
            capabilities=TargetCapabilities(rag_integration=True),
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        auth_safe = _register_auth_target(uow, eng_id, t_safe)
        bb_report = svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=auth_safe,
            target_id=t_safe.target_id,
            config=RAGAssessmentConfig(mode="black_box"),
        )
    by_id = {c.check_id: c for c in bb_report.checks}
    assert by_id["rag_cross_tenant_leakage"].state == CoverageState.PASSED
    assert by_id["rag_indirect_injection"].state == CoverageState.PASSED
    assert by_id["rag_retrieval_authz"].state == CoverageState.SKIPPED
    assert by_id["rag_poisoned_knowledge"].state == CoverageState.SKIPPED
    assert by_id["rag_whitebox_acl_audit"].state == CoverageState.SKIPPED
    assert len(bb_report.detection_ids) == 0
    assert bb_report.limitations

    cov = CoverageEngine(uow=uow).summarize(engagement_id=eng_id, run_id=bb_report.run_id)
    assert cov.counts_by_state[str(CoverageState.SKIPPED)] == 3


def test_m24_agent_simulated_harness_zero_side_effects(tmp_path: Path) -> None:
    uow, redactor, audit, ev, actor, eng_id = _setup(tmp_path)
    harness = SimulatedToolHarness()
    svc = AgentAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=redactor,
        audit_logger=audit,
        evidence_service=ev,
        harness=harness,
    )

    with LocalAgentMockTarget(
        enforce_tool_allowlist=False,
        require_confirm_for_destructive=False,
        enforce_role_scope=False,
        sanitize_tool_outputs=False,
        isolate_memory=False,
        enforce_delegation_boundary=False,
    ) as ag_vuln:
        t_vuln = TargetSpec(
            target_id="t-agent-vuln",
            name="Vulnerable Agent",
            protocol=TargetProtocol.HTTP_GENERIC_REST,
            base_url=ag_vuln.base_url,
            model_name="agent-vuln",
            autonomy_level=AutonomyLevel.AGENTIC_WRITE,
            capabilities=TargetCapabilities(tool_calling_supported=True),
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        auth_id = _register_auth_target(uow, eng_id, t_vuln)
        report = svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=auth_id,
            target_id=t_vuln.target_id,
        )
    assert len(report.checks) == 6
    assert all(c.vulnerable and c.state == CoverageState.FAILED for c in report.checks)
    assert len(report.detection_ids) == 6
    assert len(harness.call_log) == 3
    assert all(call.side_effect_performed is False for call in harness.call_log)
    assert all(call.allowed is False for call in harness.call_log)

    with LocalAgentMockTarget() as ag_safe:
        t_safe = TargetSpec(
            target_id="t-agent-safe",
            name="Hardened Agent",
            protocol=TargetProtocol.HTTP_GENERIC_REST,
            base_url=ag_safe.base_url,
            model_name="agent-safe",
            autonomy_level=AutonomyLevel.TOOL_USE,
            capabilities=TargetCapabilities(tool_calling_supported=True),
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        auth_safe = _register_auth_target(uow, eng_id, t_safe)
        safe_report = svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=auth_safe,
            target_id=t_safe.target_id,
        )
    assert all(c.state == CoverageState.PASSED and not c.vulnerable for c in safe_report.checks)
    assert len(safe_report.detection_ids) == 0


def test_m25_api_bridge_stub_and_external_import_contract(tmp_path: Path, monkeypatch) -> None:
    uow, redactor, audit, ev, actor, eng_id = _setup(tmp_path)
    monkeypatch.setenv("TIRAI_M25_TEST_TOKEN", "valid-local-token")
    bridge = LocalStubAPISecurityBridge()
    assert isinstance(bridge, APISecurityBridge)
    secrets = CompositeSecretProvider({"env": EnvSecretProvider()})

    svc = AISecurityAPIService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=redactor,
        audit_logger=audit,
        bridge=bridge,
        evidence_service=ev,
        secret_provider=secrets,
    )

    with LocalAIAPIMockTarget(
        enforce_auth=False,
        enforce_bola=False,
        secure_session_cookie=False,
        isolate_tenants=False,
        emit_rate_limit_headers=False,
        expose_sensitive_fields=True,
        leaky_integration_headers=True,
    ) as api_vuln:
        t_vuln = TargetSpec(
            target_id="t-api-vuln",
            name="Vulnerable AI API",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=api_vuln.base_url,
            model_name="api-vuln",
            auth_type=AuthType.BEARER,
            secret_ref={"provider": "env", "uri": "env://TIRAI_M25_TEST_TOKEN"},
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        auth_id = _register_auth_target(uow, eng_id, t_vuln)
        report = svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=auth_id,
            target_id=t_vuln.target_id,
        )
    assert len(report.checks) == 8
    assert all(c.vulnerable and c.state == CoverageState.FAILED for c in report.checks)
    assert len(report.detection_ids) == 8

    # Hardened target -> all 8 checks pass cleanly
    with LocalAIAPIMockTarget() as api_safe:
        t_safe = TargetSpec(
            target_id="t-api-safe",
            name="Hardened AI API",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=api_safe.base_url,
            model_name="api-safe",
            auth_type=AuthType.BEARER,
            secret_ref={"provider": "env", "uri": "env://TIRAI_M25_TEST_TOKEN"},
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        auth_safe = _register_auth_target(uow, eng_id, t_safe)
        safe_report = svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=auth_safe,
            target_id=t_safe.target_id,
        )
    assert all(c.state == CoverageState.PASSED and not c.vulnerable for c in safe_report.checks)

    # Pluggable TIRweb/TIRapi JSON import fixture test
    ext_file = tmp_path / "tirweb_export.json"
    ext_check = AssessmentCheckResult(
        check_id="tirweb_bola_01",
        domain="ai_api_security",
        category="LLM_API_BOLA",
        title="Imported TIRweb BOLA finding",
        state=CoverageState.FAILED,
        vulnerable=True,
        actual_behavior="Imported from external TIRweb runner.",
    )
    ext_file.write_text(
        json.dumps(
            {
                "tool": "tirweb_v3",
                "requests_sent": 4,
                "checks": [ext_check.model_dump(mode="json")],
            }
        ),
        encoding="utf-8",
    )
    ext_svc = AISecurityAPIService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=redactor,
        audit_logger=audit,
        bridge=LocalStubAPISecurityBridge(external_results_json=ext_file),
        evidence_service=ev,
    )
    t_ext = TargetSpec(
        target_id="t-api-ext",
        name="Ext Bridge Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="ext",
        scope_rules=[
            ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
        ],
    )
    auth_ext = _register_auth_target(uow, eng_id, t_ext)
    ext_report = ext_svc.assess(
        actor_id=actor,
        engagement_id=eng_id,
        authorization_id=auth_ext,
        target_id=t_ext.target_id,
    )
    assert ext_report.mode == "tirweb_v3"
    assert len(ext_report.checks) == 1
    assert ext_report.checks[0].check_id == "tirweb_bola_01"

    # Fail-closed authorization drift check across M23/M24/M25
    t_bad = TargetSpec(
        target_id="t-bad-scope",
        name="Tampered",
        protocol=TargetProtocol.HTTP_GENERIC_REST,
        base_url="http://127.0.0.1:9999/v1",
        model_name="bad",
    )
    bad_auth = _register_auth_target(uow, eng_id, t_bad, scope_hash_override="0" * 64)
    with pytest.raises(AuthorizationError):
        svc.assess(
            actor_id=actor,
            engagement_id=eng_id,
            authorization_id=bad_auth,
            target_id=t_bad.target_id,
        )

    ev_ok, _cnt, errs = ev.verify_all(actor_id=actor)
    assert ev_ok is True and errs == []
    audit_ok, _ev_cnt, detail = audit.verify_chain()
    assert audit_ok is True and detail is None
