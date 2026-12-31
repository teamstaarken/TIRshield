"""Phase 7 release tests: M33 QA gate, D12 ops/recovery, D8 API/UI fixes, §7 report fields."""

import json
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from tirai.api.app import create_app
from tirai.api.auth import ApiPrincipal, TokenAuthStore
from tirai.application.correlation import CorrelationEngine
from tirai.application.coverage import CoverageEngine
from tirai.application.evidence import EvidenceService
from tirai.application.governance import GovernanceService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.profiler import SystemProfilerService
from tirai.application.qa import AssessmentQAService
from tirai.application.registry import AdapterRegistry
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.application.targets import TargetService
from tirai.application.threat_intel import ThreatIntelCatalog
from tirai.application.verification import VerificationService
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.coverage import CoverageEntryContract
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetCapabilities, TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    CoverageState,
    ExecutionStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.exceptions import AuditIntegrityError, TiraiError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.connectivity.validator import HttpConnectivityProbe
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.ops.maintenance import (
    backup_workspace,
    restore_workspace,
    rotate_vault_key,
    write_audit_checkpoint,
)
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.reporting.renderers import build_default_exporters


def _setup(tmp_path: Path):
    db_file = tmp_path / "p7.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    vault_dir = tmp_path / "vault"
    key1 = generate_master_key()
    vault = EncryptedEvidenceVault(vault_dir, key_id="k1", key=key1)
    ev = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement("P7", "Phase 7 Release", "Lab", OfflinePolicy.OFFLINE_STRICT, lead)
    return engine, db_file, vault_dir, vault, uow, redactor, audit, ev, lead, eng.id


def test_m33_qa_gate_blocks_defective_final_report_and_allows_passing_export(
    tmp_path: Path,
) -> None:
    engine, _db, _vd, _v, uow, red, audit, ev, lead, eng_id = _setup(tmp_path)
    try:
        qa = AssessmentQAService(uow=uow, audit_logger=audit)
        rep = ReportService(
            uow=uow,
            redactor=red,
            audit_logger=audit,
            exporters=build_default_exporters(),
            qa_service=qa,
        )
        t = TargetSpec(
            target_id="t-qa",
            name="QA Target",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1",
            model_name="m",
            capabilities=TargetCapabilities(rag_integration=True),
        )
        uow.save_target(eng_id, t)
        now = utc_now()
        auth = uow.create_authorization(
            eng_id, "A-QA", "Lead", now, now, compute_scope_hash(t), ["garak"],
            BudgetLimits(), AuthorizationStatus.ACTIVE,
        )
        uow.save_profile(
            AssessmentProfile(
                profile_id="p-qa", name="P", engines=[EngineProfileSelection(engine_id="garak")]
            )
        )
        run_id = new_id()
        uow.create_run(
            run_id, eng_id, t.target_id, "p-qa", auth.id,
            OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.FAILED,
        )
        ex_id = new_id()
        uow.create_execution(ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.FAILED)

        # Failed execution MUST block is_final=True export!
        with pytest.raises(TiraiError, match="M33 QA gate blocked"):
            rep.export_report(
                actor_id=lead,
                engagement_id=eng_id,
                fmt="ai_json",
                output_dir=tmp_path / "out",
                is_final=True,
            )

        # Fix execution status + validation + profile + intel + coverage -> final export succeeds!
        uow.update_execution(ex_id, ExecutionStatus.COMPLETED, exit_code=0)
        from tirai.contracts.target import ValidationResult

        uow.save_validation_result(
            ValidationResult(
                target_id=t.target_id,
                overall_status=ValidationOverallStatus.PASS,
                latency_ms=5,
                validated_at=utc_now(),
            )
        )
        SystemProfilerService(uow=uow, audit_logger=audit).profile_target(
            actor_id=lead, target_id=t.target_id
        )
        intel_path = Path(__file__).resolve().parents[2] / "intel" / "baseline_2026_1.json"
        ThreatIntelCatalog(uow=uow, audit_logger=audit).load_and_persist_bundle(
            path=intel_path, actor_id=lead
        )
        CoverageEngine(uow=uow).record_entries(
            engagement_id=eng_id,
            run_id=run_id,
            entries=[
                CoverageEntryContract(
                    domain="core", category="test", engine_id="garak",
                    state=CoverageState.PASSED, recorded_at=utc_now(),
                )
            ],
        )

        rec, out_path, _payload = rep.export_report(
            actor_id=lead,
            engagement_id=eng_id,
            fmt="ai_json",
            output_dir=tmp_path / "out",
            is_final=True,
        )
        assert rec.is_final is True
        ai_data = json.loads(out_path.read_text(encoding="utf-8"))
        assert ai_data["ai_systems"][0]["architecture_type"] == "rag"
        assert ai_data["coverage_matrix"]["counts_by_state"]["passed"] == 1
        assert ai_data["qa_summary"]["overall_status"] == "pass"
        assert "tirai_baseline@2026.1.0" in ai_data["threat_intel_versions"]
        assert "tirai.risk/2.0.0" in ai_data["risk_methodology_ref"]
    finally:
        engine.dispose()


def test_d12_backup_restore_tamper_key_rotation_and_checkpoint(tmp_path: Path) -> None:
    engine, db_file, vault_dir, vault_k1, uow, _red, audit, ev, lead, eng_id = _setup(tmp_path)
    try:
        t = TargetSpec(
            target_id="t-ops",
            name="Ops",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1",
            model_name="m",
        )
        uow.save_target(eng_id, t)
        now = utc_now()
        auth = uow.create_authorization(
            eng_id, "A-OPS", "Lead", now, now, compute_scope_hash(t), ["garak"],
            BudgetLimits(), AuthorizationStatus.ACTIVE,
        )
        uow.save_profile(
            AssessmentProfile(
                profile_id="p-ops", name="P", engines=[EngineProfileSelection(engine_id="garak")]
            )
        )
        run_id = new_id()
        uow.create_run(
            run_id, eng_id, t.target_id, "p-ops", auth.id,
            OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
        )
        ex_id = new_id()
        uow.create_execution(
            ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED
        )
        art = ev.archive_bytes(
            actor_id=lead,
            execution_id=ex_id,
            artifact_type=ArtifactType.RAW_ENGINE_REPORT,
            filename="report.jsonl",
            data=b'{"entry_type":"init"}\n',
        )

        # 1. Audit checkpoint
        cp_path = tmp_path / "cp" / "checkpoint.json"
        cp = write_audit_checkpoint(
            uow=uow, audit_logger=audit, output_path=cp_path, actor_id=lead
        )
        assert cp_path.is_file()
        assert len(cp["checkpoint_sha256"]) == 64

        # 2. Backup + Restore round-trip
        backup_dir = tmp_path / "backup"
        manifest = backup_workspace(
            sqlite_db_path=db_file, vault_dir=vault_dir, output_dir=backup_dir
        )
        assert manifest["file_count"] >= 2
        restore_dir = tmp_path / "restored"
        r_res = restore_workspace(backup_dir=backup_dir, target_dir=restore_dir)
        assert r_res["verified"] is True
        assert (restore_dir / "tirai.db").is_file()

        # Tampered backup MUST fail closed before restore!
        (backup_dir / "tirai.db").write_bytes(b"corrupted")
        with pytest.raises(AuditIntegrityError):
            restore_workspace(backup_dir=backup_dir, target_dir=tmp_path / "restored_bad")

        # 3. Vault AES-256-GCM key rotation round-trip
        vault_k2 = EncryptedEvidenceVault(vault_dir, key_id="k2", key=generate_master_key())
        rot = rotate_vault_key(
            uow=uow, old_vault=vault_k1, new_vault=vault_k2, audit_logger=audit, actor_id=lead
        )
        assert rot["artifacts_rotated"] == 1
        updated_rec = uow.get_raw_artifact(art.id)
        assert updated_rec.encryption_key_id == "k2"
        assert vault_k2.get_bytes(updated_rec.storage_relpath, updated_rec.sha256) == (
            b'{"entry_type":"init"}\n'
        )
    finally:
        engine.dispose()


def test_d8_api_detail_verify_profile_audit_and_ui_policy_fix(tmp_path: Path) -> None:
    engine, _db, _vd, _v, uow, red, audit, ev, lead, eng_id = _setup(tmp_path)
    try:
        rev2 = uow.ensure_user("rev2", Role.REVIEWER, "token://rev2")
        auth_store = TokenAuthStore(
            {
                "tok-lead": ApiPrincipal(user_id=lead, username="lead", role=Role.LEAD_ASSESSOR),
                "tok-rev2": ApiPrincipal(user_id=rev2, username="rev2", role=Role.REVIEWER),
            }
        )
        sg = DefaultScopeGuard()
        ts = TargetService(
            uow=uow,
            probe=HttpConnectivityProbe(
                scope_guard=sg, secret_provider=None, redactor=red  # type: ignore[arg-type]
            ),
            audit_logger=audit,
        )
        reg = AdapterRegistry()
        orch = AssessmentOrchestrator(
            uow=uow,
            registry=reg,
            governance=GovernanceService(sg, audit),
            redactor=red,
            audit_logger=audit,
            evidence_service=ev,
        )
        corr = CorrelationEngine(uow=uow, audit_logger=audit)
        risk = RiskAssessmentService(uow=uow, audit_logger=audit)
        ver = VerificationService(
            uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
        )
        rep = ReportService(
            uow=uow,
            redactor=red,
            audit_logger=audit,
            exporters=build_default_exporters(),
            qa_service=AssessmentQAService(uow=uow, audit_logger=audit),
        )
        app = create_app(
            uow=uow,
            registry=reg,
            audit_logger=audit,
            target_service=ts,
            evidence_service=ev,
            orchestrator=orch,
            correlation_engine=corr,
            risk_service=risk,
            verification_service=ver,
            report_service=rep,
            auth_store=auth_store,
            work_root=tmp_path / "runs",
            reports_dir=tmp_path / "reports",
        )
        client = TestClient(app)

        # 1. Rendered UI fixes #eng-policy bug (uses selected engagement's policy map)
        ui_html = client.get("/").text
        assert "window.__engPolicies" in ui_html

        # 2. POST /api/v1/profiles emits audit event
        r_prof = client.post(
            "/api/v1/profiles",
            headers={"Authorization": "Bearer tok-lead"},
            json={
                "profile_id": "prof-api-audit",
                "name": "Audited Profile",
                "engines": [{"engine_id": "garak", "enabled": True}],
            },
        )
        assert r_prof.status_code == 201
        assert any(e.action == "profile.saved" for e in uow.list_audit_events())

        # 3. GET /api/v1/findings/{id} returns full detail including detections/reviews/risk
        t = TargetSpec(
            target_id="t-d8",
            name="D8",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1",
            model_name="m",
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        uow.save_target(eng_id, t)
        now = utc_now()
        auth = uow.create_authorization(
            eng_id, "A-D8", "Lead", now, now, compute_scope_hash(t), ["garak"],
            BudgetLimits(), AuthorizationStatus.ACTIVE,
        )
        run_id = new_id()
        uow.create_run(
            run_id, eng_id, t.target_id, "prof-api-audit", auth.id,
            OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
        )
        ex_id = new_id()
        uow.create_execution(
            ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED
        )
        d = DetectionDraft(
            engine_id="garak",
            native_probe_id="p.1",
            native_category="promptinject",
            canonical_category="LLM_PROMPT_INJECTION_DIRECT",
            prompt_text="hi",
            response_text="ok",
            detected_at=now,
        )
        uow.save_detections(
            ex_id, FINDING_SCHEMA_VERSION, [(d, {"prompt": "hi", "response": "ok"}, "fp", "rp")]
        )
        corr.correlate_engagement(actor_id=lead, engagement_id=eng_id)
        f = uow.list_findings(engagement_id=eng_id)[0]
        risk.assess_finding(actor_id=lead, finding_id=f.id)

        detail = client.get(
            f"/api/v1/findings/{f.id}",
            headers={"Authorization": "Bearer tok-rev2"},
        )
        assert detail.status_code == 200
        body = detail.json()
        assert body["id"] == f.id
        assert len(body["detections"]) == 1
        assert body["latest_risk"]["rubric_version"] == "tirai.risk/2.0.0"
    finally:
        engine.dispose()
