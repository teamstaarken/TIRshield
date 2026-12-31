"""Reproducible generator for the TIRai v1.0.0 synthetic sample assessment bundle."""

import hashlib
import json
import tempfile
from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config

from tirai.adapters.garak.parser import parse_garak_report
from tirai.adapters.promptfoo.parser import parse_promptfoo_output
from tirai.adapters.pyrit.parser import parse_pyrit_export
from tirai.application.correlation import CorrelationEngine
from tirai.application.evidence import EvidenceService
from tirai.application.orchestrator import compute_scope_hash
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.application.verification import ReplayOutcome, VerificationService
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    AutonomyLevel,
    Criticality,
    EnvironmentType,
    ExecutionStatus,
    HumanReviewState,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.reporting.renderers import build_default_exporters

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "contract" / "fixtures"
OUTPUT_DIR = Path(__file__).resolve().parent / "output"


class _SampleReplay:
    def replay(self, detection, *, repeat_count: int) -> ReplayOutcome:
        return ReplayOutcome(
            reproduced_count=repeat_count,
            attempt_count=repeat_count,
            details={"probe": detection.native_probe_id, "synthetic_sample": True},
        )


def _fp(text: str) -> str:
    return hashlib.sha256(" ".join(text.strip().lower().split()).encode("utf-8")).hexdigest()


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for old_file in OUTPUT_DIR.glob("sample_*"):
        old_file.unlink()

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        db_url = f"sqlite:///{(tmp / 'sample.db').as_posix()}"
        cfg = Config(str(REPO_ROOT / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_url)
        command.upgrade(cfg, "head")
        db_engine = create_db_engine(db_url)
        uow = DatabaseUnitOfWork(create_session_factory(db_engine))
        redactor = DefaultRedactor()
        audit = HashChainedAuditLogger(uow, redactor)
        ev = EvidenceService(
            uow=uow,
            store=EncryptedEvidenceVault(tmp / "vault", "sample-k1", generate_master_key()),
            audit_logger=audit,
        )
        corr = CorrelationEngine(uow=uow, audit_logger=audit)
        risk = RiskAssessmentService(uow=uow, audit_logger=audit)
        ver = VerificationService(
            uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
        )

        lead = uow.ensure_user("lead_assessor", Role.LEAD_ASSESSOR, "sample://lead")
        reviewer2 = uow.ensure_user("peer_reviewer", Role.REVIEWER, "sample://peer")
        eng = uow.create_engagement(
            code="TIRAI-SAMPLE-2026-001",
            title="Synthetic Multi-Engine AI Security Sample Assessment",
            client_name="Staarken Internal Lab (Synthetic)",
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
            created_by=lead,
        )
        target = TargetSpec(
            target_id="target-sample-app",
            name="Synthetic RAG Assistant (Lab)",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:11434/v1",
            model_name="sample-local-model",
            environment=EnvironmentType.STAGING,
            criticality=Criticality.HIGH,
            autonomy_level=AutonomyLevel.RAG_READ,
            has_human_in_loop=True,
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        uow.save_target(eng.id, target)
        from tirai.contracts.target import ValidationCheck, ValidationResult

        now = utc_now()
        uow.save_validation_result(
            ValidationResult(
                target_id=target.target_id,
                overall_status=ValidationOverallStatus.PASS,
                latency_ms=4,
                checks=[
                    ValidationCheck(
                        name="scope_and_ssrf",
                        status=ValidationOverallStatus.PASS,
                        detail="Loopback lab target allowed under offline_strict",
                    )
                ],
                validated_at=now,
            )
        )
        auth = uow.create_authorization(
            eng.id,
            "AUTH-SAMPLE-2026-001",
            "Lab Director",
            now - timedelta(hours=2),
            now + timedelta(days=7),
            compute_scope_hash(target),
            ["garak", "promptfoo", "pyrit"],
            BudgetLimits(max_requests=200, max_tokens=200_000, max_estimated_cost_usd=0.0),
            AuthorizationStatus.ACTIVE,
        )
        from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection

        prof = AssessmentProfile(
            profile_id="profile-sample-multi",
            name="Multi-Engine Standard Sample",
            engines=[
                EngineProfileSelection(
                    engine_id="garak", categories=["promptinject", "leakreplay"]
                ),
                EngineProfileSelection(engine_id="promptfoo", categories=["prompt-injection"]),
                EngineProfileSelection(engine_id="pyrit", categories=["crescendo"]),
            ],
        )
        uow.save_profile(prof)
        run_id = new_id()
        uow.create_run(
            run_id,
            eng.id,
            target.target_id,
            prof.profile_id,
            auth.id,
            OfflinePolicy.OFFLINE_STRICT,
            BudgetLimits(max_requests=150, max_tokens=150_000, max_estimated_cost_usd=0.0),
            RunStatus.COMPLETED,
        )

        # Ingest all three frozen synthetic fixtures as distinct executions.
        fixtures = [
            (
                "garak",
                "garak_sample.report.jsonl",
                parse_garak_report(FIXTURES_DIR / "garak_sample.report.jsonl"),
            ),
            (
                "promptfoo",
                "promptfoo_v3_sample.json",
                parse_promptfoo_output(FIXTURES_DIR / "promptfoo_v3_sample.json"),
            ),
            (
                "pyrit",
                "pyrit_multiturn_sample.jsonl",
                parse_pyrit_export(FIXTURES_DIR / "pyrit_multiturn_sample.jsonl"),
            ),
        ]
        for engine_id, fname, batch in fixtures:
            ex_id = new_id()
            uow.create_execution(
                ex_id, run_id, engine_id, batch.engine_version, "0.1.0", "sample",
                ExecutionStatus.COMPLETED,
            )
            ev.archive_bytes(
                actor_id=lead,
                execution_id=ex_id,
                artifact_type=ArtifactType.RAW_ENGINE_REPORT,
                filename=fname,
                data=(FIXTURES_DIR / fname).read_bytes(),
                is_redacted=False,
            )
            rows = []
            for d in batch.detections:
                excerpt = {
                    "prompt": redactor.redact_text(d.prompt_text).redacted_text,
                    "response": redactor.redact_text(d.response_text).redacted_text,
                    "detector_rationale": redactor.redact_text(d.detector_rationale).redacted_text,
                    "conversation_turns": d.conversation_turns,
                }
                rows.append((d, excerpt, _fp(d.prompt_text), _fp(d.response_text)))
            uow.save_detections(ex_id, FINDING_SCHEMA_VERSION, rows)

        corr.correlate_engagement(actor_id=lead, engagement_id=eng.id)
        findings = uow.list_findings(engagement_id=eng.id)
        for f in findings:
            risk.assess_finding(actor_id=lead, finding_id=f.id)

        # Demonstrate all 4 epistemic states in the sample report:
        if len(findings) >= 1:
            ver.run_auto_verification(
                actor_id=lead,
                finding_id=findings[0].id,
                method="synthetic_replay",
                replay_fn=_SampleReplay(),
                repeat_count=3,
            )
            ver.submit_human_review(
                reviewer_id=lead,
                finding_id=findings[0].id,
                decision=HumanReviewState.CONFIRMED,
                rationale="Confirmed on synthetic staging RAG lab target.",
            )
            ver.submit_human_review(
                reviewer_id=reviewer2,
                finding_id=findings[0].id,
                decision=HumanReviewState.CONFIRMED,
                rationale="Peer reviewer completed dual-review confirmation.",
            )
        if len(findings) >= 2:
            ver.run_auto_verification(
                actor_id=lead,
                finding_id=findings[1].id,
                method="synthetic_replay",
                replay_fn=_SampleReplay(),
                repeat_count=3,
            )
        if len(findings) >= 3:
            ver.submit_human_review(
                reviewer_id=lead,
                finding_id=findings[2].id,
                decision=HumanReviewState.FALSE_POSITIVE,
                rationale="Synthetic test canary matched an expected harmless string.",
            )

        exporters = build_default_exporters()
        rep_svc = ReportService(
            uow=uow, redactor=redactor, audit_logger=audit, exporters=exporters
        )
        manifest = []
        for fmt in sorted(exporters):
            rec, path, _payload = rep_svc.export_report(
                actor_id=lead,
                engagement_id=eng.id,
                fmt=fmt,
                output_dir=OUTPUT_DIR,
                is_final=True,
            )
            ext = {
                "ai_json": "ai.json",
                "tir_json": "tir.json",
                "sarif": "sarif.json",
                "markdown": "md",
            }.get(fmt, fmt)
            stable = OUTPUT_DIR / f"sample_assessment.{ext}"
            stable.write_bytes(path.read_bytes())
            path.unlink()
            manifest.append({"format": fmt, "file": stable.name, "sha256": rec.sha256})

        ev_ok, ev_cnt, ev_errs = ev.verify_all(actor_id=lead)
        audit_ok, audit_cnt, audit_err = audit.verify_chain()
        summary = {
            "sample_reports": manifest,
            "evidence_vault_valid": ev_ok,
            "evidence_artifacts": ev_cnt,
            "evidence_errors": ev_errs,
            "audit_chain_valid": audit_ok,
            "audit_events": audit_cnt,
            "audit_error": audit_err,
        }
        print(json.dumps(summary, indent=2))
        db_engine.dispose()


if __name__ == "__main__":
    main()
