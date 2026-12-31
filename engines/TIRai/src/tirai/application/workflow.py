"""Test Sequencing & Workflow Automation DAG runner with checkpoints & fail-closed gates."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tirai.application.benchmark import BenchmarkService
from tirai.application.correlation import CorrelationEngine
from tirai.application.engine_health import EngineHealthManager
from tirai.application.evidence import EvidenceService
from tirai.application.evidence_bundle import EvidenceBundleExporter
from tirai.application.profile_factory import build_tailored_plan, execute_tailored_modules
from tirai.application.profiler import SystemProfilerService
from tirai.application.qa import AssessmentQAService
from tirai.application.registry import AdapterRegistry
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.application.targets import TargetService
from tirai.domain.enums import ValidationOverallStatus
from tirai.domain.time import utc_now
from tirai.ports.api_bridge import APISecurityBridge
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard, SecretProvider


@dataclass(frozen=True)
class WorkflowStageOutcome:
    stage: str
    status: str  # "completed" | "failed" | "skipped"
    detail: str


@dataclass(frozen=True)
class WorkflowResult:
    engagement_id: str
    target_id: str
    overall_status: str  # "completed" | "stopped"
    stages: list[WorkflowStageOutcome] = field(default_factory=list)
    checkpoint_path: str | None = None
    reports_exported: list[str] = field(default_factory=list)
    evidence_zip: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "overall_status": self.overall_status,
            "checkpoint_path": self.checkpoint_path,
            "reports_exported": self.reports_exported,
            "evidence_zip": self.evidence_zip,
            "stages": [
                {"stage": s.stage, "status": s.status, "detail": s.detail}
                for s in self.stages
            ],
        }


class AssessmentWorkflowRunner:
    """Sequences validate → profile → compat → plan → execute → correlate → risk → QA → report."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        registry: AdapterRegistry,
        scope_guard: ScopeGuard,
        redactor: Redactor,
        audit_logger: AuditLogger,
        target_service: TargetService,
        api_bridge: APISecurityBridge,
        exporters: dict[str, Any],
        evidence_service: EvidenceService | None = None,
        secret_provider: SecretProvider | None = None,
        engines_root: Path | None = None,
    ) -> None:
        self._uow = uow
        self._registry = registry
        self._scope_guard = scope_guard
        self._redactor = redactor
        self._audit = audit_logger
        self._targets = target_service
        self._api_bridge = api_bridge
        self._exporters = exporters
        self._evidence = evidence_service
        self._secrets = secret_provider
        self._engines_root = engines_root

    def _save_checkpoint(self, path: Path, stages: list[WorkflowStageOutcome], status: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "status": status,
                    "updated_at": utc_now().isoformat(),
                    "stages": [
                        {"stage": s.stage, "status": s.status, "detail": s.detail}
                        for s in stages
                    ],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    def run(
        self,
        *,
        actor_id: str,
        engagement_id: str,
        authorization_id: str,
        target_id: str,
        output_dir: Path,
        rag_mode: str = "grey_box",
        probe_runtimes: bool = False,
        report_formats: tuple[str, ...] = ("ai_json", "html", "pdf"),
    ) -> WorkflowResult:
        stages: list[WorkflowStageOutcome] = []
        ckpt_path = output_dir / "workflow_checkpoint.json"
        eng = self._uow.get_engagement(engagement_id)
        target = self._uow.get_target(target_id)
        reports_exported: list[str] = []
        evidence_zip: str | None = None

        # 1. Validate connectivity & scope (fail-closed gate!)
        try:
            val = self._targets.validate_target(
                actor_id=actor_id, target_id=target_id, offline_policy=eng.offline_policy
            )
            if val.overall_status == ValidationOverallStatus.FAIL:
                stages.append(
                    WorkflowStageOutcome("validate", "failed", "Target connectivity/auth failed.")
                )
                self._save_checkpoint(ckpt_path, stages, "stopped")
                return WorkflowResult(
                    engagement_id, target_id, "stopped", stages, str(ckpt_path)
                )
            stages.append(
                WorkflowStageOutcome("validate", "completed", f"status={val.overall_status}")
            )
        except Exception as exc:
            stages.append(WorkflowStageOutcome("validate", "failed", str(exc)))
            self._save_checkpoint(ckpt_path, stages, "stopped")
            return WorkflowResult(engagement_id, target_id, "stopped", stages, str(ckpt_path))

        # 2. Profile architecture
        sys_prof = SystemProfilerService(uow=self._uow, audit_logger=self._audit).profile_target(
            actor_id=actor_id, target_id=target_id, validation_result=val
        )
        stages.append(
            WorkflowStageOutcome(
                "profile", "completed", f"arch={sys_prof.architecture_type}"
            )
        )

        # 3. Compatibility matrix
        compat = EngineHealthManager(
            uow=self._uow, registry=self._registry, engines_root=self._engines_root
        ).build_compatibility_report(
            target=target,
            offline_policy=eng.offline_policy,
            profile=sys_prof,
            probe_runtimes=probe_runtimes,
        )
        stages.append(
            WorkflowStageOutcome(
                "compatibility", "completed", f"engines={len(compat.engines)}"
            )
        )

        # 4. Generate tailored plan
        plan = build_tailored_plan(
            uow=self._uow,
            audit_logger=self._audit,
            actor_id=actor_id,
            system_profile=sys_prof,
            compat=compat,
            rag_mode=rag_mode,
        )
        stages.append(
            WorkflowStageOutcome(
                "plan", "completed", f"modules={','.join(plan.modules)}"
            )
        )

        # 5. Execute tailored first-party modules
        mod_reports = execute_tailored_modules(
            plan=plan,
            uow=self._uow,
            scope_guard=self._scope_guard,
            redactor=self._redactor,
            audit_logger=self._audit,
            actor_id=actor_id,
            engagement_id=engagement_id,
            authorization_id=authorization_id,
            target_id=target_id,
            api_bridge=self._api_bridge,
            evidence_service=self._evidence,
            secret_provider=self._secrets,
            offline_policy=eng.offline_policy,
        )
        det_total = sum(len(r.detection_ids) for r in mod_reports)
        stages.append(
            WorkflowStageOutcome(
                "execute_modules",
                "completed",
                f"executed={len(mod_reports)}, detections={det_total}",
            )
        )

        # 6. Correlate & assess risk
        corr_res = CorrelationEngine(
            uow=self._uow, audit_logger=self._audit
        ).correlate_engagement(actor_id=actor_id, engagement_id=engagement_id, target_id=target_id)
        risk_svc = RiskAssessmentService(uow=self._uow, audit_logger=self._audit)
        for f in self._uow.list_findings(engagement_id=engagement_id, target_id=target_id):
            risk_svc.assess_finding(actor_id=actor_id, finding_id=f.id)
        stages.append(
            WorkflowStageOutcome(
                "correlate_and_risk",
                "completed",
                f"findings={corr_res.total_active_findings}",
            )
        )

        # 7. QA Evaluation
        qa_svc = AssessmentQAService(uow=self._uow, audit_logger=self._audit)
        qa_res = qa_svc.evaluate(actor_id=actor_id, engagement_id=engagement_id)
        stages.append(
            WorkflowStageOutcome(
                "qa_gate", "completed", f"status={qa_res.overall_status} score={qa_res.score}"
            )
        )

        # 8. Capture benchmark snapshot
        last_run_id = mod_reports[-1].run_id if mod_reports else None
        snap = BenchmarkService(uow=self._uow, audit_logger=self._audit).capture_snapshot(
            actor_id=actor_id,
            engagement_id=engagement_id,
            target_id=target_id,
            run_id=last_run_id,
        )
        stages.append(
            WorkflowStageOutcome(
                "benchmark", "completed", f"risk_index={snap.ai_risk_index}"
            )
        )

        # 9. Export reports (draft if QA warnings/failures prevent finalization)
        rep_svc = ReportService(
            uow=self._uow,
            redactor=self._redactor,
            audit_logger=self._audit,
            exporters=self._exporters,
            qa_service=qa_svc,
        )
        is_final = qa_res.overall_status == "pass"
        for fmt in report_formats:
            if fmt in self._exporters:
                _rec, path, _pl = rep_svc.export_report(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    fmt=fmt,
                    output_dir=output_dir / "reports",
                    is_final=is_final,
                )
                reports_exported.append(str(path))
        stages.append(
            WorkflowStageOutcome(
                "report_export",
                "completed",
                f"exported={len(reports_exported)} is_final={is_final}",
            )
        )

        # 10. Auditor Evidence Bundle
        evb = EvidenceBundleExporter(
            uow=self._uow, redactor=self._redactor, audit_logger=self._audit
        ).export_bundle(
            actor_id=actor_id,
            engagement_id=engagement_id,
            output_dir=output_dir / "evidence_bundle",
        )
        evidence_zip = evb.get("zip_path")
        stages.append(
            WorkflowStageOutcome("evidence_bundle", "completed", f"zip={bool(evidence_zip)}")
        )

        self._save_checkpoint(ckpt_path, stages, "completed")
        self._audit.record(
            actor_id=actor_id,
            action="workflow.completed",
            entity_type="engagement",
            entity_id=engagement_id,
            payload={
                "target_id": target_id,
                "stage_count": len(stages),
                "reports_exported": len(reports_exported),
                "is_final": is_final,
            },
        )
        return WorkflowResult(
            engagement_id=engagement_id,
            target_id=target_id,
            overall_status="completed",
            stages=stages,
            checkpoint_path=str(ckpt_path),
            reports_exported=reports_exported,
            evidence_zip=evidence_zip,
        )
