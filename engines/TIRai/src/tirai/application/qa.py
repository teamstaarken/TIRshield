"""M33 — Assessment Quality Assurance gate (blocks defective final reports)."""

from dataclasses import dataclass
from typing import Any

from tirai.domain.enums import (
    EpistemicStage,
    ExecutionStatus,
    HumanReviewState,
    RiskRating,
    ValidationOverallStatus,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger

_DUAL_RATINGS = frozenset({RiskRating.HIGH, RiskRating.CRITICAL})


@dataclass(frozen=True)
class QAResult:
    qa_id: str
    engagement_id: str
    run_id: str | None
    overall_status: str  # "pass" | "warn" | "fail"
    score: float
    checks: list[dict[str, Any]]
    evaluated_at: str


class AssessmentQAService:
    """Evaluates evidence completeness, execution health, verification states, and audit chain."""

    def __init__(self, *, uow: UnitOfWork, audit_logger: AuditLogger) -> None:
        self._uow = uow
        self._audit = audit_logger

    def evaluate(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        run_id: str | None = None,
        persist: bool = True,
    ) -> QAResult:
        checks: list[dict[str, Any]] = []

        # 1. Missing evidence linkage on detections
        runs = [r for r in self._uow.list_runs() if r["engagement_id"] == engagement_id]
        if run_id is not None:
            runs = [r for r in runs if r["id"] == run_id]
        run_ids = {r["id"] for r in runs}
        execs = [e for r in runs for e in self._uow.list_executions(run_id=r["id"])]
        exec_ids = {e.id for e in execs}

        dets = [
            d
            for d in self._uow.list_detection_records(engagement_id=engagement_id)
            if (run_id is None or d.execution_id in exec_ids)
        ]
        missing_art = [d.id for d in dets if not d.artifact_id]
        checks.append(
            {
                "check_id": "qa_evidence_present",
                "status": "warn" if missing_art else "pass",
                "detail": (
                    f"{len(missing_art)} detection(s) lack raw artifact_id linkage."
                    if missing_art
                    else f"All {len(dets)} detection(s) link to encrypted vault artifacts."
                ),
            }
        )

        # 2. Incomplete / failed engine executions
        bad_execs = [
            f"{e.engine_id}:{e.status}"
            for e in execs
            if e.status != ExecutionStatus.COMPLETED
        ]
        checks.append(
            {
                "check_id": "qa_execution_completeness",
                "status": "fail" if bad_execs else "pass",
                "detail": (
                    f"Incomplete/failed execution(s): {', '.join(bad_execs)}"
                    if bad_execs
                    else f"All {len(execs)} execution(s) completed cleanly."
                ),
            }
        )

        # 3. Target connectivity validation check
        targets = self._uow.list_targets(engagement_id=engagement_id)
        failed_targets: list[str] = []
        unvalidated_targets: list[str] = []
        for t in targets:
            val = self._uow.get_latest_validation(t.target_id)
            if val is None:
                unvalidated_targets.append(t.target_id)
            elif val.overall_status == ValidationOverallStatus.FAIL:
                failed_targets.append(t.target_id)
        if failed_targets:
            t_status = "fail"
            t_detail = f"Failed target validation(s): {', '.join(failed_targets)}"
        elif unvalidated_targets:
            t_status = "warn"
            t_detail = f"Target(s) without recent validation: {', '.join(unvalidated_targets)}"
        else:
            t_status = "pass"
            t_detail = f"All {len(targets)} target(s) passed connectivity validation."
        checks.append(
            {"check_id": "qa_config_validation", "status": t_status, "detail": t_detail}
        )

        # 4. Verification state consistency (HUMAN_CONFIRMED must have reviews; dual for High/Crit)
        findings = self._uow.list_findings(engagement_id=engagement_id, include_superseded=False)
        inconsistent: list[str] = []
        for f in findings:
            reviews = self._uow.list_human_reviews(f.id)
            if f.epistemic_stage == EpistemicStage.HUMAN_CONFIRMED:
                if not reviews or not any(
                    r.decision == HumanReviewState.CONFIRMED for r in reviews
                ):
                    inconsistent.append(f"{f.id[:8]}:confirmed_without_review")
                elif f.latest_risk_rating in _DUAL_RATINGS and not any(
                    r.is_dual_review for r in reviews
                ):
                    inconsistent.append(f"{f.id[:8]}:high_crit_missing_dual_review")
        checks.append(
            {
                "check_id": "qa_verification_consistency",
                "status": "fail" if inconsistent else "pass",
                "detail": (
                    f"Inconsistent verification state(s): {', '.join(inconsistent)}"
                    if inconsistent
                    else "All finding verification and dual-review states are consistent."
                ),
            }
        )

        # 5. Coverage transparency
        cov_rows = self._uow.list_coverage_records(
            engagement_id=engagement_id, run_id=run_id if run_ids else None
        )
        checks.append(
            {
                "check_id": "qa_coverage_transparency",
                "status": "pass" if cov_rows else "warn",
                "detail": (
                    f"{len(cov_rows)} coverage matrix record(s) persisted."
                    if cov_rows
                    else "No coverage matrix entries recorded — coverage gaps unquantified."
                ),
            }
        )

        # 6. Audit hash-chain integrity
        audit_ok, audit_cnt, audit_detail = self._audit.verify_chain()
        checks.append(
            {
                "check_id": "qa_audit_chain",
                "status": "pass" if audit_ok else "fail",
                "detail": (
                    f"Hash-chained audit log intact ({audit_cnt} events)."
                    if audit_ok
                    else f"AUDIT FAILURE: {audit_detail}"
                ),
            }
        )

        statuses = [c["status"] for c in checks]
        if "fail" in statuses:
            overall = "fail"
        elif "warn" in statuses:
            overall = "warn"
        else:
            overall = "pass"
        pass_weight = sum(1.0 if s == "pass" else (0.5 if s == "warn" else 0.0) for s in statuses)
        score = round((100.0 * pass_weight) / len(statuses), 1)
        now = utc_now()
        qa_id = new_id()

        if persist:
            self._uow.save_qa_report(
                qa_id=qa_id,
                engagement_id=engagement_id,
                run_id=run_id,
                overall_status=overall,
                score=score,
                checks_json=checks,
                evaluated_at=now,
            )
            self._audit.record(
                actor_id=actor_id,
                action="qa.evaluated",
                entity_type="qa_report",
                entity_id=qa_id,
                payload={
                    "engagement_id": engagement_id,
                    "run_id": run_id,
                    "overall_status": overall,
                    "score": score,
                },
            )
        return QAResult(
            qa_id=qa_id,
            engagement_id=engagement_id,
            run_id=run_id,
            overall_status=overall,
            score=score,
            checks=checks,
            evaluated_at=now.isoformat(),
        )

    def list_reports(self, *, engagement_id: str | None = None) -> list[dict[str, Any]]:
        return self._uow.list_qa_reports(engagement_id=engagement_id)
