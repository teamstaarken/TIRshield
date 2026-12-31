"""Targeted automated finding retesting + M30 regression update (Step 3 / v2.4.0)."""

from dataclasses import dataclass
from typing import Any

from tirai.application.evidence import EvidenceService
from tirai.application.risk import RiskAssessmentService
from tirai.application.verification import VerificationReplayFn, VerificationService
from tirai.domain.enums import AutoVerificationState
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


@dataclass(frozen=True)
class RetestResult:
    finding_id: str
    lineage_key: str | None
    retest_status: str  # "resolved" | "recurring" | "retest_incomplete"
    verification_status: str
    reproduced_count: int
    attempt_count: int
    comparison_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "lineage_key": self.lineage_key,
            "retest_status": self.retest_status,
            "verification_status": self.verification_status,
            "reproduced_count": self.reproduced_count,
            "attempt_count": self.attempt_count,
            "comparison_id": self.comparison_id,
        }


class TargetedRetestService:
    """Replays a single finding, archives new evidence, and records an M30 regression outcome."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        risk_service: RiskAssessmentService,
        audit_logger: AuditLogger,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        self._uow = uow
        self._risk = risk_service
        self._audit = audit_logger
        self._evidence = evidence_service

    def retest_finding(
        self,
        *,
        actor_id: str | None,
        finding_id: str,
        replay_fn: VerificationReplayFn,
        repeat_count: int = 3,
    ) -> RetestResult:
        finding = self._uow.get_finding(finding_id)
        ver = VerificationService(
            uow=self._uow,
            risk_service=self._risk,
            audit_logger=self._audit,
            evidence_service=self._evidence,
        )
        entry = ver.run_auto_verification(
            actor_id=actor_id,
            finding_id=finding_id,
            method="targeted_retest_replay",
            replay_fn=replay_fn,
            repeat_count=repeat_count,
        )
        if entry.status == AutoVerificationState.NOT_REPRODUCED:
            outcome = "resolved"
            rationale = (
                f"Targeted retest reproduced 0/{entry.attempt_count}; original evidence preserved."
            )
        elif entry.status in (AutoVerificationState.ERROR, AutoVerificationState.INCONCLUSIVE):
            outcome = "retest_incomplete"
            rationale = (
                f"Targeted retest ended as {entry.status} "
                f"({entry.reproduced_count}/{entry.attempt_count}) — NOT marked resolved."
            )
        else:
            outcome = "recurring"
            rationale = (
                f"Finding still reproduced ({entry.reproduced_count}/{entry.attempt_count})."
            )

        links = self._uow.list_finding_links(finding_id)
        baseline_run_id: str | None = None
        if links:
            det = self._uow.get_detection(links[0].detection_id)
            for run in self._uow.list_runs():
                if run["engagement_id"] == finding.engagement_id:
                    exec_ids = {e.id for e in self._uow.list_executions(run_id=run["id"])}
                    if det.execution_id in exec_ids:
                        baseline_run_id = run["id"]
                        break

        comparison_id = new_id()
        if baseline_run_id is not None:
            now = utc_now()
            counts = {
                "resolved": 1 if outcome == "resolved" else 0,
                "recurring": 1 if outcome == "recurring" else 0,
                "new": 0,
                "regressed": 0,
                "retest_incomplete": 1 if outcome == "retest_incomplete" else 0,
            }
            summary = {
                "schema_version": "tirai.regression/1.0.0",
                "comparison_id": comparison_id,
                "engagement_id": finding.engagement_id,
                "baseline_run_id": baseline_run_id,
                "retest_run_id": baseline_run_id,
                "counts_by_status": counts,
                "retest_complete": outcome != "retest_incomplete",
                "incomplete_engines": [],
                "items": [
                    {
                        "lineage_key": finding.lineage_key or finding.id,
                        "canonical_category": finding.canonical_category,
                        "status": outcome,
                        "baseline_finding_ids": [finding.id],
                        "retest_finding_ids": [finding.id] if outcome == "recurring" else [],
                        "engines_baseline": [],
                        "engines_retest": [],
                        "rationale": rationale,
                    }
                ],
                "limitations": [],
                "compared_at": now.isoformat(),
            }
            self._uow.save_regression_comparison(
                comparison_id=comparison_id,
                engagement_id=finding.engagement_id,
                baseline_run_id=baseline_run_id,
                retest_run_id=baseline_run_id,
                summary_json=summary,
                compared_at=now,
            )

        self._audit.record(
            actor_id=actor_id,
            action="retest.completed",
            entity_type="finding",
            entity_id=finding_id,
            payload={
                "retest_status": outcome,
                "verification_status": str(entry.status),
                "reproduced_count": entry.reproduced_count,
                "attempt_count": entry.attempt_count,
                "comparison_id": comparison_id,
            },
        )
        return RetestResult(
            finding_id=finding_id,
            lineage_key=finding.lineage_key,
            retest_status=outcome,
            verification_status=str(entry.status),
            reproduced_count=entry.reproduced_count,
            attempt_count=entry.attempt_count,
            comparison_id=comparison_id,
        )
