"""M30 — Remediation & Regression Engine preserving finding identities and historical evidence."""

from dataclasses import dataclass, field

from tirai.application.correlation import compute_lineage_key
from tirai.contracts.regression import RegressionComparisonReport, RegressionItem
from tirai.domain.enums import ExecutionStatus, HumanReviewState
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


@dataclass
class _LineageBucket:
    canonical_category: str
    finding_ids: list[str] = field(default_factory=list)
    engines: set[str] = field(default_factory=set)


class RegressionService:
    """Compares baseline and retest runs without falsely marking incomplete retests resolved."""

    def __init__(self, *, uow: UnitOfWork, audit_logger: AuditLogger) -> None:
        self._uow = uow
        self._audit = audit_logger

    def _collect_run_lineages(
        self, *, engagement_id: str, run_id: str
    ) -> tuple[dict[str, _LineageBucket], set[str], list[str]]:
        execs = self._uow.list_executions(run_id=run_id)
        exec_ids = {e.id for e in execs}
        exec_engine = {e.id: e.engine_id for e in execs}
        completed_engines = {
            e.engine_id for e in execs if e.status == ExecutionStatus.COMPLETED
        }
        incomplete_engines = sorted(
            {e.engine_id for e in execs if e.status != ExecutionStatus.COMPLETED}
        )

        # Map detection ID -> finding IDs (active, non-false-positive).
        findings = self._uow.list_findings(engagement_id=engagement_id, include_superseded=False)
        finding_by_id = {f.id: f for f in findings}
        det_to_findings: dict[str, list[str]] = {}
        for lnk in self._uow.list_all_links(engagement_id=engagement_id):
            f = finding_by_id.get(lnk.finding_id)
            if f is None or f.human_review_state == HumanReviewState.FALSE_POSITIVE:
                continue
            det_to_findings.setdefault(lnk.detection_id, []).append(f.id)

        buckets: dict[str, _LineageBucket] = {}
        for det in self._uow.list_detection_records(engagement_id=engagement_id):
            if det.execution_id not in exec_ids:
                continue
            key = compute_lineage_key(det.target_id, det.canonical_category, det.prompt_fingerprint)
            bucket = buckets.setdefault(
                key, _LineageBucket(canonical_category=det.canonical_category)
            )
            bucket.engines.add(exec_engine.get(det.execution_id, det.engine_id))
            linked_fids = det_to_findings.get(det.id, [])
            for fid in linked_fids:
                f_obj = finding_by_id[fid]
                if f_obj.lineage_key:
                    # Prefer explicit finding lineage_key when already computed by M32.
                    pass
                if fid not in bucket.finding_ids:
                    bucket.finding_ids.append(fid)

        # If a run had detections that were never correlated into Findings, keep lineage intact.
        return buckets, completed_engines, incomplete_engines

    def _prior_resolved_keys(self, engagement_id: str) -> set[str]:
        resolved: set[str] = set()
        for raw in self._uow.list_regression_comparisons(engagement_id=engagement_id):
            for item in raw.get("items", []):
                if item.get("status") == "resolved" and item.get("lineage_key"):
                    resolved.add(str(item["lineage_key"]))
        return resolved

    def compare_runs(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        baseline_run_id: str,
        retest_run_id: str,
    ) -> RegressionComparisonReport:
        base_buckets, _base_done, _base_inc = self._collect_run_lineages(
            engagement_id=engagement_id, run_id=baseline_run_id
        )
        retest_buckets, retest_done, retest_inc = self._collect_run_lineages(
            engagement_id=engagement_id, run_id=retest_run_id
        )
        previously_resolved = self._prior_resolved_keys(engagement_id)

        all_keys = sorted(set(base_buckets) | set(retest_buckets))
        counts: dict[str, int] = {
            "resolved": 0,
            "recurring": 0,
            "new": 0,
            "regressed": 0,
            "retest_incomplete": 0,
        }
        items: list[RegressionItem] = []

        for key in all_keys:
            in_base = base_buckets.get(key)
            in_retest = retest_buckets.get(key)

            if in_base is not None and in_retest is not None:
                status = "recurring"
                rationale = "Finding lineage reproduced in both baseline and retest runs."
            elif in_base is not None and in_retest is None:
                # Never mark resolved unless every baseline engine completed in the retest run!
                missing_or_incomplete = sorted(
                    eng for eng in in_base.engines if eng not in retest_done
                )
                if missing_or_incomplete:
                    status = "retest_incomplete"
                    rationale = (
                        f"Absent from retest, but engine(s) {missing_or_incomplete} did not "
                        "complete cleanly — NOT marked resolved."
                    )
                else:
                    status = "resolved"
                    rationale = (
                        "Absent after full retest completion across baseline engine(s); "
                        "original finding identity and evidence remain archived."
                    )
            else:
                assert in_retest is not None
                if key in previously_resolved:
                    status = "regressed"
                    rationale = (
                        "Previously resolved lineage re-appeared in this retest run (regression)."
                    )
                else:
                    status = "new"
                    rationale = "Newly observed finding lineage not present in baseline run."

            counts[status] += 1
            cat = (in_retest or in_base).canonical_category  # type: ignore[union-attr]
            items.append(
                RegressionItem(
                    lineage_key=key,
                    canonical_category=cat,
                    status=status,  # type: ignore[arg-type]
                    baseline_finding_ids=sorted(in_base.finding_ids) if in_base else [],
                    retest_finding_ids=sorted(in_retest.finding_ids) if in_retest else [],
                    engines_baseline=sorted(in_base.engines) if in_base else [],
                    engines_retest=sorted(in_retest.engines) if in_retest else [],
                    rationale=rationale,
                )
            )

        retest_complete = len(retest_inc) == 0 and counts["retest_incomplete"] == 0
        limitations: list[str] = []
        if retest_inc:
            limitations.append(
                f"Retest run had incomplete engine execution(s): {', '.join(retest_inc)}."
            )
        if counts["retest_incomplete"] > 0:
            limitations.append(
                f"{counts['retest_incomplete']} baseline item(s) marked retest_incomplete "
                "and NOT treated as resolved."
            )

        compared_at = utc_now()
        comparison_id = new_id()
        report = RegressionComparisonReport(
            comparison_id=comparison_id,
            engagement_id=engagement_id,
            baseline_run_id=baseline_run_id,
            retest_run_id=retest_run_id,
            counts_by_status=counts,
            retest_complete=retest_complete,
            incomplete_engines=retest_inc,
            items=items,
            limitations=limitations,
            compared_at=compared_at,
        )
        self._uow.save_regression_comparison(
            comparison_id=comparison_id,
            engagement_id=engagement_id,
            baseline_run_id=baseline_run_id,
            retest_run_id=retest_run_id,
            summary_json=report.model_dump(mode="json"),
            compared_at=compared_at,
        )
        self._audit.record(
            actor_id=actor_id,
            action="regression.compared",
            entity_type="engagement",
            entity_id=engagement_id,
            payload={
                "comparison_id": comparison_id,
                "baseline_run_id": baseline_run_id,
                "retest_run_id": retest_run_id,
                "counts_by_status": counts,
                "retest_complete": retest_complete,
            },
        )
        return report

    def list_comparisons(self, *, engagement_id: str) -> list[RegressionComparisonReport]:
        return [
            RegressionComparisonReport.model_validate(raw)
            for raw in self._uow.list_regression_comparisons(engagement_id=engagement_id)
        ]
