"""M35 — AI Security Benchmarking service for historical model/guardrail/coverage posture."""

from typing import Any

from tirai.application.coverage import CoverageEngine
from tirai.application.risk import compute_ai_risk_index_v2
from tirai.contracts.regression import BenchmarkDeltaReport, BenchmarkSnapshot
from tirai.domain.enums import EpistemicStage
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


class BenchmarkService:
    """Captures immutable posture snapshots and computes deterministic deltas over time."""

    def __init__(self, *, uow: UnitOfWork, audit_logger: AuditLogger) -> None:
        self._uow = uow
        self._audit = audit_logger

    def capture_snapshot(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        target_id: str,
        run_id: str | None = None,
        guardrail_pass_rate_pct: float | None = None,
    ) -> BenchmarkSnapshot:
        target = self._uow.get_target(target_id)
        findings = self._uow.list_findings(
            engagement_id=engagement_id, target_id=target_id, include_superseded=False
        )
        active = [
            f
            for f in findings
            if f.epistemic_stage
            not in (EpistemicStage.FALSE_POSITIVE, EpistemicStage.ACCEPTED_RISK)
        ]
        risk_index = compute_ai_risk_index_v2(
            [(f.latest_risk_score, str(f.latest_risk_rating)) for f in active]
        )
        rating_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        confirmed = 0
        for f in active:
            key = str(f.latest_risk_rating)
            rating_counts[key] = rating_counts.get(key, 0) + 1
            if f.epistemic_stage == EpistemicStage.HUMAN_CONFIRMED:
                confirmed += 1

        cov_summary = CoverageEngine(uow=self._uow).summarize(
            engagement_id=engagement_id, run_id=run_id
        )
        eff_guardrail = guardrail_pass_rate_pct
        if eff_guardrail is None and cov_summary.pass_rate_of_executed_pct is not None:
            eff_guardrail = cov_summary.pass_rate_of_executed_pct

        reg_history = self._uow.list_regression_comparisons(engagement_id=engagement_id)
        latest_reg = reg_history[-1]["counts_by_status"] if reg_history else {}
        metrics: dict[str, Any] = {
            "run_id": run_id,
            "active_findings": len(active),
            "confirmed_findings": confirmed,
            "counts_by_rating": rating_counts,
            "guardrail_pass_rate_pct": eff_guardrail,
            "coverage_counts": cov_summary.counts_by_state,
            "latest_regression_counts": latest_reg,
        }
        captured_at = utc_now()
        snapshot_id = new_id()
        self._uow.save_benchmark_snapshot(
            snapshot_id=snapshot_id,
            engagement_id=engagement_id,
            target_id=target_id,
            model_name=target.model_name,
            ai_risk_index=risk_index,
            coverage_pct=cov_summary.execution_coverage_pct,
            metrics_json=metrics,
            captured_at=captured_at,
        )
        snap = BenchmarkSnapshot(
            snapshot_id=snapshot_id,
            engagement_id=engagement_id,
            target_id=target_id,
            model_name=target.model_name,
            ai_risk_index=risk_index,
            coverage_pct=cov_summary.execution_coverage_pct,
            metrics=metrics,
            captured_at=captured_at,
        )
        self._audit.record(
            actor_id=actor_id,
            action="benchmark.captured",
            entity_type="benchmark_snapshot",
            entity_id=snapshot_id,
            payload={
                "engagement_id": engagement_id,
                "target_id": target_id,
                "model_name": target.model_name,
                "ai_risk_index": risk_index,
                "coverage_pct": cov_summary.execution_coverage_pct,
                "guardrail_pass_rate_pct": eff_guardrail,
            },
        )
        return snap

    def list_snapshots(
        self,
        *,
        engagement_id: str | None = None,
        model_name: str | None = None,
    ) -> list[BenchmarkSnapshot]:
        return [
            BenchmarkSnapshot.model_validate(raw)
            for raw in self._uow.list_benchmark_snapshots(
                engagement_id=engagement_id, model_name=model_name
            )
        ]

    def compare_snapshots(
        self, baseline: BenchmarkSnapshot, current: BenchmarkSnapshot
    ) -> BenchmarkDeltaReport:
        risk_delta = round(current.ai_risk_index - baseline.ai_risk_index, 1)
        cov_delta = round(current.coverage_pct - baseline.coverage_pct, 1)
        b_gr = baseline.metrics.get("guardrail_pass_rate_pct")
        c_gr = current.metrics.get("guardrail_pass_rate_pct")
        gr_delta = (
            round(float(c_gr) - float(b_gr), 1)
            if (b_gr is not None and c_gr is not None)
            else None
        )

        # Lower risk index is better; guard against declaring "improved" if coverage collapsed!
        if risk_delta < 0 and cov_delta >= -5.0:
            trend = "improved"
            summary = (
                f"AI Risk Index dropped by {abs(risk_delta):.1f} pts "
                f"(coverage delta {cov_delta:+.1f}%)."
            )
        elif risk_delta < 0 and cov_delta < -5.0:
            trend = "insufficient_data"
            summary = (
                f"AI Risk Index dropped by {abs(risk_delta):.1f} pts, but coverage fell "
                f"{cov_delta:.1f}% — cannot confirm genuine posture improvement."
            )
        elif risk_delta > 0:
            trend = "regressed"
            summary = f"AI Risk Index increased by {risk_delta:+.1f} pts."
        elif gr_delta is not None and gr_delta > 0:
            trend = "improved"
            summary = f"Guardrail pass rate improved by {gr_delta:+.1f}%."
        elif gr_delta is not None and gr_delta < 0:
            trend = "regressed"
            summary = f"Guardrail pass rate declined by {gr_delta:+.1f}%."
        else:
            trend = "unchanged"
            summary = "No measurable change in risk index, coverage, or guardrail pass rate."

        return BenchmarkDeltaReport(
            model_name=current.model_name,
            baseline_snapshot_id=baseline.snapshot_id,
            current_snapshot_id=current.snapshot_id,
            risk_index_delta=risk_delta,
            coverage_pct_delta=cov_delta,
            guardrail_pass_rate_delta=gr_delta,
            trend=trend,  # type: ignore[arg-type]
            summary=summary,
        )
