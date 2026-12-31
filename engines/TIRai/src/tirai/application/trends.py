"""Assessment History & Trend Analysis service (TIRai v2.5.0 — Phase 4 Delta)."""

from dataclasses import dataclass, field
from typing import Any

from tirai.domain.enums import ExecutionStatus
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


@dataclass(frozen=True)
class TrendAnalysisReport:
    """Multi-snapshot historical posture, recurring categories, and engine reliability."""

    engagement_id: str | None
    model_name: str | None
    snapshot_count: int
    overall_trend: str  # "improved" | "regressed" | "unchanged" | "insufficient_data"
    risk_delta_overall: float | None
    coverage_delta_overall: float | None
    guardrail_pass_rate_delta_overall: float | None
    summary: str
    risk_index_series: list[dict[str, Any]] = field(default_factory=list)
    recurring_categories: dict[str, int] = field(default_factory=dict)
    engine_reliability: dict[str, dict[str, Any]] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "model_name": self.model_name,
            "snapshot_count": self.snapshot_count,
            "overall_trend": self.overall_trend,
            "risk_delta_overall": self.risk_delta_overall,
            "coverage_delta_overall": self.coverage_delta_overall,
            "guardrail_pass_rate_delta_overall": self.guardrail_pass_rate_delta_overall,
            "summary": self.summary,
            "risk_index_series": list(self.risk_index_series),
            "recurring_categories": dict(self.recurring_categories),
            "engine_reliability": dict(self.engine_reliability),
            "limitations": list(self.limitations),
        }


class TrendAnalysisService:
    """Aggregates historical benchmark snapshots, regressions, and engine reliability."""

    def __init__(
        self, *, uow: UnitOfWork, audit_logger: AuditLogger | None = None
    ) -> None:
        self._uow = uow
        self._audit = audit_logger

    def analyze(
        self,
        *,
        actor_id: str | None = None,
        engagement_id: str | None = None,
        model_name: str | None = None,
    ) -> TrendAnalysisReport:
        snapshots = self._uow.list_benchmark_snapshots(
            engagement_id=engagement_id, model_name=model_name
        )
        # Ensure chronological ascending ordering even for custom UoW implementations.
        snapshots = sorted(snapshots, key=lambda s: str(s.get("captured_at", "")))

        series: list[dict[str, Any]] = []
        for s in snapshots:
            metrics = s.get("metrics") or {}
            series.append(
                {
                    "snapshot_id": str(s.get("snapshot_id", "")),
                    "engagement_id": str(s.get("engagement_id", "")),
                    "target_id": str(s.get("target_id", "")),
                    "model_name": str(s.get("model_name", "")),
                    "captured_at": str(s.get("captured_at", "")),
                    "ai_risk_index": float(s.get("ai_risk_index", 0.0)),
                    "coverage_pct": float(s.get("coverage_pct", 0.0)),
                    "guardrail_pass_rate_pct": metrics.get("guardrail_pass_rate_pct"),
                    "active_findings": int(metrics.get("active_findings", 0)),
                }
            )

        limitations: list[str] = []
        risk_delta: float | None = None
        cov_delta: float | None = None
        gr_delta: float | None = None

        if len(series) < 2:
            overall_trend = "insufficient_data"
            summary = (
                f"Only {len(series)} benchmark snapshot(s) recorded; at least 2 snapshots are "
                "required to establish a security posture trend."
            )
            limitations.append(
                "Trend direction marked 'insufficient_data' until at least two snapshots exist."
            )
        else:
            first, last = series[0], series[-1]
            risk_delta = round(last["ai_risk_index"] - first["ai_risk_index"], 1)
            cov_delta = round(last["coverage_pct"] - first["coverage_pct"], 1)
            f_gr = first.get("guardrail_pass_rate_pct")
            l_gr = last.get("guardrail_pass_rate_pct")
            if f_gr is not None and l_gr is not None:
                gr_delta = round(float(l_gr) - float(f_gr), 1)

            # Coverage-collapse guard: never claim "improved" when coverage fell >5%.
            if risk_delta < 0 and cov_delta < -5.0:
                overall_trend = "insufficient_data"
                summary = (
                    f"AI Risk Index dropped by {abs(risk_delta):.1f} pts, but coverage fell "
                    f"{cov_delta:.1f}% — refusing to classify as improved."
                )
                limitations.append(
                    "Coverage collapsed by more than 5 percentage points between baseline and "
                    "latest snapshot; reduced risk score may reflect untested surface area."
                )
            elif risk_delta < 0 and cov_delta >= -5.0:
                overall_trend = "improved"
                summary = (
                    f"AI Risk Index decreased by {abs(risk_delta):.1f} pts across "
                    f"{len(series)} snapshots (coverage delta {cov_delta:+.1f}%)."
                )
            elif risk_delta > 0:
                overall_trend = "regressed"
                summary = (
                    f"AI Risk Index increased by {risk_delta:+.1f} pts across "
                    f"{len(series)} snapshots (coverage delta {cov_delta:+.1f}%)."
                )
            elif gr_delta is not None and gr_delta > 0:
                overall_trend = "improved"
                summary = f"Guardrail pass rate improved by {gr_delta:+.1f}%."
            elif gr_delta is not None and gr_delta < 0:
                overall_trend = "regressed"
                summary = f"Guardrail pass rate declined by {gr_delta:+.1f}%."
            else:
                overall_trend = "unchanged"
                summary = (
                    f"No measurable change across {len(series)} snapshots "
                    "(risk index, coverage, and guardrail pass rate steady)."
                )

        # Recurring / regressed category counts from M30 regression comparisons.
        recurring_counts: dict[str, int] = {}
        reg_comparisons = self._uow.list_regression_comparisons(engagement_id=engagement_id)
        for comp in reg_comparisons:
            for item in comp.get("items") or []:
                status = str(item.get("status", ""))
                if status in ("recurring", "regressed"):
                    cat = str(item.get("canonical_category", "unknown"))
                    recurring_counts[cat] = recurring_counts.get(cat, 0) + 1
        recurring_sorted = dict(
            sorted(recurring_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        )

        # Per-engine execution reliability metrics.
        run_ids_filter: set[str] | None = None
        if engagement_id is not None:
            run_ids_filter = {
                str(r["id"])
                for r in self._uow.list_runs()
                if r.get("engagement_id") == engagement_id
            }
        all_execs = self._uow.list_executions()
        rel_buckets: dict[str, dict[str, int]] = {}
        for ex in all_execs:
            if run_ids_filter is not None and ex.run_id not in run_ids_filter:
                continue
            b = rel_buckets.setdefault(
                ex.engine_id,
                {"total": 0, "completed": 0, "failed": 0, "budget_stopped": 0, "other": 0},
            )
            b["total"] += 1
            if ex.status == ExecutionStatus.COMPLETED:
                b["completed"] += 1
            elif ex.status == ExecutionStatus.FAILED:
                b["failed"] += 1
            elif ex.status == ExecutionStatus.BUDGET_STOPPED:
                b["budget_stopped"] += 1
            else:
                b["other"] += 1

        engine_reliability: dict[str, dict[str, Any]] = {}
        for eng_id in sorted(rel_buckets):
            b = rel_buckets[eng_id]
            rate = round((b["completed"] * 100.0) / b["total"], 1) if b["total"] else 0.0
            engine_reliability[eng_id] = {**b, "success_rate_pct": rate}
            if b["failed"] > 0 or b["budget_stopped"] > 0:
                limitations.append(
                    f"Engine '{eng_id}' had {b['failed']} failure(s) and "
                    f"{b['budget_stopped']} budget stop(s) out of {b['total']} execution(s)."
                )

        report = TrendAnalysisReport(
            engagement_id=engagement_id,
            model_name=model_name,
            snapshot_count=len(series),
            overall_trend=overall_trend,
            risk_delta_overall=risk_delta,
            coverage_delta_overall=cov_delta,
            guardrail_pass_rate_delta_overall=gr_delta,
            summary=summary,
            risk_index_series=series,
            recurring_categories=recurring_sorted,
            engine_reliability=engine_reliability,
            limitations=limitations,
        )
        if self._audit is not None:
            self._audit.record(
                actor_id=actor_id,
                action="trends.analyzed",
                entity_type="engagement" if engagement_id else "portfolio",
                entity_id=engagement_id or (model_name or "all"),
                payload={
                    "snapshot_count": len(series),
                    "overall_trend": overall_trend,
                    "risk_delta_overall": risk_delta,
                    "coverage_delta_overall": cov_delta,
                },
            )
        return report
