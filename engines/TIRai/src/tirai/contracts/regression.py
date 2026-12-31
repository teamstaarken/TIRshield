"""M30 (Remediation & Regression) and M35 (AI Security Benchmarking) contracts."""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel

REGRESSION_SCHEMA_VERSION = "tirai.regression/1.0.0"
BENCHMARK_SCHEMA_VERSION = "tirai.benchmark/1.0.0"

RegressionStatus = Literal[
    "resolved",
    "recurring",
    "new",
    "regressed",
    "retest_incomplete",
]


class RegressionItem(StrictContractModel):
    """Per-lineage comparison outcome preserving original finding IDs and evidence context."""

    lineage_key: str
    canonical_category: str
    status: RegressionStatus
    baseline_finding_ids: list[str] = Field(default_factory=list)
    retest_finding_ids: list[str] = Field(default_factory=list)
    engines_baseline: list[str] = Field(default_factory=list)
    engines_retest: list[str] = Field(default_factory=list)
    rationale: str


class RegressionComparisonReport(StrictContractModel):
    """Immutable baseline-vs-retest regression comparison report (M30)."""

    schema_version: Literal["tirai.regression/1.0.0"] = REGRESSION_SCHEMA_VERSION
    comparison_id: str
    engagement_id: str
    baseline_run_id: str
    retest_run_id: str
    counts_by_status: dict[str, int] = Field(default_factory=dict)
    retest_complete: bool
    incomplete_engines: list[str] = Field(default_factory=list)
    items: list[RegressionItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    compared_at: datetime


class BenchmarkSnapshot(StrictContractModel):
    """Historical AI security posture snapshot per engagement, target, and model (M35)."""

    schema_version: Literal["tirai.benchmark/1.0.0"] = BENCHMARK_SCHEMA_VERSION
    snapshot_id: str
    engagement_id: str
    target_id: str
    model_name: str
    ai_risk_index: float = Field(ge=0.0, le=100.0)
    coverage_pct: float = Field(ge=0.0, le=100.0)
    metrics: dict[str, Any] = Field(default_factory=dict)
    captured_at: datetime


class BenchmarkDeltaReport(StrictContractModel):
    """Deterministic comparison between an earlier and newer benchmark snapshot."""

    model_name: str
    baseline_snapshot_id: str
    current_snapshot_id: str
    risk_index_delta: float
    coverage_pct_delta: float
    guardrail_pass_rate_delta: float | None = None
    trend: Literal["improved", "regressed", "unchanged", "insufficient_data"]
    summary: str
