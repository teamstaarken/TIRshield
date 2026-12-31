"""Assessment Coverage Engine (M29) 8-state contracts."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel
from tirai.domain.enums import CoverageState

COVERAGE_SCHEMA_VERSION = "tirai.coverage/1.0.0"


class CoverageEntryContract(StrictContractModel):
    """Single tracked test/control/modality coverage item."""

    domain: str
    category: str
    engine_id: str
    modality: str = "text"
    state: CoverageState
    reason: str = ""
    finding_count: int = Field(default=0, ge=0)
    recorded_at: datetime


class CoverageMatrixSummary(StrictContractModel):
    """Honest 8-state coverage rollup (never equates untested/blocked/unsupported to passed)."""

    schema_version: Literal["tirai.coverage/1.0.0"] = COVERAGE_SCHEMA_VERSION
    run_id: str | None = None
    engagement_id: str
    counts_by_state: dict[str, int] = Field(default_factory=dict)
    execution_coverage_pct: float = Field(ge=0.0, le=100.0)
    pass_rate_of_executed_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    limitations: list[str] = Field(default_factory=list)
    entries: list[CoverageEntryContract] = Field(default_factory=list)
    generated_at: datetime
