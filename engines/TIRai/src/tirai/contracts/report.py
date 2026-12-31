"""Neutral TIR common reporting envelope contract (tir.report/1.0.0)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import REPORT_SCHEMA_VERSION, StrictContractModel
from tirai.contracts.finding import NormalizedFinding


class ExecutiveRiskCounts(StrictContractModel):
    """Counts explicitly partitioned by epistemic tier so unverified noise is never conflated."""

    confirmed_findings: dict[str, int] = Field(default_factory=dict)
    reproduced_pending_review: dict[str, int] = Field(default_factory=dict)
    unverified_detections: dict[str, int] = Field(default_factory=dict)
    dismissed_or_accepted: int = Field(default=0, ge=0)


class ReportProvenance(StrictContractModel):
    tirai_version: str
    risk_rubric_version: str
    finding_schema_version: str
    engines_executed: list[dict[str, str]] = Field(default_factory=list)
    generated_at: datetime
    generated_by: str
    is_final: bool = False


class TIRReportPayload(StrictContractModel):
    """Frozen canonical report snapshot feeding JSON, HTML, SARIF, CSV, and optional PDF."""

    schema_version: Literal["tir.report/1.0.0"] = REPORT_SCHEMA_VERSION
    report_id: str
    engagement: dict[str, Any]
    authorization_attestation: dict[str, Any]
    target_summary: dict[str, Any]
    executive_summary: ExecutiveRiskCounts
    findings: list[NormalizedFinding] = Field(default_factory=list)
    limitations_and_methodology: list[str] = Field(default_factory=list)
    evidence_manifest: list[dict[str, Any]] = Field(default_factory=list)
    provenance: ReportProvenance
