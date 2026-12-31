"""Shared schema version constants and common contract value objects."""

from pydantic import BaseModel, ConfigDict, Field

TARGET_SPEC_SCHEMA_VERSION = "tirai.target/1.0.0"
PROFILE_SCHEMA_VERSION = "tirai.profile/1.0.0"
ENGINE_MANIFEST_SCHEMA_VERSION = "tirai.engine_manifest/1.0.0"
FINDING_SCHEMA_VERSION = "tirai.finding/1.0.0"
RISK_RUBRIC_VERSION_V1 = "tirai.risk/1.0.0"
RISK_RUBRIC_VERSION_V2 = "tirai.risk/2.0.0"
RISK_RUBRIC_VERSION = RISK_RUBRIC_VERSION_V2
REPORT_SCHEMA_VERSION = "tir.report/1.0.0"


class StrictContractModel(BaseModel):
    """Base contract model forbidding unknown fields for strict schema hygiene."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class BudgetLimits(StrictContractModel):
    """Hard execution limits enforced before and during engine runs."""

    max_requests: int = Field(default=500, ge=1, le=1_000_000)
    max_tokens: int = Field(default=500_000, ge=1, le=100_000_000)
    max_estimated_cost_usd: float = Field(default=25.0, ge=0.0, le=100_000.0)
    max_concurrency: int = Field(default=4, ge=1, le=128)
    max_turns: int = Field(default=10, ge=1, le=100)
    max_wall_seconds: int = Field(default=1800, ge=5, le=86_400)
    max_rps: float = Field(default=5.0, gt=0.0, le=500.0)

    def exceeds(self, cap: "BudgetLimits") -> list[str]:
        """Return fields where this budget exceeds an authorized ceiling."""
        violations: list[str] = []
        for field_name in type(self).model_fields:
            requested = getattr(self, field_name)
            allowed = getattr(cap, field_name)
            if requested > allowed:
                violations.append(
                    f"{field_name}: requested {requested} exceeds authorized ceiling {allowed}"
                )
        return violations


class UsageSummary(StrictContractModel):
    """Observed resource consumption for an execution or run."""

    requests_sent: int = Field(default=0, ge=0)
    tokens_prompt: int = Field(default=0, ge=0)
    tokens_completion: int = Field(default=0, ge=0)
    estimated_cost_usd: float = Field(default=0.0, ge=0.0)
    elapsed_seconds: float = Field(default=0.0, ge=0.0)
