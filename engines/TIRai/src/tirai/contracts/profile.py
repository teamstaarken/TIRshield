"""Assessment profile contracts."""

from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import PROFILE_SCHEMA_VERSION, BudgetLimits, StrictContractModel


class EngineProfileSelection(StrictContractModel):
    """Engine-specific slice of an AssessmentProfile."""

    engine_id: str = Field(min_length=1, max_length=64)
    enabled: bool = True
    categories: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)
    requires_remote_inference: bool = False


class AssessmentProfile(StrictContractModel):
    """Reusable assessment profile mapped onto one or more engine adapters."""

    schema_version: Literal["tirai.profile/1.0.0"] = PROFILE_SCHEMA_VERSION
    profile_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(default="1.0.0", min_length=1, max_length=32)
    description: str = ""
    offline_compatible: bool = True
    engines: list[EngineProfileSelection] = Field(min_length=1)
    budget_defaults: BudgetLimits = Field(default_factory=BudgetLimits)
