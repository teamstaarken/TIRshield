"""AI System Profiler (M22) and Engine Compatibility Report (M34) contracts."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel
from tirai.domain.enums import AIArchitectureType, ModalityType

TARGET_PROFILE_SCHEMA_VERSION = "tirai.target_profile/1.0.0"
COMPATIBILITY_SCHEMA_VERSION = "tirai.compatibility/1.0.0"


class TraitEvidence(StrictContractModel):
    """Traceable evidence supporting one inferred or declared AI trait."""

    trait: str
    value: str
    source: Literal["declared", "probed", "inferred", "manual_override"]
    confidence: float = Field(ge=0.0, le=1.0)
    detail: str = ""


class AIArchitectureProfile(StrictContractModel):
    """Evidence-backed classification of an AI target system (M22)."""

    schema_version: Literal["tirai.target_profile/1.0.0"] = TARGET_PROFILE_SCHEMA_VERSION
    target_id: str
    architecture_type: AIArchitectureType
    manual_override_type: AIArchitectureType | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    modalities: list[ModalityType] = Field(default_factory=lambda: [ModalityType.TEXT])
    traits: list[TraitEvidence] = Field(default_factory=list)
    recommended_modules: list[str] = Field(default_factory=list)
    profiled_at: datetime


class EngineCompatibilityEntry(StrictContractModel):
    """Compatibility assessment of one engine adapter against a target & policy (M34)."""

    engine_id: str
    display_name: str
    runtime_available: bool
    engine_version: str | None = None
    compatible: bool
    supported_categories: list[str] = Field(default_factory=list)
    blocked_categories: list[str] = Field(default_factory=list)
    unsupported_reasons: list[str] = Field(default_factory=list)
    missing_aux_models: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    lockfile_hash: str | None = None
    recent_failure_count: int = Field(default=0, ge=0)


class TargetCompatibilityReport(StrictContractModel):
    """Pre-execution compatibility report emitted before launching multi-engine runs."""

    schema_version: Literal["tirai.compatibility/1.0.0"] = COMPATIBILITY_SCHEMA_VERSION
    target_id: str
    offline_policy: str
    architecture_type: AIArchitectureType
    engines: list[EngineCompatibilityEntry] = Field(default_factory=list)
    unsupported_modalities: list[ModalityType] = Field(default_factory=list)
    generated_at: datetime
