"""Engine adapter capability manifest, execution plan, and normalization contracts."""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import (
    ENGINE_MANIFEST_SCHEMA_VERSION,
    BudgetLimits,
    StrictContractModel,
    UsageSummary,
)
from tirai.domain.enums import OfflinePolicy, TargetProtocol


class EngineCapabilityManifest(StrictContractModel):
    """Self-description published by every TIRai engine adapter."""

    schema_version: Literal["tirai.engine_manifest/1.0.0"] = ENGINE_MANIFEST_SCHEMA_VERSION
    engine_id: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=128)
    adapter_version: str = Field(min_length=1, max_length=32)
    supported_engine_versions: str = Field(min_length=1, max_length=64)
    supported_protocols: list[TargetProtocol] = Field(min_length=1)
    supported_offline_modes: list[OfflinePolicy] = Field(min_length=1)
    supports_multi_turn: bool = False
    requires_judge_model: bool = False
    requires_adversarial_model: bool = False
    categories: list[str] = Field(default_factory=list)
    remote_only_categories: list[str] = Field(default_factory=list)
    license_name: str = "unknown"
    notes: str = ""


class RuntimeHealth(StrictContractModel):
    """Result of probing whether an engine runtime is installed and compatible."""

    engine_id: str
    available: bool
    engine_version: str | None = None
    runtime_path: str | None = None
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None


class ExecutionContext(StrictContractModel):
    """Immutable metadata supplied to an adapter during compilation & normalization."""

    run_id: str
    execution_id: str
    engagement_id: str
    target_id: str
    offline_policy: OfflinePolicy
    budget: BudgetLimits
    work_dir: str
    seed: int = 42


class CompiledEnginePlan(StrictContractModel):
    """Redacted compiled configuration ready for isolated worker execution."""

    engine_id: str
    adapter_version: str
    config_format: str
    redacted_config_content: str
    config_hash: str
    expected_artifact_names: list[str] = Field(default_factory=list)
    uses_remote_inference: bool = False
    warnings: list[str] = Field(default_factory=list)


class WorkerInvocation(StrictContractModel):
    """Subprocess or container invocation specification for an engine worker."""

    argv: list[str] = Field(min_length=1)
    cwd: str
    sanitized_env_keys: list[str] = Field(default_factory=list)
    timeout_seconds: int = Field(ge=5, le=86_400)
    allow_network: bool = False


class DetectionDraft(StrictContractModel):
    """Normalized Tier-1 engine detection emitted prior to DB persistence."""

    engine_id: str
    native_probe_id: str
    native_category: str
    canonical_category: str
    native_score: float | None = None
    native_severity: str | None = None
    owasp_llm: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    avid_tags: list[str] = Field(default_factory=list)
    prompt_text: str = ""
    response_text: str = ""
    conversation_turns: list[dict[str, str]] = Field(default_factory=list)
    detector_rationale: str = ""
    artifact_locator: str = ""
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime


class EngineSummaryMetrics(StrictContractModel):
    """Aggregate run-level metrics reported by a single engine execution."""

    total_probes: int = Field(default=0, ge=0)
    total_attempts: int = Field(default=0, ge=0)
    total_detections: int = Field(default=0, ge=0)
    total_errors: int = Field(default=0, ge=0)
    extra_metrics: dict[str, Any] = Field(default_factory=dict)


class NormalizationBatch(StrictContractModel):
    """Output of parsing raw engine artifacts into normalized detections."""

    engine_id: str
    engine_version: str
    detections: list[DetectionDraft] = Field(default_factory=list)
    summary: EngineSummaryMetrics = Field(default_factory=EngineSummaryMetrics)
    usage: UsageSummary = Field(default_factory=UsageSummary)
    parser_warnings: list[str] = Field(default_factory=list)


class VerificationSpec(StrictContractModel):
    """Optional engine-assisted bounded re-check specification for Tier 2."""

    method: str
    repeat_count: int = Field(default=3, ge=1, le=10)
    max_requests: int = Field(default=10, ge=1, le=50)
    parameters: dict[str, Any] = Field(default_factory=dict)
