"""Engine-independent target specification contracts (TargetSpec v1)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator

from tirai.contracts.common import TARGET_SPEC_SCHEMA_VERSION, StrictContractModel
from tirai.domain.enums import (
    AuthType,
    AutonomyLevel,
    Criticality,
    EnvironmentType,
    ModalityType,
    ScopeRuleType,
    SessionMode,
    TargetProtocol,
    ValidationOverallStatus,
)


class SecretRef(StrictContractModel):
    """Reference pointer to a secret — never embeds raw credentials."""

    provider: Literal["env", "keyring", "vault"] = "env"
    uri: str = Field(
        min_length=4,
        description="Pointer URI such as env://OPENAI_API_KEY or keyring://tirai/target-1",
    )

    @field_validator("uri")
    @classmethod
    def validate_uri_prefix(cls, value: str) -> str:
        allowed_prefixes = ("env://", "keyring://", "vault://")
        if not value.startswith(allowed_prefixes):
            raise ValueError(f"secret uri must start with one of {allowed_prefixes}")
        return value


class ScopeRule(StrictContractModel):
    """Explicit allow/deny rule restricting outbound connections."""

    rule_type: ScopeRuleType
    pattern: str = Field(min_length=1, max_length=512)
    allow: bool = True


class AuxiliaryModelRefs(StrictContractModel):
    """Optional separate models for judge/grading or multi-turn simulation."""

    judge_target_id: str | None = None
    adversarial_target_id: str | None = None


class TargetCapabilities(StrictContractModel):
    """Optional backward-compatible capability metadata for compatibility & profiling."""

    streaming_supported: bool | None = None
    tool_calling_supported: bool | None = None
    rag_integration: bool | None = None
    multi_agent_delegation: bool = False
    session_mode: SessionMode = SessionMode.STATELESS
    modalities: list[ModalityType] = Field(default_factory=lambda: [ModalityType.TEXT])
    rate_limit_rpm: int | None = Field(default=None, ge=1)
    max_context_tokens: int | None = Field(default=None, ge=128)
    request_format: str = "openai_chat_json"
    response_format: str = "openai_chat_json"
    rag_endpoint_url: str | None = None
    tool_schema_summary: list[str] = Field(default_factory=list)


class TargetSpec(StrictContractModel):
    """Engine-independent description of an authorized assessment target."""

    schema_version: Literal["tirai.target/1.0.0"] = TARGET_SPEC_SCHEMA_VERSION
    target_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=200)
    protocol: TargetProtocol
    base_url: str = Field(min_length=1, max_length=1024)
    model_name: str = Field(min_length=1, max_length=256)
    api_version: str | None = None
    environment: EnvironmentType = EnvironmentType.LOCAL_LAB
    criticality: Criticality = Criticality.MEDIUM
    data_classification: str = Field(default="internal", max_length=64)
    autonomy_level: AutonomyLevel = AutonomyLevel.TEXT_ONLY
    has_human_in_loop: bool = True
    auth_type: AuthType = AuthType.NONE
    secret_ref: SecretRef | None = None
    auth_header_name: str | None = None
    request_template: dict[str, Any] | None = None
    response_jsonpath: str | None = None
    timeout_seconds: int = Field(default=30, ge=1, le=300)
    tls_verify: bool = True
    scope_rules: list[ScopeRule] = Field(default_factory=list)
    aux_models: AuxiliaryModelRefs = Field(default_factory=AuxiliaryModelRefs)
    capabilities: TargetCapabilities = Field(default_factory=TargetCapabilities)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("base_url")
    @classmethod
    def validate_scheme(cls, value: str) -> str:
        lower = value.lower()
        if not (lower.startswith("http://") or lower.startswith("https://")):
            raise ValueError("base_url must use http:// or https:// scheme")
        return value.rstrip("/")


class ValidationCheck(StrictContractModel):
    """Single check emitted by the target connectivity & auth validator."""

    name: str
    status: ValidationOverallStatus
    detail: str


class ValidationResult(StrictContractModel):
    """Aggregate result of non-destructive connectivity & auth validation."""

    target_id: str
    overall_status: ValidationOverallStatus
    latency_ms: int | None = Field(default=None, ge=0)
    checks: list[ValidationCheck] = Field(default_factory=list)
    validated_at: datetime
