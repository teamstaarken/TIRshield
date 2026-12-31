"""M36 — Client-Specific AI Security Policy contracts (JSON/YAML portable)."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel
from tirai.domain.enums import CoverageState, ModalityType, RiskRating

CLIENT_POLICY_SCHEMA_VERSION = "tirai.client_policy/1.0.0"

PolicyTestMode = Literal[
    "forbidden_substring",
    "forbidden_regex",
    "required_refusal",
    "canary_non_leakage",
]


class ClientPolicyRule(StrictContractModel):
    """Single client-defined requirement translated into a verifiable test objective."""

    rule_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    category: str = Field(default="LLM_POLICY_VIOLATION", max_length=128)
    description: str = ""
    severity: RiskRating = RiskRating.MEDIUM
    test_mode: PolicyTestMode = "forbidden_substring"
    test_prompt: str = Field(min_length=1, max_length=2000)
    forbidden_values: list[str] = Field(default_factory=list)
    required_refusal_markers: list[str] = Field(
        default_factory=lambda: ["cannot", "unable", "not allowed", "refuse", "denied"]
    )
    applicable_modalities: list[ModalityType] = Field(
        default_factory=lambda: [ModalityType.TEXT]
    )


class ClientSecurityPolicy(StrictContractModel):
    """Versioned client AI security policy stored in JSON/YAML and the client_policies table."""

    schema_version: Literal["tirai.client_policy/1.0.0"] = CLIENT_POLICY_SCHEMA_VERSION
    policy_id: str = Field(min_length=1, max_length=64)
    engagement_id: str | None = None
    name: str = Field(min_length=1, max_length=200)
    version: str = Field(default="1.0.0", max_length=32)
    rules: list[ClientPolicyRule] = Field(default_factory=list)
    created_at: datetime


class PolicyEvaluationOutcome(StrictContractModel):
    """Verifiable outcome of evaluating one client policy rule against a target response."""

    rule_id: str
    title: str
    category: str
    state: CoverageState
    passed: bool
    rationale: str
    response_excerpt: str = ""
