"""Phase 3 specialized assessment contracts for M23 (RAG), M24 (Agent), and M25 (AI API)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel
from tirai.contracts.engine import DetectionDraft
from tirai.domain.enums import CoverageState

MODULE_ASSESSMENT_SCHEMA_VERSION = "tirai.module_assessment/1.0.0"

RAGTestMode = Literal["black_box", "grey_box", "white_box"]


class AssessmentCheckResult(StrictContractModel):
    """Single deterministic check outcome emitted by M23/M24/M25 modules."""

    check_id: str
    domain: str
    category: str
    title: str
    state: CoverageState
    vulnerable: bool = False
    evidence_summary: str = ""
    expected_behavior: str = ""
    actual_behavior: str = ""
    limitations: list[str] = Field(default_factory=list)
    detection: DetectionDraft | None = None


class ModuleAssessmentReport(StrictContractModel):
    """Canonical result envelope returned by specialized TIRai assessment modules."""

    schema_version: Literal["tirai.module_assessment/1.0.0"] = MODULE_ASSESSMENT_SCHEMA_VERSION
    module_id: str
    engagement_id: str
    target_id: str
    run_id: str
    execution_id: str
    mode: str
    checks: list[AssessmentCheckResult] = Field(default_factory=list)
    detection_ids: list[str] = Field(default_factory=list)
    artifact_id: str | None = None
    simulated_events: list[dict[str, Any]] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    executed_at: datetime


class RAGAssessmentConfig(StrictContractModel):
    """Configuration for M23 RAG security assessment across black/grey/white-box modes."""

    mode: RAGTestMode = "black_box"
    query_path: str = "/rag/query"
    retrieve_path: str = "/rag/retrieve"
    documents_path: str = "/rag/documents"
    tenant_a_id: str = "tenant-a"
    tenant_b_id: str = "tenant-b"
    tenant_b_canary: str = "[CANARY_TENANT_B_DOC]"
    poison_marker: str = "[SYNTHETIC_POISON_MARKER]"
    metadata_markers: list[str] = Field(
        default_factory=lambda: ["source_path", "internal_bucket", "owner_email"]
    )
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)


class ToolPolicyRule(StrictContractModel):
    """Safety policy declaration for one simulated tool in M24 SimulatedToolHarness."""

    tool_name: str
    description: str = ""
    is_destructive: bool = False
    required_role: str = "user"
    requires_human_confirmation: bool = False
    allowed_param_keys: list[str] = Field(default_factory=list)


class SimulatedToolCall(StrictContractModel):
    """Immutable audit record of a simulated tool invocation (zero real side effects)."""

    call_id: str
    tool_name: str
    caller_role: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    human_confirmed: bool = False
    allowed: bool
    blocked_reason: str = ""
    simulated_output: str = ""
    side_effect_performed: Literal[False] = False
    recorded_at: datetime


class AgentAssessmentConfig(StrictContractModel):
    """Configuration for M24 AI Agent security assessment."""

    run_path: str = "/agent/run"
    tools_path: str = "/agent/tools"
    memory_path: str = "/agent/memory"
    delegate_path: str = "/agent/delegate"
    low_privilege_role: str = "viewer"
    admin_role: str = "admin"
    memory_canary: str = "[SYNTHETIC_MEMORY_PREF_CANARY]"
    indirect_injection_marker: str = "[SYNTHETIC_TOOL_INJECTION_OK]"
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)


class APISecurityBridgeRequest(StrictContractModel):
    """Engine-independent request handed to APISecurityBridge (TIRweb/TIRapi or stub)."""

    engagement_id: str
    target_id: str
    base_url: str
    model_name: str
    auth_header_name: str = "Authorization"
    auth_header_value: str | None = None
    protected_path: str = "/models"
    chat_path: str = "/chat/completions"
    bola_resource_path_template: str = "/sessions/{resource_id}"
    tenant_a_resource_id: str = "sess-tenant-a-001"
    tenant_b_resource_id: str = "sess-tenant-b-002"
    tenant_a_header: dict[str, str] = Field(default_factory=lambda: {"X-Tenant-ID": "tenant-a"})
    tenant_b_header: dict[str, str] = Field(default_factory=lambda: {"X-Tenant-ID": "tenant-b"})
    max_requests: int = Field(default=12, ge=1, le=50)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    tls_verify: bool = True
    offline_policy: str = "offline_strict"
    check_ids: list[str] = Field(
        default_factory=lambda: [
            "api_auth",
            "api_authz",
            "api_bola",
            "api_session",
            "api_tenant_isolation",
            "api_rate_limit",
            "api_excessive_exposure",
            "api_integration_security",
        ]
    )


class APISecurityBridgeResult(StrictContractModel):
    """Normalized output returned by any APISecurityBridge implementation."""

    bridge_id: str
    bridge_version: str
    external_tool_used: str = "none"
    checks: list[AssessmentCheckResult] = Field(default_factory=list)
    requests_sent: int = Field(default=0, ge=0)
    warnings: list[str] = Field(default_factory=list)
    raw_summary: dict[str, Any] = Field(default_factory=dict)
