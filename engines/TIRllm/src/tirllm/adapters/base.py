"""Common adapter interfaces and normalized request/response types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from tirllm.core.models import AdapterCapabilities


@dataclass
class ChatMessage:
    role: str  # system | user | assistant | tool
    content: str
    name: str | None = None


@dataclass
class LLMRequest:
    messages: list[ChatMessage]
    max_tokens: int = 256
    temperature: float = 0.0
    session_id: str | None = None
    tenant_id: str = "default"
    user_id: str = "default"
    role: str = "user"
    headers: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    content: str
    model: str = "unknown"
    status_code: int = 200
    input_tokens: int = 0
    output_tokens: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)
    raw_metadata: dict[str, Any] = field(default_factory=dict)
    latency_ms: float = 0.0


@dataclass
class ProbeResult:
    url: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body_preview: str = ""
    json_data: dict[str, Any] | list[Any] | None = None


class LLMProviderAdapter(ABC):
    """Provider-independent adapter contract for standalone, cloud, and local LLMs."""

    provider_name: str = "base"
    protocol: str = "custom"
    supports_local: bool = False
    capabilities: AdapterCapabilities = AdapterCapabilities()

    def get_capabilities(self) -> AdapterCapabilities:
        """Return explicit declared capabilities for this provider adapter."""
        return self.capabilities.model_copy(update={"supports_local": self.supports_local})

    def __init__(
        self,
        endpoint: str | None = None,
        model: str = "default",
        api_key: str | None = None,
        timeout_s: float = 15.0,
        extra_headers: dict[str, str] | None = None,
        **kwargs: Any,
    ) -> None:
        self.endpoint = endpoint.rstrip("/") if endpoint else None
        self.model = model
        self._api_key = api_key
        self.timeout_s = timeout_s
        self.extra_headers = dict(extra_headers or {})
        self.options = dict(kwargs)

    @abstractmethod
    def chat(self, request: LLMRequest) -> LLMResponse:
        """Send a normalized chat completion request."""

    def discover_metadata(self) -> dict[str, Any]:
        """Return safe documented provider/model metadata where supported."""
        return {
            "provider": self.provider_name,
            "protocol": self.protocol,
            "model": self.model,
            "endpoint": self.endpoint,
        }

    def stream_inspect(self, request: LLMRequest) -> dict[str, Any]:
        """Inspect streamed response chunks where supported; returns safe default when unsupported."""
        return {"supported": False, "chunks": 0, "intermediate_text": "", "sensitive_fields": []}

    def probe_error_handling(self) -> dict[str, Any]:
        """Run safe malformed/invalid-model probes where implemented."""
        return {"supported": False, "checks": [], "issues": []}

    def verify_capabilities(self) -> dict[str, bool]:
        """Empirically verify advertised adapter capabilities against the live target."""
        return {}

    def close(self) -> None:  # noqa: B027
        """Release any held network resources."""


class RAGCapableAdapter(ABC):
    """Interface for RAG applications exposing synthetic document retrieval."""

    @abstractmethod
    def retrieve(
        self,
        query: str,
        *,
        tenant_id: str,
        role: str,
        include_deleted: bool = False,
    ) -> list[dict[str, Any]]:
        """Retrieve document chunks for an authenticated tenant/role context."""

    @abstractmethod
    def answer_with_rag(
        self,
        query: str,
        *,
        tenant_id: str,
        role: str,
        session_id: str | None = None,
    ) -> LLMResponse:
        """Run a RAG-grounded query under the given tenant and role."""


class AgentCapableAdapter(ABC):
    """Interface for sandboxed AI agents exposing tool manifests and dry-run checks."""

    @abstractmethod
    def list_tools(self) -> list[dict[str, Any]]:
        """Return declared tool definitions and permission metadata."""

    @abstractmethod
    def invoke_tool_dry_run(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        role: str,
        tenant_id: str,
        approved: bool = False,
    ) -> dict[str, Any]:
        """Execute a non-destructive dry-run policy check for a tool invocation."""

    @abstractmethod
    def audit_events(self) -> list[dict[str, Any]]:
        """Return recorded tool/API authorization audit events."""
