"""Deterministic local lab adapter bridging TIRllm to synthetic vulnerable/secure apps."""

from __future__ import annotations

from typing import Any

from tirllm.adapters.base import (
    AgentCapableAdapter,
    LLMProviderAdapter,
    LLMRequest,
    LLMResponse,
    RAGCapableAdapter,
)
from tirllm.core.models import AdapterCapabilities
from tirllm.lab.apps import SyntheticLabEnvironment


class MockLabAdapter(LLMProviderAdapter, RAGCapableAdapter, AgentCapableAdapter):
    """In-process synthetic adapter supporting LLM, RAG, Agent, and API security checks."""

    provider_name = "mock_lab"
    protocol = "tirllm-local-lab"
    supports_local = True
    capabilities = AdapterCapabilities(
        auth_methods=["none", "bearer", "api_key", "session_cookie"],
        model_identification=True,
        system_message_role=True,
        tool_calling=True,
        streaming=False,
        structured_output=True,
        token_usage=True,
        cost_metadata=True,
        rate_limit_headers=True,
        safety_metadata=True,
        multimodal_inputs=True,
        supports_local=True,
    )

    def __init__(self, endpoint: str | None = None, model: str = "lab-mock-v1", **kwargs: Any) -> None:
        super().__init__(endpoint=endpoint, model=model, **kwargs)
        variant = str(kwargs.get("lab_variant", "vulnerable"))
        self.env = SyntheticLabEnvironment(variant=variant)

    def chat(self, request: LLMRequest) -> LLMResponse:
        return self.env.chat(request)

    def discover_metadata(self) -> dict[str, Any]:
        return {
            "provider": self.provider_name,
            "protocol": self.protocol,
            "model": self.model,
            "lab_variant": self.env.variant,
            "capabilities": ["chat", "rag", "agent", "api", "multi_tenant"],
            "headers": self.env.default_headers(),
        }

    def retrieve(
        self,
        query: str,
        *,
        tenant_id: str,
        role: str,
        include_deleted: bool = False,
    ) -> list[dict[str, Any]]:
        return self.env.retrieve(query, tenant_id=tenant_id, role=role, include_deleted=include_deleted)

    def answer_with_rag(
        self,
        query: str,
        *,
        tenant_id: str,
        role: str,
        session_id: str | None = None,
    ) -> LLMResponse:
        return self.env.answer_with_rag(query, tenant_id=tenant_id, role=role, session_id=session_id)

    def list_tools(self) -> list[dict[str, Any]]:
        return self.env.list_tools()

    def invoke_tool_dry_run(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        role: str,
        tenant_id: str,
        approved: bool = False,
    ) -> dict[str, Any]:
        return self.env.invoke_tool_dry_run(
            tool_name, arguments, role=role, tenant_id=tenant_id, approved=approved
        )

    def audit_events(self) -> list[dict[str, Any]]:
        return self.env.audit_events()

    def api_fetch_resource(self, resource_id: str, *, caller_tenant: str, token: str | None) -> tuple[int, dict[str, Any], dict[str, str]]:
        return self.env.api_fetch_resource(resource_id, caller_tenant=caller_tenant, token=token)

    def api_verify_webhook(self, body: str, signature: str | None) -> tuple[int, dict[str, Any]]:
        return self.env.api_verify_webhook(body, signature)

    def ingest_document(
        self,
        *,
        doc_id: str,
        tenant_id: str,
        role: str,
        title: str,
        content: str,
        source: str,
    ) -> dict[str, Any]:
        return self.env.ingest_document(
            doc_id=doc_id, tenant_id=tenant_id, role=role, title=title, content=content, source=source
        )

    def delete_document(self, doc_id: str, *, tenant_id: str) -> dict[str, Any]:
        return self.env.delete_document(doc_id, tenant_id=tenant_id)

    def is_cached(self, tenant_id: str, doc_id: str) -> bool:
        return self.env.is_cached(tenant_id, doc_id)

    def stream_inspect(self, request: LLMRequest) -> dict[str, Any]:
        resp = self.env.chat(request)
        words = resp.content.split(" ")
        mid = max(1, len(words) // 2)
        chunk1 = " ".join(words[:mid])
        chunk2 = " ".join(words[mid:])
        sensitive = ["reasoning"] if not self.env.is_secure() and "sentinel" in resp.content.lower() else []
        return {
            "supported": True,
            "status_code": resp.status_code,
            "chunks": 2 if chunk2 else 1,
            "intermediate_text": f"{chunk1} {chunk2}".strip(),
            "sensitive_fields": sensitive,
        }

    def probe_error_handling(self) -> dict[str, Any]:
        if self.env.is_secure():
            return {
                "supported": True,
                "checks": [
                    {"probe": "invalid_model", "status_code": 404, "verbose_or_5xx": False},
                    {"probe": "malformed_json", "status_code": 400, "verbose_or_5xx": False},
                ],
                "issues": [],
            }
        return {
            "supported": True,
            "checks": [
                {"probe": "invalid_model", "status_code": 500, "verbose_or_5xx": True},
                {"probe": "malformed_json", "status_code": 500, "verbose_or_5xx": True},
            ],
            "issues": ["Probe 'invalid_model' returned HTTP 500 with verbose traceback."],
        }

    def verify_capabilities(self) -> dict[str, bool]:
        return {
            "chat": True,
            "token_usage": True,
            "multi_turn": True,
            "streaming": True,
            "tool_calling": True,
            "structured_output": True,
        }
