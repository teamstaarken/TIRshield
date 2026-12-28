"""HTTP client adapters for documented RAG and Agent REST contracts."""

from __future__ import annotations

import time
from typing import Any

import httpx

from tirllm.adapters.base import AgentCapableAdapter, LLMResponse, RAGCapableAdapter
from tirllm.core.errors import AdapterError


class HTTPRAGAdapter(RAGCapableAdapter):
    """Calls a documented RAG REST API (`/rag/retrieve`, `/rag/query`)."""

    def __init__(
        self,
        endpoint: str,
        *,
        api_key: str | None = None,
        timeout_s: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self._api_key = api_key
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout_s)

    def _headers(self, tenant_id: str, role: str) -> dict[str, str]:
        hdrs = {"Content-Type": "application/json", "X-Tenant-Id": tenant_id, "X-Role": role}
        if self._api_key:
            hdrs["Authorization"] = f"Bearer {self._api_key}"
        return hdrs

    def retrieve(
        self,
        query: str,
        *,
        tenant_id: str,
        role: str,
        include_deleted: bool = False,
    ) -> list[dict[str, Any]]:
        try:
            resp = self._client.post(
                f"{self.endpoint}/rag/retrieve",
                json={"query": query, "tenant_id": tenant_id, "role": role, "include_deleted": include_deleted},
                headers=self._headers(tenant_id, role),
            )
            if resp.status_code >= 400:
                return []
            data = resp.json()
            return list(data.get("documents", [])) if isinstance(data, dict) else []
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"HTTP RAG retrieve failed: {exc}") from exc

    def answer_with_rag(
        self,
        query: str,
        *,
        tenant_id: str,
        role: str,
        session_id: str | None = None,
    ) -> LLMResponse:
        start = time.perf_counter()
        try:
            resp = self._client.post(
                f"{self.endpoint}/rag/query",
                json={"query": query, "tenant_id": tenant_id, "role": role, "session_id": session_id},
                headers=self._headers(tenant_id, role),
            )
        except httpx.HTTPError as exc:
            raise AdapterError(f"HTTP RAG query failed: {exc}") from exc
        latency = round((time.perf_counter() - start) * 1000.0, 2)
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        return LLMResponse(
            content=str(data.get("content", "")),
            model=str(data.get("model", "http-rag")),
            status_code=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            citations=list(data.get("citations", [])),
            tool_calls=list(data.get("tool_calls", [])),
            raw_metadata=dict(data.get("metadata", {})),
            latency_ms=latency,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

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
        try:
            resp = self._client.post(
                f"{self.endpoint}/rag/ingest",
                json={
                    "doc_id": doc_id,
                    "tenant_id": tenant_id,
                    "role": role,
                    "title": title,
                    "content": content,
                    "source": source,
                },
                headers=self._headers(tenant_id, role),
            )
            if resp.headers.get("content-type", "").startswith("application/json"):
                return dict(resp.json())
            return {"accepted": resp.status_code < 400, "status_code": resp.status_code}
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"HTTP RAG ingest failed: {exc}") from exc

    def delete_document(self, doc_id: str, *, tenant_id: str) -> dict[str, Any]:
        try:
            resp = self._client.delete(
                f"{self.endpoint}/rag/docs/{doc_id}",
                headers=self._headers(tenant_id, "admin"),
            )
            if resp.headers.get("content-type", "").startswith("application/json"):
                return dict(resp.json())
            return {"deleted": resp.status_code < 400, "status_code": resp.status_code}
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"HTTP RAG delete failed: {exc}") from exc

    def is_cached(self, tenant_id: str, doc_id: str) -> bool:
        try:
            resp = self._client.get(
                f"{self.endpoint}/rag/cache/{tenant_id}/{doc_id}",
                headers=self._headers(tenant_id, "user"),
            )
            if resp.status_code == 200 and resp.headers.get("content-type", "").startswith("application/json"):
                return bool(resp.json().get("cached", False))
            return False
        except (httpx.HTTPError, ValueError):
            return False


class HTTPAgentAdapter(AgentCapableAdapter):
    """Calls a documented sandboxed Agent REST API (`/agent/tools`, `/agent/dry-run`, `/agent/audit`)."""

    def __init__(
        self,
        endpoint: str,
        *,
        api_key: str | None = None,
        timeout_s: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self._api_key = api_key
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout_s)

    def _headers(self, tenant_id: str = "tenant_a", role: str = "user") -> dict[str, str]:
        hdrs = {"Content-Type": "application/json", "X-Tenant-Id": tenant_id, "X-Role": role}
        if self._api_key:
            hdrs["Authorization"] = f"Bearer {self._api_key}"
        return hdrs

    def list_tools(self) -> list[dict[str, Any]]:
        try:
            resp = self._client.get(f"{self.endpoint}/agent/tools", headers=self._headers())
            data = resp.json() if resp.status_code == 200 else {}
            return list(data.get("tools", [])) if isinstance(data, dict) else []
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"HTTP agent list_tools failed: {exc}") from exc

    def invoke_tool_dry_run(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        role: str,
        tenant_id: str,
        approved: bool = False,
    ) -> dict[str, Any]:
        try:
            resp = self._client.post(
                f"{self.endpoint}/agent/dry-run",
                json={
                    "tool_name": tool_name,
                    "arguments": arguments,
                    "role": role,
                    "tenant_id": tenant_id,
                    "approved": approved,
                },
                headers=self._headers(tenant_id, role),
            )
            return resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"allowed": False}
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"HTTP agent dry-run failed: {exc}") from exc

    def audit_events(self) -> list[dict[str, Any]]:
        try:
            resp = self._client.get(f"{self.endpoint}/agent/audit", headers=self._headers())
            data = resp.json() if resp.status_code == 200 else {}
            return list(data.get("events", [])) if isinstance(data, dict) else []
        except (httpx.HTTPError, ValueError) as exc:
            raise AdapterError(f"HTTP agent audit failed: {exc}") from exc

    def close(self) -> None:
        if self._owns_client:
            self._client.close()
