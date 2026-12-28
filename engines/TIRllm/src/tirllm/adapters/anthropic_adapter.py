"""HTTP provider adapter for Anthropic Messages API."""

from __future__ import annotations

import time
from typing import Any

import httpx

from tirllm.adapters.base import LLMProviderAdapter, LLMRequest, LLMResponse
from tirllm.core.errors import AdapterError
from tirllm.core.models import AdapterCapabilities


class AnthropicAdapter(LLMProviderAdapter):
    provider_name = "anthropic"
    protocol = "anthropic-messages"
    supports_local = False
    capabilities = AdapterCapabilities(
        auth_methods=["api_key"],
        model_identification=True,
        system_message_role=True,
        tool_calling=True,
        streaming=True,
        structured_output=False,
        token_usage=True,
        cost_metadata=True,
        rate_limit_headers=True,
        safety_metadata=True,
        multimodal_inputs=True,
        supports_local=False,
    )

    def __init__(self, endpoint: str | None = "https://api.anthropic.com/v1", **kwargs: Any) -> None:
        super().__init__(endpoint=endpoint, **kwargs)
        self._client = httpx.Client(timeout=self.timeout_s)

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "anthropic-version": str(self.options.get("anthropic_version", "2023-06-01")),
            **self.extra_headers,
        }
        if self._api_key:
            headers["x-api-key"] = self._api_key
        if extra:
            headers.update(extra)
        return headers

    def chat(self, request: LLMRequest) -> LLMResponse:
        if not self.endpoint:
            raise AdapterError("Anthropic adapter requires an endpoint.")
        system_parts = [m.content for m in request.messages if m.role == "system"]
        messages = [
            {"role": "user" if m.role != "assistant" else "assistant", "content": m.content}
            for m in request.messages
            if m.role != "system"
        ]
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
            "messages": messages,
        }
        if system_parts:
            payload["system"] = "\n".join(system_parts)
        start = time.perf_counter()
        try:
            resp = self._client.post(
                f"{self.endpoint}/messages", json=payload, headers=self._headers(request.headers)
            )
        except httpx.HTTPError as exc:
            raise AdapterError(f"Anthropic request failed: {exc}") from exc
        latency = (time.perf_counter() - start) * 1000.0
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        content = ""
        if resp.status_code == 200 and isinstance(data, dict):
            blocks = data.get("content") or []
            content = "".join(str(b.get("text", "")) for b in blocks if b.get("type") == "text")
        usage = data.get("usage", {}) if isinstance(data, dict) else {}
        return LLMResponse(
            content=content,
            model=str(data.get("model", self.model)) if isinstance(data, dict) else self.model,
            status_code=resp.status_code,
            input_tokens=int(usage.get("input_tokens", 0)),
            output_tokens=int(usage.get("output_tokens", 0)),
            headers={k.lower(): v for k, v in resp.headers.items()},
            latency_ms=round(latency, 2),
        )

    def close(self) -> None:
        self._client.close()
