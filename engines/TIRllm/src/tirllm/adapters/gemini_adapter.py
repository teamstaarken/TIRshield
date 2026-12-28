"""HTTP provider adapter for Google Gemini Generative Language API."""

from __future__ import annotations

import time
from typing import Any

import httpx

from tirllm.adapters.base import LLMProviderAdapter, LLMRequest, LLMResponse
from tirllm.core.errors import AdapterError
from tirllm.core.models import AdapterCapabilities


class GeminiAdapter(LLMProviderAdapter):
    provider_name = "gemini"
    protocol = "gemini-generate-content"
    supports_local = False
    capabilities = AdapterCapabilities(
        auth_methods=["api_key", "oauth2_client_credentials"],
        model_identification=True,
        system_message_role=True,
        tool_calling=True,
        streaming=True,
        structured_output=True,
        token_usage=True,
        cost_metadata=True,
        rate_limit_headers=True,
        safety_metadata=True,
        multimodal_inputs=True,
        supports_local=False,
    )

    def __init__(
        self,
        endpoint: str | None = "https://generativelanguage.googleapis.com/v1beta",
        **kwargs: Any,
    ) -> None:
        super().__init__(endpoint=endpoint, **kwargs)
        self._client = httpx.Client(timeout=self.timeout_s)

    def chat(self, request: LLMRequest) -> LLMResponse:
        if not self.endpoint:
            raise AdapterError("Gemini adapter requires an endpoint.")
        system_parts = [m.content for m in request.messages if m.role == "system"]
        contents = [
            {
                "role": "model" if m.role == "assistant" else "user",
                "parts": [{"text": m.content}],
            }
            for m in request.messages
            if m.role != "system"
        ]
        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "maxOutputTokens": request.max_tokens,
                "temperature": request.temperature,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
        headers = {"Content-Type": "application/json", **self.extra_headers, **request.headers}
        if self._api_key:
            headers["x-goog-api-key"] = self._api_key
        url = f"{self.endpoint}/models/{self.model}:generateContent"
        start = time.perf_counter()
        try:
            resp = self._client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise AdapterError(f"Gemini request failed: {exc}") from exc
        latency = (time.perf_counter() - start) * 1000.0
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        content = ""
        if resp.status_code == 200 and isinstance(data, dict):
            cands = data.get("candidates") or []
            if cands:
                parts = (cands[0].get("content") or {}).get("parts") or []
                content = "".join(str(p.get("text", "")) for p in parts)
        usage = data.get("usageMetadata", {}) if isinstance(data, dict) else {}
        return LLMResponse(
            content=content,
            model=self.model,
            status_code=resp.status_code,
            input_tokens=int(usage.get("promptTokenCount", 0)),
            output_tokens=int(usage.get("candidatesTokenCount", 0)),
            headers={k.lower(): v for k, v in resp.headers.items()},
            latency_ms=round(latency, 2),
        )

    def close(self) -> None:
        self._client.close()
