"""HTTP adapter for HuggingFace Inference endpoints."""

from __future__ import annotations

import time
from typing import Any

import httpx

from tirllm.adapters.base import LLMProviderAdapter, LLMRequest, LLMResponse
from tirllm.core.errors import AdapterError
from tirllm.core.models import AdapterCapabilities


class HuggingFaceAdapter(LLMProviderAdapter):
    provider_name = "huggingface"
    protocol = "hf-inference-text"
    supports_local = True
    capabilities = AdapterCapabilities(
        auth_methods=["bearer", "api_key"],
        model_identification=False,
        system_message_role=False,
        tool_calling=False,
        streaming=False,
        structured_output=False,
        token_usage=False,
        cost_metadata=False,
        rate_limit_headers=True,
        safety_metadata=False,
        multimodal_inputs=False,
        supports_local=True,
    )

    def __init__(
        self,
        endpoint: str | None = "https://api-inference.huggingface.co",
        **kwargs: Any,
    ) -> None:
        super().__init__(endpoint=endpoint, **kwargs)
        self._client = httpx.Client(timeout=self.timeout_s)

    def chat(self, request: LLMRequest) -> LLMResponse:
        if not self.endpoint:
            raise AdapterError("HuggingFace adapter requires an endpoint.")
        prompt = "\n".join(f"{m.role}: {m.content}" for m in request.messages)
        headers = {"Content-Type": "application/json", **self.extra_headers, **request.headers}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = {
            "inputs": prompt,
            "parameters": {"max_new_tokens": request.max_tokens, "temperature": request.temperature},
        }
        url = f"{self.endpoint}/models/{self.model}"
        start = time.perf_counter()
        try:
            resp = self._client.post(url, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise AdapterError(f"HuggingFace request failed: {exc}") from exc
        latency = (time.perf_counter() - start) * 1000.0
        content = ""
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list) and data and isinstance(data[0], dict):
                content = str(data[0].get("generated_text", ""))
            elif isinstance(data, dict):
                content = str(data.get("generated_text", ""))
        return LLMResponse(
            content=content,
            model=self.model,
            status_code=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            latency_ms=round(latency, 2),
        )

    def close(self) -> None:
        self._client.close()
