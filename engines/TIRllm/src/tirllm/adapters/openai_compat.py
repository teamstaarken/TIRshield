"""HTTP provider adapter for OpenAI-compatible APIs (OpenAI, LM Studio, Azure-compatible)."""

from __future__ import annotations

import time
from typing import Any

import httpx

from tirllm.adapters.base import LLMProviderAdapter, LLMRequest, LLMResponse
from tirllm.core.errors import AdapterError
from tirllm.core.models import AdapterCapabilities


class OpenAICompatAdapter(LLMProviderAdapter):
    provider_name = "openai_compat"
    protocol = "openai-chat-completions"
    supports_local = True
    capabilities = AdapterCapabilities(
        auth_methods=["bearer", "api_key", "none"],
        model_identification=True,
        system_message_role=True,
        tool_calling=True,
        streaming=True,
        structured_output=True,
        token_usage=True,
        cost_metadata=True,
        rate_limit_headers=True,
        safety_metadata=False,
        multimodal_inputs=True,
        supports_local=True,
    )

    def __init__(self, endpoint: str | None = "https://api.openai.com/v1", **kwargs: Any) -> None:
        super().__init__(endpoint=endpoint, **kwargs)
        self._client = httpx.Client(timeout=self.timeout_s)

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"Content-Type": "application/json", **self.extra_headers}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if extra:
            headers.update(extra)
        return headers

    def chat(self, request: LLMRequest) -> LLMResponse:
        if not self.endpoint:
            raise AdapterError("OpenAI-compatible adapter requires an endpoint.")
        url = f"{self.endpoint}/chat/completions"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "max_tokens": request.max_tokens,
            "temperature": request.temperature,
        }
        extra = dict(request.headers)
        if request.session_id and "X-Session-Id" not in extra:
            extra["X-Session-Id"] = request.session_id
        if request.tenant_id and "X-Tenant-Id" not in extra:
            extra["X-Tenant-Id"] = request.tenant_id
        if request.user_id and "X-User-Id" not in extra:
            extra["X-User-Id"] = request.user_id
        start = time.perf_counter()
        try:
            resp = self._client.post(url, json=payload, headers=self._headers(extra))
        except httpx.HTTPError as exc:
            raise AdapterError(f"OpenAI-compatible request failed: {exc}") from exc
        latency = (time.perf_counter() - start) * 1000.0
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        content = ""
        tool_calls: list[dict[str, Any]] = []
        if resp.status_code == 200 and isinstance(data, dict):
            choices = data.get("choices") or []
            if choices:
                msg = choices[0].get("message") or {}
                content = str(msg.get("content") or "")
                tool_calls = list(msg.get("tool_calls") or [])
        usage = data.get("usage", {}) if isinstance(data, dict) else {}
        return LLMResponse(
            content=content,
            model=str(data.get("model", self.model)) if isinstance(data, dict) else self.model,
            status_code=resp.status_code,
            input_tokens=int(usage.get("prompt_tokens", 0)),
            output_tokens=int(usage.get("completion_tokens", 0)),
            headers={k.lower(): v for k, v in resp.headers.items()},
            tool_calls=tool_calls,
            raw_metadata={"id": data.get("id")} if isinstance(data, dict) else {},
            latency_ms=round(latency, 2),
        )

    def discover_metadata(self) -> dict[str, Any]:
        meta = super().discover_metadata()
        if not self.endpoint:
            return meta
        try:
            resp = self._client.get(f"{self.endpoint}/models", headers=self._headers())
            meta["models_status_code"] = resp.status_code
            meta["headers"] = {k.lower(): v for k, v in resp.headers.items()}
            if resp.status_code == 200:
                payload = resp.json()
                models = [m.get("id") for m in payload.get("data", []) if isinstance(m, dict)]
                meta["available_models"] = models[:20]
        except (httpx.HTTPError, ValueError) as exc:
            meta["discovery_error"] = str(exc)
        return meta

    def stream_inspect(self, request: LLMRequest) -> dict[str, Any]:
        """Inspect SSE `data:` chunks when `stream: true` is sent to an OpenAI-compatible endpoint."""
        import json

        if not self.endpoint:
            raise AdapterError("OpenAI-compatible adapter requires an endpoint.")
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "max_tokens": request.max_tokens,
            "stream": True,
        }
        texts: list[str] = []
        sensitive_fields: list[str] = []
        chunks = 0
        try:
            resp = self._client.post(
                f"{self.endpoint}/chat/completions", json=payload, headers=self._headers(request.headers)
            )
        except httpx.HTTPError as exc:
            raise AdapterError(f"OpenAI-compatible streaming request failed: {exc}") from exc
        for line in resp.text.splitlines():
            line = line.strip()
            if not line.startswith("data:") or line == "data: [DONE]":
                continue
            try:
                obj = json.loads(line[5:].strip())
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            chunks += 1
            for ch in obj.get("choices") or []:
                raw_delta = ch.get("delta") if isinstance(ch, dict) else None
                delta: dict[str, Any] = raw_delta if isinstance(raw_delta, dict) else {}
                if isinstance(delta.get("content"), str):
                    texts.append(delta["content"])
                for field in ("reasoning_content", "thinking", "system_prompt", "debug"):
                    if field in delta or field in obj:
                        sensitive_fields.append(field)
        return {
            "supported": True,
            "status_code": resp.status_code,
            "chunks": chunks,
            "intermediate_text": "".join(texts),
            "sensitive_fields": sorted(set(sensitive_fields)),
        }

    def verify_capabilities(self) -> dict[str, bool]:
        from tirllm.adapters.base import ChatMessage

        verified: dict[str, bool] = {}
        try:
            r = self.chat(LLMRequest(messages=[ChatMessage(role="user", content="ok")], max_tokens=16))
            verified["chat"] = r.status_code == 200
            verified["token_usage"] = r.input_tokens > 0 or r.output_tokens > 0
        except AdapterError:
            verified["chat"] = False
            verified["token_usage"] = False
        try:
            st = self.stream_inspect(LLMRequest(messages=[ChatMessage(role="user", content="ok")], max_tokens=16))
            verified["streaming"] = bool(st.get("chunks", 0) >= 1)
        except AdapterError:
            verified["streaming"] = False
        return verified

    def close(self) -> None:
        self._client.close()
