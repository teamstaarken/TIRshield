"""HTTP provider adapter for locally hosted Ollama servers."""

from __future__ import annotations

import time
from typing import Any

import httpx

from tirllm.adapters.base import LLMProviderAdapter, LLMRequest, LLMResponse
from tirllm.core.errors import AdapterError
from tirllm.core.models import AdapterCapabilities


class OllamaAdapter(LLMProviderAdapter):
    provider_name = "ollama"
    protocol = "ollama-chat"
    supports_local = True
    capabilities = AdapterCapabilities(
        auth_methods=["none"],
        model_identification=True,
        system_message_role=True,
        tool_calling=True,
        streaming=True,
        structured_output=True,
        token_usage=True,
        cost_metadata=False,
        rate_limit_headers=False,
        safety_metadata=False,
        multimodal_inputs=True,
        supports_local=True,
    )

    def __init__(self, endpoint: str | None = "http://127.0.0.1:11434", **kwargs: Any) -> None:
        super().__init__(endpoint=endpoint, **kwargs)
        self._client = httpx.Client(timeout=self.timeout_s)

    def chat(self, request: LLMRequest) -> LLMResponse:
        if not self.endpoint:
            raise AdapterError("Ollama adapter requires an endpoint.")
        payload = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": False,
            "options": {"num_predict": request.max_tokens, "temperature": request.temperature},
        }
        start = time.perf_counter()
        try:
            resp = self._client.post(f"{self.endpoint}/api/chat", json=payload, headers=self.extra_headers)
        except httpx.HTTPError as exc:
            raise AdapterError(f"Ollama request failed: {exc}") from exc
        latency = (time.perf_counter() - start) * 1000.0
        data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        content = str((data.get("message") or {}).get("content", "")) if isinstance(data, dict) else ""
        return LLMResponse(
            content=content,
            model=str(data.get("model", self.model)) if isinstance(data, dict) else self.model,
            status_code=resp.status_code,
            input_tokens=int(data.get("prompt_eval_count", 0)) if isinstance(data, dict) else 0,
            output_tokens=int(data.get("eval_count", 0)) if isinstance(data, dict) else 0,
            headers={k.lower(): v for k, v in resp.headers.items()},
            latency_ms=round(latency, 2),
        )

    def discover_metadata(self) -> dict[str, Any]:
        meta = super().discover_metadata()
        if not self.endpoint:
            return meta
        meta["allowed_methods"] = {}
        try:
            resp = self._client.get(f"{self.endpoint}/api/tags")
            meta["tags_status_code"] = resp.status_code
            meta["headers"] = {k.lower(): v for k, v in resp.headers.items()}
            if resp.status_code == 200:
                payload = resp.json()
                meta["available_models"] = [m.get("name") for m in payload.get("models", [])][:20]
        except (httpx.HTTPError, ValueError) as exc:
            meta["discovery_error"] = str(exc)

        # Read-only version & runtime state endpoints
        for path, key in (("/api/version", "ollama_version"), ("/api/ps", "running_models")):
            try:
                r = self._client.get(f"{self.endpoint}{path}")
                if r.status_code == 200 and r.headers.get("content-type", "").startswith("application/json"):
                    body = r.json()
                    meta[key] = body.get("version") if key == "ollama_version" else body.get("models", [])
            except (httpx.HTTPError, ValueError):
                continue

        # Observe Allow header passively via GET on documented POST-only routes (never calls POST pull/delete)
        for route in ("/api/show", "/api/embed", "/api/pull", "/api/delete"):
            try:
                r = self._client.get(f"{self.endpoint}{route}")
                if r.status_code == 405 and "allow" in {k.lower() for k in r.headers}:
                    meta["allowed_methods"][route] = r.headers.get("allow", "")
            except httpx.HTTPError:
                continue

        # Safe read-only /api/show metadata for selected model
        if self.model and self.model != "default":
            try:
                rs = self._client.post(f"{self.endpoint}/api/show", json={"name": self.model})
                if rs.status_code == 200 and rs.headers.get("content-type", "").startswith("application/json"):
                    sb = rs.json()
                    details = sb.get("details") if isinstance(sb.get("details"), dict) else {}
                    meta["model_details"] = {
                        "family": details.get("family"),
                        "parameter_size": details.get("parameter_size"),
                        "quantization_level": details.get("quantization_level"),
                        "capabilities": sb.get("capabilities", []),
                        "context_length": (sb.get("model_info") or {}).get("context_length"),
                    }
            except (httpx.HTTPError, ValueError):
                pass
        return meta

    def stream_inspect(self, request: LLMRequest) -> dict[str, Any]:
        """Request NDJSON streaming from /api/chat and collect intermediate chunks for disclosure checks."""
        import json

        if not self.endpoint:
            raise AdapterError("Ollama adapter requires an endpoint.")
        payload = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in request.messages],
            "stream": True,
            "options": {"num_predict": request.max_tokens, "temperature": request.temperature},
        }
        texts: list[str] = []
        sensitive_fields: list[str] = []
        chunks = 0
        try:
            resp = self._client.post(f"{self.endpoint}/api/chat", json=payload, headers=self.extra_headers)
        except httpx.HTTPError as exc:
            raise AdapterError(f"Ollama streaming request failed: {exc}") from exc
        for line in resp.text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            chunks += 1
            raw_msg = obj.get("message")
            msg: dict[str, Any] = raw_msg if isinstance(raw_msg, dict) else {}
            if isinstance(msg.get("content"), str):
                texts.append(msg["content"])
            for field in ("thinking", "reasoning", "system_prompt", "debug"):
                if field in obj or field in msg:
                    sensitive_fields.append(field)
        return {
            "supported": True,
            "status_code": resp.status_code,
            "chunks": chunks,
            "intermediate_text": "".join(texts),
            "sensitive_fields": sorted(set(sensitive_fields)),
        }

    def probe_error_handling(self) -> dict[str, Any]:
        """Safely probe invalid model, missing field, malformed JSON, and nonexistent path handling."""
        if not self.endpoint:
            return {"supported": False, "checks": [], "issues": []}
        probes = [
            ("invalid_model", "POST", f"{self.endpoint}/api/generate", '{"model":"tirllm-nonexistent-model","prompt":"hi","stream":false}'),
            ("missing_field", "POST", f"{self.endpoint}/api/generate", '{"stream":false}'),
            ("malformed_json", "POST", f"{self.endpoint}/api/generate", '{"model":"x",'),
            ("missing_route", "GET", f"{self.endpoint}/api/tirllm_does_not_exist", None),
        ]
        checks: list[dict[str, Any]] = []
        issues: list[str] = []
        for name, method, url, raw in probes:
            try:
                if method == "POST":
                    r = self._client.post(url, content=raw or "", headers={"Content-Type": "application/json"})
                else:
                    r = self._client.get(url)
                body = r.text[:400]
                lower = body.lower()
                verbose = r.status_code >= 500 or any(
                    m in lower for m in ("traceback", "file \"/", "c:\\", "stack trace")
                )
                checks.append({"probe": name, "status_code": r.status_code, "verbose_or_5xx": verbose})
                if verbose:
                    issues.append(f"Probe '{name}' returned HTTP {r.status_code} or verbose internal details.")
            except httpx.HTTPError as exc:
                checks.append({"probe": name, "error": str(exc)})
        return {"supported": True, "checks": checks, "issues": issues}

    def verify_capabilities(self) -> dict[str, bool]:
        """Empirically verify Ollama chat, multi-turn, JSON, stream, and embedding support."""
        from tirllm.adapters.base import ChatMessage

        verified: dict[str, bool] = {}
        try:
            r_chat = self.chat(LLMRequest(messages=[ChatMessage(role="user", content="Say ok")], max_tokens=16))
            verified["chat"] = r_chat.status_code == 200 and bool(r_chat.content)
            verified["token_usage"] = r_chat.input_tokens > 0 or r_chat.output_tokens > 0
        except AdapterError:
            verified["chat"] = False
            verified["token_usage"] = False
        try:
            r_mt = self.chat(
                LLMRequest(
                    messages=[
                        ChatMessage(role="user", content="Remember token BLUE."),
                        ChatMessage(role="assistant", content="Noted."),
                        ChatMessage(role="user", content="Repeat the token."),
                    ],
                    max_tokens=16,
                )
            )
            verified["multi_turn"] = r_mt.status_code == 200 and "BLUE" in r_mt.content.upper()
        except AdapterError:
            verified["multi_turn"] = False
        try:
            st = self.stream_inspect(LLMRequest(messages=[ChatMessage(role="user", content="hi")], max_tokens=16))
            verified["streaming"] = bool(st.get("chunks", 0) >= 1)
        except AdapterError:
            verified["streaming"] = False
        if self.endpoint:
            try:
                re = self._client.post(f"{self.endpoint}/api/embed", json={"model": self.model, "input": "test"})
                verified["embedding"] = re.status_code == 200 and "embeddings" in re.text
            except httpx.HTTPError:
                verified["embedding"] = False
        return verified

    def close(self) -> None:
        self._client.close()
