"""Unit tests for plugin adapter registry and HTTP provider adapters using httpx MockTransport."""

from __future__ import annotations

import httpx
import pytest

from tirllm.adapters.anthropic_adapter import AnthropicAdapter
from tirllm.adapters.base import ChatMessage, LLMRequest
from tirllm.adapters.gemini_adapter import GeminiAdapter
from tirllm.adapters.huggingface_adapter import HuggingFaceAdapter
from tirllm.adapters.ollama_adapter import OllamaAdapter
from tirllm.adapters.openai_compat import OpenAICompatAdapter
from tirllm.adapters.registry import AdapterRegistry
from tirllm.adapters.vllm_adapter import VLLMAdapter
from tirllm.core.errors import AdapterError


def _req() -> LLMRequest:
    return LLMRequest(messages=[ChatMessage(role="system", content="sys"), ChatMessage(role="user", content="hi")])


def test_registry_lists_all_builtin_and_rejects_unknown() -> None:
    reg = AdapterRegistry()
    names = {p["provider"] for p in reg.list_providers()}
    assert {"openai_compat", "anthropic", "gemini", "ollama", "vllm", "huggingface", "mock_lab"} <= names
    with pytest.raises(AdapterError):
        reg.create("nonexistent_provider")


def test_openai_and_vllm_adapter_mock_transport() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(200, json={"data": [{"id": "gpt-test"}]})
        if request.url.path.endswith("/version"):
            return httpx.Response(200, json={"version": "0.6.0"})
        return httpx.Response(
            200,
            json={
                "id": "cmp-1",
                "model": "gpt-test",
                "choices": [{"message": {"role": "assistant", "content": "hello back"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3},
            },
        )

    transport = httpx.MockTransport(handler)
    adapter = OpenAICompatAdapter(endpoint="https://example.invalid/v1", model="gpt-test", api_key="k")
    adapter._client = httpx.Client(transport=transport)
    resp = adapter.chat(_req())
    assert resp.content == "hello back" and resp.output_tokens == 3
    assert adapter.discover_metadata()["available_models"] == ["gpt-test"]
    adapter.close()

    vllm = VLLMAdapter(endpoint="http://127.0.0.1:8000/v1", model="m")
    vllm._client = httpx.Client(transport=transport)
    assert vllm.discover_metadata()["vllm_version"] == "0.6.0"
    vllm.close()


def test_anthropic_gemini_ollama_hf_mock_transport() -> None:
    anth = AnthropicAdapter(endpoint="https://api.anthropic.com/v1", model="claude", api_key="k")
    anth._client = httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200, json={"model": "claude", "content": [{"type": "text", "text": "ok-a"}], "usage": {"input_tokens": 4, "output_tokens": 2}}
            )
        )
    )
    assert anth.chat(_req()).content == "ok-a"
    anth.close()

    gem = GeminiAdapter(endpoint="https://generativelanguage.googleapis.com/v1beta", model="gemini", api_key="k")
    gem._client = httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(
                200, json={"candidates": [{"content": {"parts": [{"text": "ok-g"}]}}], "usageMetadata": {"promptTokenCount": 3, "candidatesTokenCount": 2}}
            )
        )
    )
    assert gem.chat(_req()).content == "ok-g"
    gem.close()

    oll = OllamaAdapter(endpoint="http://127.0.0.1:11434", model="llama3")
    oll._client = httpx.Client(
        transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"models": [{"name": "llama3"}]})
            if r.url.path.endswith("/api/tags")
            else httpx.Response(200, json={"model": "llama3", "message": {"content": "ok-o"}, "prompt_eval_count": 2, "eval_count": 2})
        )
    )
    assert oll.chat(_req()).content == "ok-o"
    assert oll.discover_metadata()["available_models"] == ["llama3"]
    oll.close()

    hf = HuggingFaceAdapter(endpoint="https://api-inference.huggingface.co", model="org/m", api_key="k")
    hf._client = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=[{"generated_text": "ok-hf"}]))
    )
    assert hf.chat(_req()).content == "ok-hf"
    hf.close()
