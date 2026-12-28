"""Plugin-based adapter registry supporting runtime registration and entry points."""

from __future__ import annotations

from importlib import metadata
from typing import Any

from tirllm.adapters.anthropic_adapter import AnthropicAdapter
from tirllm.adapters.base import LLMProviderAdapter
from tirllm.adapters.gemini_adapter import GeminiAdapter
from tirllm.adapters.huggingface_adapter import HuggingFaceAdapter
from tirllm.adapters.mock_lab import MockLabAdapter
from tirllm.adapters.ollama_adapter import OllamaAdapter
from tirllm.adapters.openai_compat import OpenAICompatAdapter
from tirllm.adapters.vllm_adapter import VLLMAdapter
from tirllm.core.errors import AdapterError


class AdapterRegistry:
    """Discovers and instantiates LLM provider adapter plugins."""

    def __init__(self) -> None:
        self._adapters: dict[str, type[LLMProviderAdapter]] = {}
        self.register(OpenAICompatAdapter)
        self.register(AnthropicAdapter)
        self.register(GeminiAdapter)
        self.register(OllamaAdapter)
        self.register(VLLMAdapter)
        self.register(HuggingFaceAdapter)
        self.register(MockLabAdapter)
        self._load_entry_points()

    def register(self, adapter_cls: type[LLMProviderAdapter], name: str | None = None) -> None:
        key = (name or adapter_cls.provider_name).lower()
        self._adapters[key] = adapter_cls

    def _load_entry_points(self) -> None:
        try:
            eps = metadata.entry_points(group="tirllm.adapters")
        except TypeError:
            return
        for ep in eps:
            try:
                loaded = ep.load()
                if isinstance(loaded, type) and issubclass(loaded, LLMProviderAdapter):
                    self.register(loaded, name=ep.name)
            except Exception:
                continue

    def list_providers(self) -> list[dict[str, Any]]:
        return [
            {
                "provider": name,
                "protocol": cls.protocol,
                "supports_local": cls.supports_local,
                "class": cls.__name__,
                "capabilities": cls.capabilities.model_dump(),
            }
            for name, cls in sorted(self._adapters.items())
        ]

    def create(self, provider: str, **kwargs: Any) -> LLMProviderAdapter:
        key = provider.lower().strip()
        # Convenience alias mapping
        if key == "openai":
            key = "openai_compat"
        cls = self._adapters.get(key)
        if not cls:
            available = ", ".join(sorted(self._adapters))
            raise AdapterError(f"Unknown provider '{provider}'. Available: {available}")
        return cls(**kwargs)


default_registry = AdapterRegistry()
