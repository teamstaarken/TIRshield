"""Adapter for vLLM self-hosted inference servers (OpenAI-compatible + health metadata)."""

from __future__ import annotations

from typing import Any

import httpx

from tirllm.adapters.openai_compat import OpenAICompatAdapter
from tirllm.core.models import AdapterCapabilities


class VLLMAdapter(OpenAICompatAdapter):
    provider_name = "vllm"
    protocol = "vllm-openai-compat"
    supports_local = True
    capabilities = AdapterCapabilities(
        auth_methods=["bearer", "api_key", "none"],
        model_identification=True,
        system_message_role=True,
        tool_calling=True,
        streaming=True,
        structured_output=True,
        token_usage=True,
        cost_metadata=False,
        rate_limit_headers=False,
        safety_metadata=False,
        multimodal_inputs=False,
        supports_local=True,
    )

    def __init__(self, endpoint: str | None = "http://127.0.0.1:8000/v1", **kwargs: Any) -> None:
        super().__init__(endpoint=endpoint, **kwargs)

    def discover_metadata(self) -> dict[str, Any]:
        meta = super().discover_metadata()
        if self.endpoint:
            base = self.endpoint[:-3] if self.endpoint.endswith("/v1") else self.endpoint
            try:
                resp = self._client.get(f"{base}/version", headers=self._headers())
                if resp.status_code == 200:
                    meta["vllm_version"] = resp.json().get("version")
            except (httpx.HTTPError, ValueError):
                pass
        return meta
