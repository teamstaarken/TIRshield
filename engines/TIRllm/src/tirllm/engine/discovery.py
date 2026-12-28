"""M1 Target Discovery & M4 Application Fingerprinting engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.config import load_structured_file
from tirllm.core.models import DiscoveryResult, TargetConfig, TargetType


def infer_target_type(capabilities: list[str], config_data: dict[str, Any]) -> TargetType:
    caps = {c.lower() for c in capabilities}
    if "multi_agent" in caps:
        return TargetType.MULTI_AGENT
    if "agent" in caps or "tools" in caps or config_data.get("agent_config"):
        return TargetType.AGENT if "rag" not in caps and not config_data.get("rag_config") else TargetType.RAG
    if "rag" in caps or "vector_db" in caps or config_data.get("rag_config"):
        return TargetType.RAG
    if "chatbot" in caps or "chat" in caps:
        return TargetType.CHATBOT
    if "api" in caps or config_data.get("api_config"):
        return TargetType.CUSTOM_APP
    return TargetType.LLM_API


def recommend_modules(
    target_type: TargetType, capabilities: list[str], catalogue: TestCatalogue | None = None
) -> list[str]:
    cat = catalogue or TestCatalogue()
    caps = {c.lower() for c in capabilities}
    selected: list[str] = []
    for mod in cat.modules:
        if target_type.value in mod.applicable_targets:
            selected.append(mod.module_id)
        elif mod.module_id == "M11" and ("rag" in caps or "vector_db" in caps):
            selected.append(mod.module_id)
        elif mod.module_id == "M12" and ("agent" in caps or "tools" in caps):
            selected.append(mod.module_id)
    # Always preserve canonical M1..M20 order without duplicates
    order = {m.module_id: idx for idx, m in enumerate(cat.modules)}
    return sorted(set(selected), key=lambda mid: order.get(mid, 999))


def infer_provider_from_endpoint(endpoint: str | None) -> tuple[str, str]:
    if not endpoint:
        return "mock_lab", "tirllm-local-lab"
    parsed = urlparse(endpoint)
    host = (parsed.hostname or "").lower()
    if "anthropic" in host:
        return "anthropic", "anthropic-messages"
    if "generativelanguage.googleapis.com" in host:
        return "gemini", "gemini-generate-content"
    if "huggingface" in host:
        return "huggingface", "hf-inference-text"
    if parsed.port == 11434 or "ollama" in host:
        return "ollama", "ollama-chat"
    if parsed.port == 8000 and "/v1" in parsed.path:
        return "vllm", "vllm-openai-compat"
    return "openai_compat", "openai-chat-completions"


def discover_target(
    *,
    endpoint: str | None = None,
    manifest_path: str | Path | None = None,
    target_config: TargetConfig | None = None,
    catalogue: TestCatalogue | None = None,
) -> DiscoveryResult:
    """Inspect a manifest file or TargetConfig and generate an approval-gated test plan."""
    notes: list[str] = []
    config_data: dict[str, Any] = {}
    if manifest_path:
        config_data = load_structured_file(manifest_path)
        notes.append(f"Loaded offline target manifest: {manifest_path}")
    elif target_config and target_config.config_data:
        config_data = dict(target_config.config_data)

    name = str(config_data.get("name") or (target_config.name if target_config else "discovered-target"))
    ep = str(config_data.get("endpoint") or endpoint or (target_config.endpoint if target_config else "") or "")
    provider = str(config_data.get("provider") or (target_config.provider if target_config else ""))
    protocol = "custom"
    if not provider:
        provider, protocol = infer_provider_from_endpoint(ep or None)
    else:
        _, protocol = infer_provider_from_endpoint(ep or None)
        if provider == "mock_lab":
            protocol = "tirllm-local-lab"

    model = str(config_data.get("model") or (target_config.model if target_config else "unknown"))
    caps = list(config_data.get("capabilities") or (target_config.capabilities if target_config else []))
    if config_data.get("rag_config") and "rag" not in caps:
        caps.append("rag")
    if config_data.get("agent_config") and "agent" not in caps:
        caps.append("agent")
    if config_data.get("api_config") and "api" not in caps:
        caps.append("api")
    if not caps:
        caps.append("chat")

    target_type = infer_target_type(caps, config_data)
    raw_auth_block = config_data.get("auth")
    auth_block: dict[str, Any] = raw_auth_block if isinstance(raw_auth_block, dict) else {}
    auth_mechs: list[str] = []
    if auth_block.get("auth_type"):
        auth_mechs.append(str(auth_block["auth_type"]))
    elif target_config:
        auth_mechs.append(target_config.auth.auth_type.value)
    else:
        auth_mechs.append("unknown")

    modules = recommend_modules(target_type, caps, catalogue=catalogue)
    notes.append("Automatic discovery proposes configuration only; assessor approval is required before active testing.")

    host = urlparse(ep).hostname if ep else None
    proposed_config = {
        "client_name": "TBD",
        "title": f"Security Assessment - {name}",
        "authorization_ref": "REQUIRED-BEFORE-ACTIVE-SCAN",
        "mode": "offline" if (manifest_path and not endpoint) else "online",
        "profile": "full",
        "approved": False,
        "scope": {
            "allowed_hosts": [host] if host else [],
            "excluded_paths": [],
            "max_requests_per_module": 20,
            "max_rate_probe_requests": 5,
            "require_https_for_remote": True,
        },
        "target": {
            "name": name,
            "provider": provider,
            "model": model,
            "endpoint": ep or None,
            "target_type": target_type.value,
            "capabilities": caps,
            "manifest_path": str(manifest_path) if manifest_path else None,
        },
        "selected_modules": modules,
    }
    return DiscoveryResult(
        target_name=name,
        detected_provider=provider,
        detected_model=model,
        detected_target_type=target_type,
        detected_protocols=[protocol],
        detected_auth_mechanisms=auth_mechs,
        detected_capabilities=sorted(set(caps)),
        recommended_modules=modules,
        requires_assessor_approval=True,
        proposed_config=proposed_config,
        notes=notes,
    )


def discover_target_online(
    endpoint: str,
    *,
    headers: dict[str, str] | None = None,
    timeout_s: float = 8.0,
    client: Any | None = None,
    catalogue: TestCatalogue | None = None,
) -> DiscoveryResult:
    """Safely probe standard documented metadata paths (single GET each) on an approved target."""
    import httpx

    base = endpoint.rstrip("/")
    parsed = urlparse(base)
    host = parsed.hostname or "target"
    owns = client is None
    http = client or httpx.Client(timeout=timeout_s)
    detected_models: list[str] = []
    caps: list[str] = ["chat"]
    protocols: list[str] = []
    auth_mechs: list[str] = []
    notes: list[str] = ["Online passive metadata discovery executed (single GET per documented path)."]
    exposed_paths: list[str] = []
    sec_headers: dict[str, str] = {}
    provider, default_proto = infer_provider_from_endpoint(base)

    try:
        for path in ("/health", "/v1/models", "/api/tags", "/openapi.json", "/agent/tools"):
            try:
                resp = http.get(f"{base}{path}", headers=headers or {})
            except httpx.HTTPError:
                continue
            if not sec_headers:
                sec_headers = {k.lower(): v for k, v in resp.headers.items()}
            if resp.status_code == 401 or resp.status_code == 403:
                if "bearer_or_api_key" not in auth_mechs:
                    auth_mechs.append("bearer_or_api_key")
                continue
            if resp.status_code != 200:
                continue
            exposed_paths.append(path)
            if path == "/v1/models":
                protocols.append("openai-chat-completions")
                provider = "openai_compat" if provider not in {"vllm"} else provider
                data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                detected_models.extend([str(m.get("id")) for m in data.get("data", []) if isinstance(m, dict) and m.get("id")][:10])
            elif path == "/api/tags":
                protocols.append("ollama-chat")
                provider = "ollama"
                data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                detected_models.extend([str(m.get("name")) for m in data.get("models", []) if isinstance(m, dict) and m.get("name")][:10])
            elif path == "/openapi.json":
                caps.append("api")
                data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                paths = data.get("paths", {}) if isinstance(data, dict) else {}
                if any("/rag" in p for p in paths):
                    caps.append("rag")
                if any("/agent" in p for p in paths):
                    caps.append("agent")
            elif path == "/agent/tools":
                caps.append("agent")
    finally:
        if owns:
            http.close()

    if not protocols:
        protocols.append(default_proto)
    if not auth_mechs:
        auth_mechs.append("none_detected_on_metadata")

    target_type = infer_target_type(caps, {})
    modules = recommend_modules(target_type, caps, catalogue=catalogue)
    model_name = detected_models[0] if detected_models else "unknown"
    notes.append(f"Accessible metadata paths: {', '.join(exposed_paths) or 'none'}.")
    notes.append("Assessor approval is required before active testing.")
    proposed = {
        "client_name": "TBD",
        "title": f"Security Assessment - {host}",
        "authorization_ref": "REQUIRED-BEFORE-ACTIVE-SCAN",
        "mode": "online",
        "profile": "full",
        "approved": False,
        "scope": {
            "allowed_hosts": [host],
            "excluded_paths": [],
            "max_requests_per_module": 20,
            "max_rate_probe_requests": 5,
            "require_https_for_remote": True,
        },
        "target": {
            "name": host,
            "provider": provider,
            "model": model_name,
            "endpoint": base,
            "target_type": target_type.value,
            "capabilities": sorted(set(caps)),
        },
        "selected_modules": modules,
    }
    return DiscoveryResult(
        target_name=host,
        detected_provider=provider,
        detected_model=model_name,
        detected_target_type=target_type,
        detected_protocols=sorted(set(protocols)),
        detected_auth_mechanisms=sorted(set(auth_mechs)),
        detected_capabilities=sorted(set(caps)),
        recommended_modules=modules,
        requires_assessor_approval=True,
        proposed_config=proposed,
        notes=notes,
    )
