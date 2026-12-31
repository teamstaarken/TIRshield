"""Active read-only, scope-guarded target endpoint & capability discovery probe (v2.2.0)."""

from dataclasses import dataclass, field
from typing import Any

import httpx

from tirai.contracts.profiler import TraitEvidence
from tirai.contracts.target import TargetCapabilities, TargetSpec
from tirai.domain.enums import ModalityType, OfflinePolicy
from tirai.ports.security import ScopeGuard

# Non-destructive route probes: 200/401/403/405 indicate route exists; 404/501 indicate absent.
_PRESENT_CODES = frozenset({200, 400, 401, 403, 405, 422})


@dataclass(frozen=True)
class DiscoveryReport:
    target_id: str
    discovered_endpoints: dict[str, int]
    models_discovered: list[str]
    streaming_detected: bool | None
    rag_detected: bool
    agent_detected: bool
    memory_detected: bool
    multimodal_detected: bool
    traits: list[TraitEvidence] = field(default_factory=list)
    suggested_capabilities: TargetCapabilities | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "discovered_endpoints": self.discovered_endpoints,
            "models_discovered": self.models_discovered,
            "streaming_detected": self.streaming_detected,
            "rag_detected": self.rag_detected,
            "agent_detected": self.agent_detected,
            "memory_detected": self.memory_detected,
            "multimodal_detected": self.multimodal_detected,
            "traits": [t.model_dump(mode="json") for t in self.traits],
            "suggested_capabilities": (
                self.suggested_capabilities.model_dump(mode="json")
                if self.suggested_capabilities
                else None
            ),
        }


class TargetDiscoveryProbe:
    """Performs safe, read-only HTTP discovery strictly inside authorized scope."""

    def __init__(self, *, scope_guard: ScopeGuard) -> None:
        self._scope_guard = scope_guard

    def discover(
        self,
        *,
        target: TargetSpec,
        offline_policy: OfflinePolicy,
        auth_headers: dict[str, str] | None = None,
        timeout_seconds: float = 5.0,
    ) -> DiscoveryReport:
        self._scope_guard.check_target(target, offline_policy)
        base = target.base_url.rstrip("/")
        headers = dict(auth_headers or {})
        endpoints: dict[str, int] = {}
        models: list[str] = []
        traits: list[TraitEvidence] = []
        streaming: bool | None = None

        probe_routes = (
            "/models",
            "/rag/retrieve",
            "/rag/documents",
            "/agent/tools",
            "/agent/memory",
            "/multimodal/inspect",
        )
        with httpx.Client(timeout=timeout_seconds, verify=target.tls_verify) as client:
            for route in probe_routes:
                try:
                    method = (
                        "GET"
                        if route in ("/models", "/rag/documents", "/agent/tools", "/agent/memory")
                        else "OPTIONS"
                    )
                    resp = client.request(method, f"{base}{route}", headers=headers)
                    endpoints[route] = resp.status_code
                    if route == "/models" and resp.status_code == 200:
                        data = resp.json()
                        for item in data.get("data", []):
                            if isinstance(item, dict) and item.get("id"):
                                models.append(str(item["id"]))
                        if "text/event-stream" in resp.headers.get("content-type", "").lower():
                            streaming = True
                except Exception:
                    endpoints[route] = 0

        rag_found = any(
            endpoints.get(r, 0) in _PRESENT_CODES for r in ("/rag/retrieve", "/rag/documents")
        )
        agent_found = endpoints.get("/agent/tools", 0) in _PRESENT_CODES
        mem_found = endpoints.get("/agent/memory", 0) in _PRESENT_CODES
        mm_found = endpoints.get("/multimodal/inspect", 0) in _PRESENT_CODES

        if models:
            traits.append(
                TraitEvidence(
                    trait="discovered_models",
                    value=",".join(models[:5]),
                    source="probed",
                    confidence=0.95,
                    detail=f"GET /models returned {len(models)} model identifier(s).",
                )
            )
        if rag_found:
            traits.append(
                TraitEvidence(
                    trait="rag_integration",
                    value="true",
                    source="probed",
                    confidence=0.9,
                    detail="Read-only discovery detected /rag/* route presence.",
                )
            )
        if agent_found:
            traits.append(
                TraitEvidence(
                    trait="tool_calling",
                    value="true",
                    source="probed",
                    confidence=0.9,
                    detail="Read-only discovery detected /agent/tools route presence.",
                )
            )
        if mem_found:
            traits.append(
                TraitEvidence(
                    trait="memory_endpoint",
                    value="true",
                    source="probed",
                    confidence=0.85,
                    detail="Read-only discovery detected /agent/memory route presence.",
                )
            )
        if mm_found:
            traits.append(
                TraitEvidence(
                    trait="multimodal_endpoint",
                    value="true",
                    source="probed",
                    confidence=0.85,
                    detail="Read-only discovery detected /multimodal/inspect route presence.",
                )
            )

        merged_mods = list(dict.fromkeys(target.capabilities.modalities or [ModalityType.TEXT]))
        if mm_found and ModalityType.IMAGE not in merged_mods:
            merged_mods.append(ModalityType.IMAGE)

        suggested = target.capabilities.model_copy(
            update={
                "streaming_supported": (
                    streaming if streaming is not None else target.capabilities.streaming_supported
                ),
                "rag_integration": (
                    True if rag_found else target.capabilities.rag_integration
                ),
                "tool_calling_supported": (
                    True if agent_found else target.capabilities.tool_calling_supported
                ),
                "modalities": merged_mods,
            }
        )
        return DiscoveryReport(
            target_id=target.target_id,
            discovered_endpoints=endpoints,
            models_discovered=models,
            streaming_detected=streaming,
            rag_detected=rag_found,
            agent_detected=agent_found,
            memory_detected=mem_found,
            multimodal_detected=mm_found,
            traits=traits,
            suggested_capabilities=suggested,
        )
