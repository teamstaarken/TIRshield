"""Plugin registry for reusable protocol security adapters (M8)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from tirinfra.core.models import AssetRecord, FindingRecord, ServiceRecord

AdapterFunc = Callable[[AssetRecord, ServiceRecord], list[FindingRecord]]


@dataclass(frozen=True)
class ProtocolAdapter:
    adapter_id: str
    protocol_name: str
    ports: frozenset[int]
    service_names: frozenset[str]
    safety_note: str
    evaluator: AdapterFunc


class ProtocolRegistry:
    """Allows registering new protocols without modifying discovery or orchestration."""

    def __init__(self) -> None:
        self._adapters: list[ProtocolAdapter] = []

    def register(self, adapter: ProtocolAdapter) -> None:
        self._adapters = [a for a in self._adapters if a.adapter_id != adapter.adapter_id]
        self._adapters.append(adapter)

    def match_adapters(self, service: ServiceRecord) -> list[ProtocolAdapter]:
        svc_lower = service.service_name.lower()
        return [
            a
            for a in self._adapters
            if service.port in a.ports or (svc_lower != "unknown" and svc_lower in a.service_names)
        ]

    def list_adapters(self) -> list[ProtocolAdapter]:
        return list(self._adapters)


GLOBAL_PROTOCOL_REGISTRY = ProtocolRegistry()
