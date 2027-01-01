"""Registry managing all 15 isolated TIR ecosystem engine adapters."""

from __future__ import annotations

from tirshield.adapters.base import EngineAdapter
from tirshield.adapters.engines import ALL_ADAPTER_CLASSES
from tirshield.config import Settings
from tirshield.models import EngineHealth


class AdapterRegistry:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._adapters: dict[str, EngineAdapter] = {
            cls.engine_id: cls(settings) for cls in ALL_ADAPTER_CLASSES
        }

    def list_ids(self) -> list[str]:
        return list(self._adapters.keys())

    def all(self) -> list[EngineAdapter]:
        return list(self._adapters.values())

    def get(self, engine_id: str) -> EngineAdapter:
        if engine_id not in self._adapters:
            raise KeyError(f"Unknown engine adapter: {engine_id}")
        return self._adapters[engine_id]

    def doctor_all(self) -> list[EngineHealth]:
        return [adapter.doctor() for adapter in self._adapters.values()]


def create_default_registry(settings: Settings) -> AdapterRegistry:
    return AdapterRegistry(settings)
