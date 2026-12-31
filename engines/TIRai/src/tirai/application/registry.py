"""Dynamic engine adapter registry using Python entry_points (zero core edits for new engines)."""

from importlib.metadata import entry_points

from tirai.contracts.engine import EngineCapabilityManifest, RuntimeHealth
from tirai.domain.exceptions import AdapterNotFoundError
from tirai.ports.adapter import EngineAdapter

ENTRY_POINT_GROUP = "tirai.adapters"


class AdapterRegistry:
    """Discovers, stores, and inspects registered EngineAdapter plugins."""

    def __init__(self) -> None:
        self._adapters: dict[str, EngineAdapter] = {}

    def register(self, adapter: EngineAdapter) -> None:
        manifest = adapter.manifest()
        self._adapters[manifest.engine_id] = adapter

    def discover_entry_points(self, group: str = ENTRY_POINT_GROUP) -> list[str]:
        """Load installed plugins advertising the tirai.adapters entry point group."""
        discovered: list[str] = []
        for ep in entry_points(group=group):
            adapter_cls = ep.load()
            adapter = adapter_cls() if callable(adapter_cls) else adapter_cls
            if not isinstance(adapter, EngineAdapter):
                raise TypeError(f"Entry point {ep.name!r} does not implement EngineAdapter")
            self.register(adapter)
            discovered.append(adapter.manifest().engine_id)
        return sorted(discovered)

    def get(self, engine_id: str) -> EngineAdapter:
        if engine_id not in self._adapters:
            raise AdapterNotFoundError(
                f"Engine adapter {engine_id!r} is not registered. "
                f"Available: {sorted(self._adapters)}"
            )
        return self._adapters[engine_id]

    def list_manifests(self) -> list[EngineCapabilityManifest]:
        return [
            self._adapters[engine_id].manifest()
            for engine_id in sorted(self._adapters)
        ]

    def probe_all(self) -> list[RuntimeHealth]:
        return [
            self._adapters[engine_id].probe_runtime()
            for engine_id in sorted(self._adapters)
        ]
