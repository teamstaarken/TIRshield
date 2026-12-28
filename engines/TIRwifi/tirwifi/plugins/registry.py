"""Plugin-based extensibility registry for custom TIRwifi wireless checks and vendor adapters."""

from __future__ import annotations

import importlib.metadata
import importlib.util
from pathlib import Path
from typing import Any, Protocol


class TIRwifiPlugin(Protocol):
    plugin_id: str
    name: str
    version: str

    def run_check(self, engagement_id: str, context: dict[str, Any]) -> list[dict[str, Any]]: ...


class PluginManager:
    """Discovers and executes local or entry-point TIRwifi plugins safely."""

    ENTRY_POINT_GROUP = "tirwifi.plugins"

    def __init__(self, plugin_dir: Path | None = None) -> None:
        self.plugin_dir = plugin_dir
        self._plugins: dict[str, Any] = {}

    def discover(self) -> list[dict[str, str]]:
        discovered: list[dict[str, str]] = []
        # 1. Python package entry_points
        try:
            eps = importlib.metadata.entry_points(group=self.ENTRY_POINT_GROUP)
            for ep in eps:
                obj = ep.load()
                inst = obj() if callable(obj) else obj
                pid = str(getattr(inst, "plugin_id", ep.name))
                self._plugins[pid] = inst
                discovered.append({"plugin_id": pid, "name": str(getattr(inst, "name", ep.name)), "source": "entry_point"})
        except Exception:
            pass

        # 2. Local directory plugins (*.py)
        if self.plugin_dir and Path(self.plugin_dir).exists():
            for py_file in sorted(Path(self.plugin_dir).glob("*.py")):
                spec = importlib.util.spec_from_file_location(f"tirwifi_ext_{py_file.stem}", py_file)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    if hasattr(mod, "register_plugin"):
                        inst = mod.register_plugin()
                        pid = str(getattr(inst, "plugin_id", py_file.stem))
                        self._plugins[pid] = inst
                        discovered.append({"plugin_id": pid, "name": str(getattr(inst, "name", pid)), "source": str(py_file)})
        return discovered

    def execute_plugin(self, plugin_id: str, engagement_id: str, context: dict[str, Any]) -> list[dict[str, Any]]:
        if plugin_id not in self._plugins:
            raise KeyError(f"Plugin '{plugin_id}' is not loaded.")
        return list(self._plugins[plugin_id].run_check(engagement_id, context))
