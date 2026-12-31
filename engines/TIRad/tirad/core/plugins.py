from __future__ import annotations

"""
TIRad M30 (F1) — Plugin-Based Assessment Framework.

Provides a standard module interface, registration, capability discovery,
dependency & compatibility checks, input/output schema validation, execution
timeouts, permission declarations, and guardrail enforcement.
"""

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from tirad import __version__
from tirad.core.guardrails import assert_capability_allowed


@dataclass(frozen=True)
class PluginManifest:
    plugin_id: str
    name: str
    version: str
    capabilities: Tuple[str, ...]
    dependencies: Tuple[str, ...] = ()
    required_permissions: Tuple[str, ...] = ("read_only",)
    min_tirad_version: str = "1.0.0"
    required_input_keys: Tuple[str, ...] = ()
    timeout_seconds: float = 10.0


@dataclass
class RegisteredPlugin:
    manifest: PluginManifest
    handler: Callable[[Dict[str, Any]], Dict[str, Any]]
    health_check: Optional[Callable[[], Tuple[bool, str]]] = None
    last_status: str = "registered"
    metadata: Dict[str, Any] = field(default_factory=dict)


def _semver_tuple(ver: str) -> Tuple[int, ...]:
    parts = []
    for tok in str(ver or "0").strip().lstrip("vV").split("."):
        digits = "".join(ch for ch in tok if ch.isdigit())
        parts.append(int(digits or 0))
    return tuple(parts)


class PluginRegistry:
    def __init__(self, *, tirad_version: str = __version__) -> None:
        self.tirad_version = tirad_version
        self._plugins: Dict[str, RegisteredPlugin] = {}

    def register(
        self,
        manifest: PluginManifest,
        handler: Callable[[Dict[str, Any]], Dict[str, Any]],
        *,
        health_check: Optional[Callable[[], Tuple[bool, str]]] = None,
    ) -> None:
        # Enforce GR-001..GR-007 safety guardrails on plugin ID & capabilities
        assert_capability_allowed(manifest.plugin_id, mode="plugin_register")
        for cap in manifest.capabilities:
            assert_capability_allowed(cap, mode="plugin_register")

        if _semver_tuple(self.tirad_version) < _semver_tuple(manifest.min_tirad_version):
            raise ValueError(
                f"Plugin '{manifest.plugin_id}' requires TIRad >= {manifest.min_tirad_version} "
                f"(current: {self.tirad_version})"
            )
        self._plugins[manifest.plugin_id] = RegisteredPlugin(
            manifest=manifest, handler=handler, health_check=health_check
        )

    def discover_capabilities(self) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for pid, rp in sorted(self._plugins.items()):
            for cap in rp.manifest.capabilities:
                out.setdefault(cap, []).append(pid)
        return out

    def check_health(self) -> Dict[str, Dict[str, Any]]:
        report: Dict[str, Dict[str, Any]] = {}
        for pid, rp in sorted(self._plugins.items()):
            missing_deps = [d for d in rp.manifest.dependencies if d not in self._plugins]
            if missing_deps:
                report[pid] = {"healthy": False, "detail": f"Missing dependencies: {missing_deps}"}
                continue
            if rp.health_check is None:
                report[pid] = {"healthy": True, "detail": "ok (no custom health check)"}
                continue
            try:
                ok, msg = rp.health_check()
                report[pid] = {"healthy": bool(ok), "detail": str(msg)}
            except Exception as exc:
                report[pid] = {"healthy": False, "detail": f"{type(exc).__name__}: {exc}"}
        return report

    def execute(self, plugin_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if plugin_id not in self._plugins:
            raise KeyError(f"Unknown plugin: '{plugin_id}'")
        rp = self._plugins[plugin_id]
        missing_deps = [d for d in rp.manifest.dependencies if d not in self._plugins]
        if missing_deps:
            raise RuntimeError(f"Plugin '{plugin_id}' missing dependencies: {missing_deps}")
        if not isinstance(payload, dict):
            raise TypeError("Plugin input payload must be a dict")
        missing_keys = [k for k in rp.manifest.required_input_keys if k not in payload]
        if missing_keys:
            raise ValueError(f"Plugin '{plugin_id}' missing required input keys: {missing_keys}")

        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(rp.handler, payload)
            try:
                result = fut.result(timeout=max(0.1, float(rp.manifest.timeout_seconds)))
            except FuturesTimeout as exc:
                rp.last_status = "timeout"
                raise TimeoutError(f"Plugin '{plugin_id}' exceeded timeout ({rp.manifest.timeout_seconds}s)") from exc

        if not isinstance(result, dict):
            rp.last_status = "invalid_output"
            raise ValueError(f"Plugin '{plugin_id}' output must be a dict matching schema")
        if "findings" in result and not isinstance(result["findings"], list):
            rp.last_status = "invalid_output"
            raise ValueError(f"Plugin '{plugin_id}' output 'findings' must be a list")
        rp.last_status = "ok"
        return result


def build_default_plugin_registry() -> PluginRegistry:
    """Register core logical packs M21-M30 for capability discovery & doctor checks."""
    reg = PluginRegistry()
    packs = [
        ("M21-ad-gpo-intel", "AD-GPO & ADCS Deep Intelligence", ("gpo_deep", "adcs_advanced")),
        ("M22-laps-endpoint", "AD-LAPS & Endpoint Security", ("laps_audit", "endpoint_posture")),
        ("M23-identity-drift", "Identity Drift & Lifecycle Intelligence", ("privilege_drift", "lifecycle", "hybrid_deep")),
        ("M24-auth-baseline", "AD Authentication Baseline", ("auth_baseline",)),
        ("M25-net-protocol", "Network Protocol & IPv6 Intelligence", ("protocol_intel", "ipv6_audit")),
        ("M26-net-segmentation", "Network Segmentation & Asset Graph", ("segmentation_policy", "asset_graph")),
        ("M27-path-feasibility", "Attack Path Feasibility & Identity Correlation", ("feasibility", "blast_radius", "identity_correlation")),
        ("M28-remediation-sim", "Remediation Simulation Engine", ("remediation_simulator",)),
        ("M29-coverage-history", "Coverage, Freshness, Drift & Benchmarks", ("freshness", "baseline_diff", "coverage", "benchmarks")),
        ("M30-enterprise-ops", "SIEM, Narrative, Plugins, Doctor & Perf", ("siem_export", "narrative", "diagnostics")),
    ]
    for pid, name, caps in packs:
        reg.register(
            PluginManifest(plugin_id=pid, name=name, version=__version__, capabilities=caps),
            lambda payload, _pid=pid: {"plugin": _pid, "status": "ready", "findings": []},
        )
    return reg
