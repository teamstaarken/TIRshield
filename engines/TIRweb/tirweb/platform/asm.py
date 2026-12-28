"""API Attack Surface Management (Shadow, Deprecated, Unknown, Unused & Ownership Analysis)."""

from __future__ import annotations

from typing import Any

from ..models import ApiInventory
from .db import TIRwebDatabase


def analyze_attack_surface(
    db: TIRwebDatabase,
    *,
    observed_inventory: ApiInventory | None = None,
    environment: str | None = None,
) -> dict[str, Any]:
    """
    Analyze the organization's API attack surface across registered assets and optionally
    an observed ApiInventory to identify shadow, deprecated, unauthenticated, and unused APIs.
    """
    assets = db.list_api_assets(environment=environment)
    registered_keys: set[tuple[str, str]] = set()
    deprecated_eps: list[dict[str, Any]] = []
    unauthenticated_eps: list[dict[str, Any]] = []
    exposure_breakdown: dict[str, int] = {"public": 0, "internal": 0, "partner": 0, "other": 0}
    spec_documented_keys: set[tuple[str, str]] = set()
    traffic_observed_keys: set[tuple[str, str]] = set()

    for asset in assets:
        exp = str(asset.get("exposure_level", "internal")).lower()
        exposure_breakdown[exp if exp in exposure_breakdown else "other"] += 1
        inv = asset.get("inventory") or {}
        for ep in inv.get("endpoints") or []:
            key = (str(ep.get("method", "GET")).upper(), str(ep.get("path", "")))
            registered_keys.add(key)
            sources = ep.get("sources") or []
            if any(s.startswith("openapi:") for s in sources):
                spec_documented_keys.add(key)
            if any(s.startswith(("har:", "js:", "manual_or_crawl")) for s in sources):
                traffic_observed_keys.add(key)
            if ep.get("deprecated"):
                deprecated_eps.append(
                    {"application": asset["application"], "api": asset["api_name"], "method": key[0], "path": key[1]}
                )
            if ep.get("auth_required") is False:
                unauthenticated_eps.append(
                    {"application": asset["application"], "api": asset["api_name"], "method": key[0], "path": key[1]}
                )

    shadow_apis: list[dict[str, Any]] = []
    if observed_inventory is not None:
        for ep in observed_inventory.endpoints:
            key = (ep.method.upper(), ep.path)
            if any(s.startswith("openapi:") for s in ep.sources):
                spec_documented_keys.add(key)
            if any(s.startswith(("har:", "js:", "manual_or_crawl")) for s in ep.sources):
                traffic_observed_keys.add(key)

            is_from_spec = any(s.startswith("openapi:") for s in ep.sources)
            if key not in registered_keys and not is_from_spec:
                shadow_apis.append(
                    {
                        "method": ep.method,
                        "path": ep.path,
                        "protocol": ep.protocol,
                        "sources": ep.sources,
                        "reason": "Observed in traffic/JS/crawl but absent from registered API inventory or OpenAPI spec.",
                    }
                )
            if ep.deprecated:
                deprecated_eps.append(
                    {"application": "observed", "api": observed_inventory.target, "method": ep.method, "path": ep.path}
                )
            if ep.auth_required is False:
                unauthenticated_eps.append(
                    {"application": "observed", "api": observed_inventory.target, "method": ep.method, "path": ep.path}
                )

    unused_documented: list[dict[str, str]] = []
    if traffic_observed_keys and spec_documented_keys:
        for method, path in sorted(spec_documented_keys - traffic_observed_keys):
            unused_documented.append({"method": method, "path": path})

    return {
        "registered_assets_count": len(assets),
        "registered_endpoints_count": len(registered_keys),
        "exposure_breakdown": exposure_breakdown,
        "shadow_apis": shadow_apis,
        "deprecated_endpoints": deprecated_eps,
        "unauthenticated_endpoints": unauthenticated_eps,
        "unused_documented_endpoints": unused_documented,
    }
