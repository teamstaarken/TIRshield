"""Backwards-compatible wrapper around `siig.collectors.handle_enum`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from siig.collectors.declarative import load_declarative_registry
from siig.collectors.handle_enum import DEFAULT_SIGNATURES_PATH, HandleEnumCollector


@dataclass(frozen=True, slots=True)
class PlatformSpec:
    """Thin view over declarative platform signature dicts for test/plugin callers."""

    name: str
    category: str
    spec: dict[str, Any]


DEFAULT_PLATFORMS: tuple[PlatformSpec, ...] = tuple(
    PlatformSpec(
        name=str(p["name"]),
        category=str(p.get("category", "social")),
        spec=p,
    )
    for p in (load_declarative_registry(DEFAULT_SIGNATURES_PATH).get("platforms") or [])
    if isinstance(p, dict)
)


class UsernamePivotAdapter(HandleEnumCollector):
    """Compatibility wrapper accepting `PlatformSpec` or raw signature dicts."""

    def __init__(self, *, platforms: tuple[PlatformSpec, ...] | list[dict[str, Any]] | None = None, **kwargs: Any) -> None:
        raw_list: list[dict[str, Any]] | None = None
        if platforms is not None:
            raw_list = [p.spec if isinstance(p, PlatformSpec) else p for p in platforms]
        super().__init__(platforms=raw_list, **kwargs)


__all__ = ["DEFAULT_PLATFORMS", "HandleEnumCollector", "PlatformSpec", "UsernamePivotAdapter"]
