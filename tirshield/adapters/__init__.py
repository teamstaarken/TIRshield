"""Standardized adapter layer for all 11 isolated TIR ecosystem engines."""

from tirshield.adapters.base import EngineAdapter, run_subprocess_safe
from tirshield.adapters.registry import AdapterRegistry, create_default_registry

__all__ = ["AdapterRegistry", "EngineAdapter", "create_default_registry", "run_subprocess_safe"]
