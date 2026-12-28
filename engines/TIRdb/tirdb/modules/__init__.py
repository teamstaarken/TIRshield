"""Module registry for all 13 mandatory TIRdb security assessment modules (M01-M13)."""

from __future__ import annotations

from .base import AssessmentContext, BaseSecurityModule
from .m01_discovery import DiscoveryModule
from .m02_authentication import AuthenticationModule
from .m03_sqli import SQLInjectionModule
from .m04_nosqli import NoSQLSecurityModule
from .m05_privileges import PrivilegeEscalationModule
from .m06_procedures import ProceduresOSSecurityModule
from .m07_encryption import EncryptionDataProtectionModule
from .m08_backup import BackupSecurityModule
from .m09_audit import AuditLoggingModule
from .m10_cve import CVEAssessmentModule
from .m11_network import NetworkExposureModule
from .m12_app_integration import AppIntegrationModule
from .m13_lateral_movement import LateralMovementModule

ALL_MODULES: tuple[BaseSecurityModule, ...] = (
    DiscoveryModule(),
    AuthenticationModule(),
    SQLInjectionModule(),
    NoSQLSecurityModule(),
    PrivilegeEscalationModule(),
    ProceduresOSSecurityModule(),
    EncryptionDataProtectionModule(),
    BackupSecurityModule(),
    AuditLoggingModule(),
    CVEAssessmentModule(),
    NetworkExposureModule(),
    AppIntegrationModule(),
    LateralMovementModule(),
)

MODULE_BY_KEY: dict[str, BaseSecurityModule] = {}
for _mod in ALL_MODULES:
    MODULE_BY_KEY[_mod.module_key] = _mod
    MODULE_BY_KEY[_mod.module_id.lower()] = _mod

# Common aliases matching SOW Section 5.3 & Section 10 CLI examples
MODULE_BY_KEY["auth"] = MODULE_BY_KEY["authentication"]
MODULE_BY_KEY["privs"] = MODULE_BY_KEY["privileges"]
MODULE_BY_KEY["privilege_escalation"] = MODULE_BY_KEY["privileges"]
MODULE_BY_KEY["logging"] = MODULE_BY_KEY["audit"]
MODULE_BY_KEY["app"] = MODULE_BY_KEY["app_integration"]
MODULE_BY_KEY["lateral"] = MODULE_BY_KEY["lateral_movement"]


def resolve_modules(module_names: list[str] | None = None) -> list[BaseSecurityModule]:
    """Resolve user-requested module names/IDs ('all', 'complete', or comma-separated keys)."""
    if not module_names or any(m.strip().lower() in ("all", "complete") for m in module_names):
        return list(ALL_MODULES)
    selected: list[BaseSecurityModule] = []
    seen_ids: set[str] = set()
    for name in module_names:
        key = name.strip().lower()
        if not key:
            continue
        mod = MODULE_BY_KEY.get(key)
        if mod is None:
            valid = ", ".join(m.module_key for m in ALL_MODULES)
            raise ValueError(f"Unknown assessment module '{name}'. Valid modules: {valid}")
        if mod.module_id not in seen_ids:
            seen_ids.add(mod.module_id)
            selected.append(mod)
    return selected


__all__ = [
    "ALL_MODULES",
    "AssessmentContext",
    "BaseSecurityModule",
    "MODULE_BY_KEY",
    "resolve_modules",
]
