"""Hexagonal port interfaces (Python Protocols) for TIRai."""

from tirai.ports.adapter import EngineAdapter
from tirai.ports.connectivity import ConnectivityProbe
from tirai.ports.reporting import ReportExporter
from tirai.ports.repositories import UnitOfWork
from tirai.ports.sandbox import (
    CancelCheck,
    ExecutionSandbox,
    SandboxResult,
    TargetProxyFactory,
    TargetProxyHandle,
)
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard, SecretProvider
from tirai.ports.storage import ArtifactWriteResult, EvidenceStore

__all__ = [
    "ArtifactWriteResult",
    "AuditLogger",
    "CancelCheck",
    "ConnectivityProbe",
    "EngineAdapter",
    "EvidenceStore",
    "ExecutionSandbox",
    "Redactor",
    "ReportExporter",
    "SandboxResult",
    "ScopeGuard",
    "SecretProvider",
    "TargetProxyFactory",
    "TargetProxyHandle",
    "UnitOfWork",
]
