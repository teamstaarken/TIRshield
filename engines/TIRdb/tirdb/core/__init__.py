"""Core infrastructure package for TIRdb."""

from .compliance import ComplianceMapper
from .correlation import TIREcosystemIntegrator, deduplicate_and_assign_ids
from .cvss import calculate_cvss31_score, calculate_cvss40_score, calculate_cvss_score, format_cvss, score_to_severity
from .models import (
    EXTENSIBLE_ENGINES,
    INITIAL_ENGINES,
    AssessmentType,
    AuthProfile,
    AuthRequirementStatus,
    ComplianceReference,
    DatabaseEngine,
    DiscoveryAsset,
    EngagementRecord,
    EvidenceItem,
    ExposureScope,
    Finding,
    ModuleExecutionResult,
    RetestStatus,
    SafetyOptions,
    ServiceStatus,
    Severity,
    TargetAsset,
    ValidationStatus,
)
from .safety import AuditLogger, AuthorizationError, EmergencyStopError, SafetyGuard, ScopeViolationError
from .secrets import CredentialLease, EncryptedSecretVault, OSSecretStoreAdapter, SecretRedactor
from .storage import TIRdbStorage

__all__ = [
    "AssessmentType",
    "AuditLogger",
    "AuthProfile",
    "AuthRequirementStatus",
    "AuthorizationError",
    "ComplianceMapper",
    "ComplianceReference",
    "CredentialLease",
    "DatabaseEngine",
    "DiscoveryAsset",
    "EmergencyStopError",
    "EncryptedSecretVault",
    "EngagementRecord",
    "EvidenceItem",
    "ExposureScope",
    "EXTENSIBLE_ENGINES",
    "Finding",
    "INITIAL_ENGINES",
    "ModuleExecutionResult",
    "OSSecretStoreAdapter",
    "RetestStatus",
    "SafetyGuard",
    "SafetyOptions",
    "ScopeViolationError",
    "SecretRedactor",
    "ServiceStatus",
    "Severity",
    "TIREcosystemIntegrator",
    "TIRdbStorage",
    "TargetAsset",
    "ValidationStatus",
    "calculate_cvss31_score",
    "calculate_cvss40_score",
    "calculate_cvss_score",
    "deduplicate_and_assign_ids",
    "format_cvss",
    "score_to_severity",
]
