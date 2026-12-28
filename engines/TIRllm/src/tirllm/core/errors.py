"""Typed exception hierarchy for TIRllm."""


class TIRllmError(Exception):
    """Base error for all TIRllm failures."""


class ConfigurationError(TIRllmError):
    """Invalid configuration, engagement file, or manifest."""


class ScopeViolationError(TIRllmError):
    """Requested target or action falls outside approved engagement scope."""


class ApprovalRequiredError(TIRllmError):
    """Active assessment attempted without explicit assessor approval."""


class OfflineModeError(TIRllmError):
    """Network access attempted while operating in offline mode."""


class AdapterError(TIRllmError):
    """Provider, RAG, or agent adapter communication error."""


class DatabaseError(TIRllmError):
    """Database persistence or migration error."""


class EvidenceIntegrityError(TIRllmError):
    """Evidence hash verification mismatch."""


class SecretAccessError(TIRllmError):
    """Requested secret reference could not be resolved."""
