"""Domain exception hierarchy."""


class TiraiError(Exception):
    """Base error for all TIRai domain and application failures."""


class NotFoundError(TiraiError):
    """Requested entity does not exist."""


class ContractValidationError(TiraiError):
    """Payload violates a versioned TIRai contract."""


class StateTransitionError(TiraiError):
    """Attempted invalid lifecycle state transition."""


class AuthorizationError(TiraiError):
    """Engagement authorization is missing, inactive, expired, or insufficient."""


class ScopeViolationError(TiraiError):
    """Target URL, host, resolved IP, or path violates scope or SSRF rules."""


class OfflinePolicyError(TiraiError):
    """Selected engine, capability, or target violates offline/egress policy."""


class BudgetExceededError(TiraiError):
    """Configured execution budget ceiling has been reached or exceeded."""


class ValidationRequiredError(TiraiError):
    """Target connectivity and authentication validation has not passed."""


class AdapterNotFoundError(TiraiError):
    """Requested engine adapter is not registered."""


class IncompatibleEngineError(TiraiError):
    """Engine adapter cannot execute the requested target or profile."""


class AuditIntegrityError(TiraiError):
    """Audit event hash chain verification detected tampering or corruption."""
