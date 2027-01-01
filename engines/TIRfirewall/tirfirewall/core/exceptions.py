"""Exception hierarchy for TIRfirewall."""

from __future__ import annotations


class TIRFirewallError(Exception):
    """Base exception for all TIRfirewall errors."""


class SecurityViolationError(TIRFirewallError):
    """Raised when an untrusted input or operation violates security bounds."""


class PathTraversalError(SecurityViolationError):
    """Raised when a path escapes its confined directory."""


class InputLimitError(SecurityViolationError):
    """Raised when a config file, archive, or YAML exceeds safety limits."""


class ScopeViolationError(SecurityViolationError):
    """Raised when an operation is attempted without authorization or outside scope."""


class ReadOnlyViolationError(SecurityViolationError):
    """Raised when a connector attempts a write/mutation operation."""


class UnsupportedVendorError(TIRFirewallError):
    """Raised when no adapter matches or a vendor operation is unsupported."""


class ConfigurationParseError(TIRFirewallError):
    """Raised when a firewall configuration cannot be parsed."""


class EvidenceIntegrityError(TIRFirewallError):
    """Raised when an evidence SHA-256 hash verification fails."""


class InvalidTransitionError(TIRFirewallError):
    """Raised on an illegal finding lifecycle state transition."""


class DatabaseError(TIRFirewallError):
    """Raised on persistence failures."""
