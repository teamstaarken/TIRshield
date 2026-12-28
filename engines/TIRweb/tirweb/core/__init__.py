"""Shared core infrastructure for credential masking, evidence capture, and multi-role identity management."""

from .evidence import build_repro_curl, capture_http_exchange
from .identities import IdentityPool, IdentityProfile
from .redaction import mask_secret_value, redact_headers, redact_text, redact_url
from .safety import AuditLogger, EngagementMetadata, SafetyGuard

__all__ = [
    "AuditLogger",
    "EngagementMetadata",
    "IdentityPool",
    "IdentityProfile",
    "SafetyGuard",
    "build_repro_curl",
    "capture_http_exchange",
    "mask_secret_value",
    "redact_headers",
    "redact_text",
    "redact_url",
]
