"""Security, scope, redaction, secret resolution, and audit port protocols."""

from dataclasses import dataclass
from typing import Any, Protocol

from tirai.contracts.target import TargetSpec
from tirai.domain.enums import OfflinePolicy


@dataclass(frozen=True)
class RedactionResult:
    """Result of deterministic redaction (never holds raw matched secrets)."""

    redacted_text: str
    redaction_profile: str
    replacement_count: int
    categories_hit: tuple[str, ...]


class SecretProvider(Protocol):
    """Resolves SecretRef URIs without persisting credentials in DB or logs."""

    def resolve(self, provider_uri: str) -> str: ...


class Redactor(Protocol):
    """Deterministic secret and sensitive-data redaction interface."""

    profile_name: str

    def redact_text(self, text: str) -> RedactionResult: ...

    def redact_mapping(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]: ...


class ScopeGuard(Protocol):
    """Validates target URLs, resolved IPs, and offline egress policies."""

    def check_target(self, target: TargetSpec, offline_policy: OfflinePolicy) -> list[str]:
        """Validate target against allowlist, SSRF rules, and offline policy.

        Raises ScopeViolationError or OfflinePolicyError on violation.
        Returns resolved IP strings checked for audit traceability.
        """
        ...


class AuditLogger(Protocol):
    """Append-only tamper-evident audit event writer."""

    def record(
        self,
        actor_id: str | None,
        action: str,
        entity_type: str,
        entity_id: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        """Append a redacted audit event and return its event_id."""
        ...

    def verify_chain(self) -> tuple[bool, int, str | None]:
        """Verify full SHA-256 hash chain; return (ok, event_count, error_detail)."""
        ...
