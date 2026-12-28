"""Isolated SecretStore keeping credentials out of DB, logs, and reports."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable

from tirllm.core.errors import SecretAccessError

REDACTED = "[REDACTED]"

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-+/=]{12,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)

_SENSITIVE_KEY_NAMES = {
    "api_key",
    "apikey",
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "password",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "token",
    "x-api-key",
}


class SecretStore:
    """Resolves credentials from env vars or ephemeral memory without persisting them."""

    def __init__(self, initial: dict[str, str] | None = None) -> None:
        self._memory: dict[str, str] = dict(initial or {})

    def set(self, ref: str, value: str) -> None:
        if not ref or not value:
            raise SecretAccessError("Secret reference and value must be non-empty.")
        self._memory[ref] = value

    def get(self, ref: str, default: str | None = None) -> str | None:
        """Resolve `env:VAR_NAME` or memory/environment key."""
        if not ref:
            return default
        if ref.startswith("env:"):
            env_name = ref[4:]
            return os.environ.get(env_name, default)
        if ref in self._memory:
            return self._memory[ref]
        return os.environ.get(ref, default)

    def require(self, ref: str) -> str:
        value = self.get(ref)
        if value is None:
            raise SecretAccessError(f"Secret reference '{ref}' is not configured.")
        return value

    def known_values(self) -> list[str]:
        return [v for v in self._memory.values() if len(v) >= 4]

    def redact_text(self, text: str, extra_secrets: Iterable[str] = ()) -> str:
        """Mask known secret values and common credential patterns."""
        if not text:
            return text
        sanitized = text
        for secret in list(self._memory.values()) + list(extra_secrets):
            if secret and len(secret) >= 4:
                sanitized = sanitized.replace(secret, REDACTED)
        for pattern in _SECRET_VALUE_PATTERNS:
            sanitized = pattern.sub(REDACTED, sanitized)
        return sanitized

    def redact_mapping(self, data: dict[str, object]) -> dict[str, object]:
        """Recursively redact sensitive keys and credential patterns in dicts."""
        result: dict[str, object] = {}
        for key, value in data.items():
            lowered = str(key).lower()
            if lowered in _SENSITIVE_KEY_NAMES:
                result[key] = REDACTED
            elif isinstance(value, dict):
                result[key] = self.redact_mapping(value)
            elif isinstance(value, list):
                result[key] = [
                    self.redact_mapping(item)
                    if isinstance(item, dict)
                    else self.redact_text(item)
                    if isinstance(item, str)
                    else item
                    for item in value
                ]
            elif isinstance(value, str):
                result[key] = self.redact_text(value)
            else:
                result[key] = value
        return result


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Module-level convenience redactor using pattern matching plus optional values."""
    return SecretStore().redact_text(text, extra_secrets=extra_secrets)


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Return a copy of HTTP headers with authentication/cookie values redacted."""
    if not headers:
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_KEY_NAMES:
            out[k] = REDACTED
        else:
            out[k] = redact_text(v)
    return out
