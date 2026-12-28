"""Secret & PII redaction plus spreadsheet formula-injection neutralization."""

from __future__ import annotations

import re
from typing import Any

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private keys
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Authorization / Bearer / Basic headers
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|digest)\s+)([^\s,;\"']+)"),
        r"\1[REDACTED]",
    ),
    # SNMP community strings in IOS/Junos/FortiOS style lines
    (
        re.compile(r"(?i)(snmp-server\s+community\s+)(\S+)"),
        r"\1[REDACTED_COMMUNITY]",
    ),
    (
        re.compile(r"(?i)(set\s+community\s+)(\"[^\"]+\"|\S+)"),
        r"\1[REDACTED_COMMUNITY]",
    ),
    (
        re.compile(r"(?i)(community\s*[:=]\s*)([\"']?)([^\"'\s,;]+)\2"),
        r"\1[REDACTED_COMMUNITY]",
    ),
    # Passwords, secrets, hashes, tokens, API keys in key=value or CLI lines
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|enable\s+secret|api[_-]?key|access[_-]?token|"
            r"auth[_-]?token|client[_-]?secret|private[_-]?key|bind[_-]?pw|smtp[_-]?pass|"
            r"psk|pre-shared-key|wpapsk)\b\s*(?:[:=]|(?:\s+[0-9])?\s+)\s*)([\"']?)([^\s\"',;]+)\2"
        ),
        r"\1[REDACTED]",
    ),
    # Set-Cookie / Cookie session identifiers
    (
        re.compile(r"(?i)((?:set-)?cookie\s*:\s*)([^\r\n]+)"),
        r"\1[REDACTED_COOKIE]",
    ),
    # Emails in raw exports when PII redaction is enabled
    (
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
)

_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "community",
        "snmp_community",
        "auth_key",
        "priv_key",
        "private_key",
        "authorization",
        "cookie",
        "set-cookie",
        "credential",
        "bind_password",
        "smtp_password",
        "employee_id",
        "biometric_template",
    }
)

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def redact_text(text: str, redact_emails: bool = False) -> str:
    """Redact credentials, tokens, SNMP communities, private keys, and optionally emails."""
    if not text:
        return text
    result = text
    for idx, (pattern, replacement) in enumerate(_REDACTION_PATTERNS):
        if idx == len(_REDACTION_PATTERNS) - 1 and not redact_emails:
            continue
        result = pattern.sub(replacement, result)
    return result


def redact_object(value: Any, redact_emails: bool = False) -> Any:
    """Recursively redact secrets from dicts, lists, and strings before persistence or export."""
    if isinstance(value, str):
        return redact_text(value, redact_emails=redact_emails)
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(tok in key_lower for tok in _SENSITIVE_KEYS):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = redact_object(v, redact_emails=redact_emails)
        return sanitized
    if isinstance(value, list):
        return [redact_object(item, redact_emails=redact_emails) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_object(item, redact_emails=redact_emails) for item in value)
    return value


def sanitize_spreadsheet_cell(value: Any) -> Any:
    """Neutralize CSV/Excel formula injection (OWASP CWE-1236)."""
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value
