"""Credential, token, and PII masking helpers for safe logging and evidence export."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
}

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+", re.IGNORECASE)
_GENERIC_TOKEN_RE = re.compile(r"(Bearer\s+|Token\s+)([A-Za-z0-9\-_.=]{8,})", re.IGNORECASE)
_JSON_SECRET_RE = re.compile(
    r'("(?:password|passwd|secret|token|access_token|refresh_token|api_key|client_secret)"\s*:\s*")([^"]+)(")',
    re.IGNORECASE,
)
_SENSITIVE_QUERY_KEYS = {"token", "access_token", "api_key", "apikey", "secret", "password", "key", "sig"}


def mask_secret_value(value: str, visible_prefix: int = 4) -> str:
    """Mask a secret string while preserving a short non-sensitive prefix for correlation."""
    cleaned = value.strip()
    if len(cleaned) <= visible_prefix + 2:
        return "***REDACTED***"
    return f"{cleaned[:visible_prefix]}...***REDACTED***"


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with credentials, cookies, and API keys masked."""
    masked: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SENSITIVE_HEADER_NAMES:
            if k.lower() in {"authorization", "proxy-authorization"} and " " in v:
                scheme, rest = v.split(" ", 1)
                masked[k] = f"{scheme} {mask_secret_value(rest)}"
            else:
                masked[k] = mask_secret_value(v)
        else:
            masked[k] = v
    return masked


def redact_url(url: str) -> str:
    """Redact secret query parameters in URLs before writing logs or evidence."""
    parsed = urlparse(url)
    if not parsed.query:
        return url
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    redacted_pairs = [
        (k, "***REDACTED***" if k.lower() in _SENSITIVE_QUERY_KEYS else v)
        for k, v in pairs
    ]
    return urlunparse(parsed._replace(query=urlencode(redacted_pairs)))


def redact_text(text: str) -> str:
    """Mask embedded JWTs, Bearer/API tokens, and JSON password/secret fields in raw text."""
    out = _BEARER_RE.sub(r"\1<REDACTED_JWT>", text)
    out = _GENERIC_TOKEN_RE.sub(r"\1<REDACTED_TOKEN>", out)
    out = _JSON_SECRET_RE.sub(r"\1***REDACTED***\3", out)
    return out
