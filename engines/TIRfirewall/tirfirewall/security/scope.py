"""Authorization scope guard & strict read-only command/HTTP enforcement."""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC
from urllib.parse import urlparse

from tirfirewall.core.exceptions import ReadOnlyViolationError, ScopeViolationError

# Verbs that are NEVER permitted on SSH read-only collection sessions
_MUTATING_SSH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^\s*(?:conf|configure|config\s+system|edit|set|unset|delete|rename|purge|move|clone)\b"),
    re.compile(r"(?i)\b(?:commit|write\s+mem|copy\s+.*running|reload|reboot|shutdown|reset|erase|format|factory)\b"),
    re.compile(r"(?i)\b(?:exec\s+restore|exec\s+backup\s+config\s+upload|diag\s+sys\s+kill|rm\s+-|chmod|chown|mkfs)\b"),
    re.compile(r"[;&|`$<>]"),  # Block shell metacharacters / chaining / redirection
)

_SAFE_SSH_PREFIXES: tuple[str, ...] = (
    "show ",
    "get ",
    "display ",
    "list ",
    "tmsh show ",
    "tmsh list ",
    "/export",
    "/system resource print",
    "/ip firewall",
    "/user print",
)

_ALLOWED_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})
_ALLOWED_READONLY_POST_HINTS: tuple[str, ...] = (
    "/show-",
    "/api/?type=op",
    "/logincheck",
    "/web_api/show-",
)


def validate_authorization(
    authorized: bool,
    authorization_ref: str | None,
    approval_start: str | None = None,
    approval_end: str | None = None,
) -> None:
    """Require explicit authorization ref AND enforce approval window dates when provided."""
    from datetime import datetime

    if not authorized or not (authorization_ref or "").strip():
        raise ScopeViolationError(
            "Live collection blocked: explicit written authorization (--authorized and --auth-ref) is required."
        )
    now = datetime.now(UTC)
    if approval_start:
        try:
            start_dt = datetime.fromisoformat(approval_start.replace("Z", "+00:00"))
            if start_dt.tzinfo is None:
                start_dt = start_dt.replace(tzinfo=UTC)
            if now < start_dt:
                raise ScopeViolationError(f"Engagement approval window has not started yet (starts {approval_start}).")
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid approval_start ISO timestamp: {approval_start}") from exc
    if approval_end:
        try:
            end_dt = datetime.fromisoformat(approval_end.replace("Z", "+00:00"))
            if end_dt.tzinfo is None:
                end_dt = end_dt.replace(tzinfo=UTC)
            if now > end_dt:
                raise ScopeViolationError(f"Engagement approval window has EXPIRED (ended {approval_end}).")
        except ValueError as exc:
            raise ScopeViolationError(f"Invalid approval_end ISO timestamp: {approval_end}") from exc


def validate_target_in_scope(target: str, allowed_targets: list[str]) -> None:
    """Verify host/IP falls inside the engagement's approved scope allowlist."""
    if not allowed_targets:
        raise ScopeViolationError("Engagement has an empty target scope allowlist.")
    norm = target.strip().lower()
    # Try IP/CIDR matching first
    try:
        ip_obj = ipaddress.ip_address(norm)
    except ValueError:
        ip_obj = None

    for entry in allowed_targets:
        ent = entry.strip().lower()
        if ent == norm:
            return
        if ip_obj is not None:
            try:
                if ip_obj in ipaddress.ip_network(ent, strict=False):
                    return
            except ValueError:
                pass
    raise ScopeViolationError(f"Target '{target}' is NOT within authorized engagement scope: {allowed_targets}")


def enforce_readonly_ssh_command(command: str) -> None:
    """Strict allowlist + mutation denylist for SSH read-only collection."""
    cmd = command.strip()
    if not cmd or "\n" in cmd or "\r" in cmd:
        raise ReadOnlyViolationError("Empty or multi-line SSH command rejected.")
    for pat in _MUTATING_SSH_PATTERNS:
        if pat.search(cmd):
            raise ReadOnlyViolationError(f"Mutating or unsafe SSH command blocked: {cmd!r}")
    low = cmd.lower()
    if not any(low.startswith(prefix) for prefix in _SAFE_SSH_PREFIXES):
        raise ReadOnlyViolationError(
            f"SSH command not in read-only allowlist: {cmd!r}"
        )


def enforce_readonly_http_request(method: str, url: str, allow_http_lab: bool = False) -> None:
    """Ensure API requests remain read-only and use HTTPS unless lab HTTP is explicitly permitted."""
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http"):
        raise ScopeViolationError(f"Unsupported URL scheme: {parsed.scheme}")
    if parsed.scheme == "http" and not allow_http_lab:
        raise ScopeViolationError(
            "Plaintext HTTP API access blocked by default; use HTTPS or set explicit lab opt-in."
        )
    if not parsed.hostname:
        raise ScopeViolationError(f"Invalid API URL: {url}")
    verb = method.upper()
    if verb in _ALLOWED_HTTP_METHODS:
        return
    if verb == "POST":
        path_and_query = f"{parsed.path}?{parsed.query}".lower()
        if any(hint in path_and_query for hint in _ALLOWED_READONLY_POST_HINTS):
            return
    raise ReadOnlyViolationError(f"Non-read-only HTTP operation blocked: {verb} {parsed.path}")
