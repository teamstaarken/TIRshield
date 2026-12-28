"""Safe Testing Engine: scope enforcement, non-destructive payload guards, rate limits, lockout & emergency stop."""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import EngagementRecord, SafetyOptions, utc_now_iso
from .secrets import SecretRedactor

_DESTRUCTIVE_SQL_PATTERN = re.compile(
    r"(?i)\b(DROP\s+(?:TABLE|DATABASE|SCHEMA|USER|VIEW|PROCEDURE|FUNCTION|TRIGGER)|"
    r"TRUNCATE\s+TABLE|DELETE\s+FROM|ALTER\s+(?:TABLE|DATABASE|USER|SYSTEM)|"
    r"UPDATE\s+\S+\s+SET|INSERT\s+INTO|SHUTDOWN\b|GRANT\s+ALL|REVOKE\s+|"
    r"CREATE\s+(?:USER|OR\s+REPLACE)|EXEC(?:UTE)?\s+(?:xp_cmdshell|sp_configure))\b"
)

_DESTRUCTIVE_NOSQL_PATTERN = re.compile(
    r"(?i)(\bdropDatabase\b|\bdeleteMany\b|\bdeleteOne\b|\bdropCollection\b|\bremove\s*\(|\bshutdownServer\b)"
)

_LOCKOUT_SIGNALS = (
    "locked",
    "lockout",
    "too many authentication failures",
    "too many failed login",
    "max_connect_errors",
    "blocked because of many connection errors",
    "account is disabled",
    "rate limit",
    "try again later",
)


class EmergencyStopError(RuntimeError):
    """Raised when an emergency stop signal or critical safety limit halts testing."""


class ScopeViolationError(PermissionError):
    """Raised when an assessment target is outside the engagement's authorized scope."""


class AuthorizationError(PermissionError):
    """Raised when intrusive testing is attempted without explicit authorization."""


class ScopeValidator:
    """Enforces that every target host, IP, URL, or file path belongs to authorized_targets."""

    def __init__(self, authorized_targets: list[str] | None = None) -> None:
        self.authorized_targets = [t.strip() for t in (authorized_targets or []) if t and t.strip()]

    @staticmethod
    def _extract_host(candidate: str) -> str:
        raw = candidate.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            return (parsed.hostname or "").lower()
        if raw.startswith("[") and "]" in raw:
            return raw[1 : raw.index("]")].lower()
        if ":" in raw and raw.count(":") == 1:
            return raw.split(":", 1)[0].lower()
        return raw.lower()

    @staticmethod
    def _is_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        try:
            return ipaddress.ip_address(value)
        except ValueError:
            return None

    def is_authorized(self, target: str) -> bool:
        if not self.authorized_targets:
            return False
        candidate = target.strip()
        cand_host = self._extract_host(candidate)
        cand_ip = self._is_ip(cand_host)

        for rule in self.authorized_targets:
            if rule == "*":
                return True
            if candidate == rule or cand_host == rule.lower():
                return True
            # Check URL/path prefix
            if "://" in rule and candidate.startswith(rule):
                return True
            if "/" in rule and "://" not in rule:
                try:
                    net = ipaddress.ip_network(rule, strict=False)
                    if cand_ip is not None and cand_ip in net:
                        return True
                except ValueError:
                    pass
            # Host:port rule matching host
            rule_host = self._extract_host(rule)
            if cand_host and rule_host and cand_host == rule_host:
                return True
            # File path containment (for SQLite / config evidence / backup paths)
            try:
                rule_path = Path(rule).resolve()
                cand_path = Path(candidate).resolve()
                if cand_path == rule_path or rule_path in cand_path.parents:
                    return True
            except OSError:
                pass
        return False

    def assert_authorized(self, target: str) -> None:
        if not self.is_authorized(target):
            raise ScopeViolationError(
                f"Target '{target}' is NOT in the engagement authorized target scope."
            )


class PayloadSafetyValidator:
    """Rejects destructive SQL/NoSQL payloads when running under safe read-only controls."""

    @staticmethod
    def validate_payload(payload: str, *, read_only: bool = True) -> tuple[bool, str]:
        if not read_only:
            return True, ""
        if _DESTRUCTIVE_SQL_PATTERN.search(payload):
            return False, f"Blocked destructive SQL payload under read-only policy: {payload[:80]}"
        if _DESTRUCTIVE_NOSQL_PATTERN.search(payload):
            return False, f"Blocked destructive NoSQL payload under read-only policy: {payload[:80]}"
        return True, ""


class RateLimiter:
    """Thread-safe request count & rate limiter."""

    def __init__(self, max_requests: int = 500, rate_limit_rps: float = 20.0) -> None:
        self.max_requests = max_requests
        self.min_interval = 1.0 / rate_limit_rps if rate_limit_rps > 0 else 0.0
        self._count = 0
        self._last_ts = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> int:
        with self._lock:
            if self._count >= self.max_requests:
                raise EmergencyStopError(
                    f"Request budget exhausted ({self.max_requests} requests limit reached)."
                )
            now = time.monotonic()
            elapsed = now - self._last_ts
            if self.min_interval > 0 and elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_ts = time.monotonic()
            self._count += 1
            return self._count

    @property
    def requests_made(self) -> int:
        return self._count


class LockoutGuard:
    """Protects target accounts from lockout during authentication/credential testing."""

    def __init__(self, max_attempts_per_account: int = 5) -> None:
        self.max_attempts_per_account = max_attempts_per_account
        self._attempts: dict[str, int] = defaultdict(int)
        self._locked_targets: set[str] = set()
        self._lock = threading.Lock()

    def can_attempt(self, target_key: str, username: str) -> tuple[bool, str]:
        account_key = f"{target_key}|{username}"
        with self._lock:
            if target_key in self._locked_targets or account_key in self._locked_targets:
                return False, "Account/target lockout protection triggered; stopping credential probes."
            if self._attempts[account_key] >= self.max_attempts_per_account:
                return (
                    False,
                    f"Attempt limit ({self.max_attempts_per_account}) reached for account '{username}'.",
                )
            return True, ""

    def record_attempt(self, target_key: str, username: str, *, success: bool, server_message: str = "") -> None:
        account_key = f"{target_key}|{username}"
        with self._lock:
            self._attempts[account_key] += 1
            msg_low = server_message.lower()
            if not success and any(sig in msg_low for sig in _LOCKOUT_SIGNALS):
                self._locked_targets.add(account_key)


class AuditLogger:
    """Append-only structured JSONL audit log with automatic secret redaction."""

    def __init__(self, log_path: Path | None = None, known_secrets: list[str] | None = None) -> None:
        self.log_path = log_path
        self.known_secrets = list(known_secrets or [])
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def add_known_secrets(self, secrets: list[str]) -> None:
        with self._lock:
            for s in secrets:
                if s and s not in self.known_secrets:
                    self.known_secrets.append(s)

    def record(self, event_type: str, **details: Any) -> dict[str, Any]:
        sanitized = SecretRedactor.redact_mapping(details, self.known_secrets)
        entry = {
            "timestamp": utc_now_iso(),
            "event": event_type,
            **sanitized,
        }
        with self._lock:
            self.events.append(entry)
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry) + "\n")
        return entry


class SafetyGuard:
    """Coordinates authorization, scope, read-only guards, rate/error limits, and emergency stop."""

    def __init__(
        self,
        engagement: EngagementRecord,
        options: SafetyOptions | None = None,
        audit_logger: AuditLogger | None = None,
        stop_file: Path | None = None,
    ) -> None:
        self.engagement = engagement
        self.options = options or SafetyOptions(authorization_confirmed=engagement.authorization_confirmed)
        self.audit = audit_logger or AuditLogger()
        self.scope = ScopeValidator(engagement.authorized_targets)
        self.rate_limiter = RateLimiter(
            max_requests=self.options.max_requests,
            rate_limit_rps=self.options.rate_limit_rps,
        )
        self.lockout_guard = LockoutGuard(max_attempts_per_account=self.options.max_auth_attempts)
        self.stop_event = threading.Event()
        self.stop_file = stop_file
        self._critical_errors = 0
        self._stop_reason = ""

    def trigger_emergency_stop(self, reason: str = "Operator requested emergency stop") -> None:
        self._stop_reason = reason
        self.stop_event.set()
        if self.stop_file is not None:
            self.stop_file.parent.mkdir(parents=True, exist_ok=True)
            self.stop_file.write_text(json.dumps({"reason": reason, "timestamp": utc_now_iso()}), encoding="utf-8")
        self.audit.record(
            "emergency_stop",
            engagement_id=self.engagement.engagement_id,
            tester=self.engagement.tester_name,
            reason=reason,
        )

    def clear_emergency_stop_file(self) -> None:
        if self.stop_file is not None and self.stop_file.exists():
            self.stop_file.unlink(missing_ok=True)

    def check_active(self) -> None:
        if self.stop_file is not None and self.stop_file.exists() and not self.stop_event.is_set():
            self._stop_reason = "External emergency stop file detected"
            self.stop_event.set()
        if self.stop_event.is_set():
            raise EmergencyStopError(f"Emergency stop active: {self._stop_reason or 'assessment halted'}")

    def record_critical_error(self, message: str) -> None:
        self._critical_errors += 1
        self.audit.record("critical_error", count=self._critical_errors, message=message)
        if self._critical_errors >= self.options.max_critical_errors:
            self.trigger_emergency_stop(
                f"Automatic stop triggered after {self._critical_errors} critical errors"
            )
            raise EmergencyStopError(self._stop_reason)

    def require_intrusive_authorization(self, action_name: str) -> None:
        is_confirmed = self.options.authorization_confirmed or self.engagement.authorization_confirmed
        if not (self.options.allow_intrusive and is_confirmed):
            raise AuthorizationError(
                f"Intrusive action '{action_name}' requires explicit authorization "
                "(both --allow-intrusive / allow_intrusive=True and --confirm-authorized)."
            )

    def assert_target_in_scope(self, target: str) -> None:
        self.check_active()
        self.scope.assert_authorized(target)

    def validate_payload(self, payload: str) -> None:
        allowed, reason = PayloadSafetyValidator.validate_payload(payload, read_only=self.options.read_only)
        if not allowed:
            self.audit.record("payload_blocked", reason=reason)
            raise PermissionError(reason)
