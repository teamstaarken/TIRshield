"""Safety, authorization, scope enforcement, testing windows, active gates, and stop procedure."""

from __future__ import annotations

import ipaddress
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from .models import EngagementRecord
from .oui import normalize_mac


class AuthorizationError(PermissionError):
    """Raised when an operation lacks explicit engagement authorization."""


class ScopeViolationError(PermissionError):
    """Raised when a target SSID, BSSID, IP, or CIDR falls outside engagement scope."""


class TestingWindowError(PermissionError):
    """Raised when execution is attempted outside the approved testing window."""

    __test__ = False


class ProhibitedTestError(PermissionError):
    """Raised when a prohibited or destructive test category is requested."""


class EmergencyStopError(RuntimeError):
    """Raised when a stop flag or emergency stop file halts active assessment."""


class ScopeValidator:
    """Enforces wireless SSID, BSSID, IP, and CIDR authorization boundaries."""

    def __init__(self, engagement: EngagementRecord) -> None:
        self.engagement = engagement
        self._ssids = {s.strip() for s in engagement.authorized_ssids if s.strip()}
        self._bssids = {normalize_mac(b) for b in engagement.authorized_bssids if b.strip()}
        self._targets = {t.strip() for t in engagement.authorized_targets if t.strip()}
        self._cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for c in engagement.authorized_cidrs + engagement.corporate_test_targets + engagement.authorized_targets:
            c = c.strip()
            if "/" in c:
                try:
                    self._cidrs.append(ipaddress.ip_network(c, strict=False))
                except ValueError:
                    pass

    def has_scope_defined(self) -> bool:
        return bool(self._ssids or self._bssids or self._targets or self._cidrs)

    def is_ssid_in_scope(self, ssid: str) -> bool:
        if "*" in self._ssids or "*" in self._targets:
            return True
        if ssid in self._ssids or ssid in self._targets:
            return True
        return ssid in set(self.engagement.guest_ssids + self.engagement.corporate_ssids)

    def is_bssid_in_scope(self, bssid: str) -> bool:
        norm = normalize_mac(bssid)
        if "*" in self._bssids or "*" in self._targets:
            return True
        if norm in self._bssids or norm in {normalize_mac(t) for t in self._targets}:
            return True
        return any(normalize_mac(ap.bssid) == norm for ap in self.engagement.approved_aps if ap.bssid)

    def is_ip_or_host_in_scope(self, target: str) -> bool:
        t = target.strip()
        if "*" in self._targets:
            return True
        if t in self._targets or t in set(self.engagement.corporate_test_targets):
            return True
        try:
            ip = ipaddress.ip_address(t)
            return any(ip in net for net in self._cidrs)
        except ValueError:
            # Also check CIDR passed as target
            if "/" in t:
                try:
                    req_net = ipaddress.ip_network(t, strict=False)
                    return any(req_net.subnet_of(net) or req_net == net for net in self._cidrs)  # type: ignore[arg-type]
                except Exception:
                    return False
        return False

    def assert_target_in_scope(self, target: str, kind: str = "auto") -> None:
        if kind == "ssid":
            ok = self.is_ssid_in_scope(target)
        elif kind == "bssid":
            ok = self.is_bssid_in_scope(target)
        elif kind == "ip":
            ok = self.is_ip_or_host_in_scope(target)
        else:
            ok = (
                self.is_ssid_in_scope(target)
                or self.is_bssid_in_scope(target)
                or self.is_ip_or_host_in_scope(target)
            )
        if not ok:
            raise ScopeViolationError(
                f"Target '{target}' ({kind}) is outside authorized scope for engagement '{self.engagement.engagement_id}'."
            )


class RateLimiter:
    """Thread-safe probe rate & count limiter preventing disruptive traffic."""

    def __init__(self, max_probes: int = 250, rps: float = 15.0) -> None:
        self.max_probes = max_probes
        self.min_interval = 1.0 / rps if rps > 0 else 0.0
        self._count = 0
        self._last = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> int:
        with self._lock:
            if self._count >= self.max_probes:
                raise EmergencyStopError(f"Probe budget limit reached ({self.max_probes} probes).")
            now = time.monotonic()
            elapsed = now - self._last
            if self.min_interval > 0 and elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last = time.monotonic()
            self._count += 1
            return self._count


class SafetyGuard:
    """Centralized engagement authorization, testing window, active-gate, and emergency-stop guard."""

    DEFAULT_PROHIBITED = {
        "deauth_flood",
        "disassoc_flood",
        "beacon_flood",
        "production_evil_twin_impersonation",
        "live_credential_harvesting",
        "destructive_dos",
    }

    def __init__(
        self,
        engagement: EngagementRecord,
        *,
        stop_file: Path | None = None,
        rate_limiter: RateLimiter | None = None,
    ) -> None:
        self.engagement = engagement
        self.scope = ScopeValidator(engagement)
        self.stop_file = stop_file
        self.rate_limiter = rate_limiter or RateLimiter()

    def check_stop_procedure(self) -> None:
        if self.engagement.stop_requested:
            raise EmergencyStopError(
                f"Stop requested on engagement '{self.engagement.engagement_id}'. Halting cleanly."
            )
        if self.stop_file and self.stop_file.exists():
            raise EmergencyStopError(f"Emergency stop file detected at {self.stop_file}. Halting cleanly.")

    def assert_authorized(
        self,
        *,
        active_test: bool = False,
        active_confirmed: bool = False,
        require_formal_auth_record: bool = False,
    ) -> None:
        self.check_stop_procedure()
        if not self.engagement.authorization_confirmed:
            raise AuthorizationError(
                f"Engagement '{self.engagement.engagement_id}' is not authorized. "
                "Confirm client authorization via 'tirwifi engagement authorize' with an authorization reference."
            )
        if require_formal_auth_record and not (
            self.engagement.client_authorization_ref.strip()
            or self.engagement.signed_authorization_hash.strip()
            or self.engagement.authorization_document_path.strip()
        ):
            raise AuthorizationError(
                "A CLI confirmation flag alone is not proof of client authorization. "
                "Provide '--auth-ref' or '--auth-doc' / signed authorization artifact."
            )
        if active_test and not active_confirmed:
            raise AuthorizationError(
                "Active or controlled validation tests require explicit '--confirm-active-validation' approval."
            )

    def assert_within_testing_window(self, now: datetime | None = None) -> None:
        cur = now or datetime.now(UTC)
        if self.engagement.testing_window_start:
            start = datetime.fromisoformat(self.engagement.testing_window_start.replace("Z", "+00:00"))
            if start.tzinfo is None:
                start = start.replace(tzinfo=UTC)
            if cur < start:
                raise TestingWindowError(
                    f"Current time {cur.isoformat()} is before approved window start {start.isoformat()}."
                )
        if self.engagement.testing_window_end:
            end = datetime.fromisoformat(self.engagement.testing_window_end.replace("Z", "+00:00"))
            if end.tzinfo is None:
                end = end.replace(tzinfo=UTC)
            if cur > end:
                raise TestingWindowError(
                    f"Current time {cur.isoformat()} is past approved window end {end.isoformat()}."
                )

    def assert_test_permitted(self, test_name: str) -> None:
        norm = test_name.strip().lower()
        prohibited = {t.strip().lower() for t in self.engagement.prohibited_tests} | self.DEFAULT_PROHIBITED
        if norm in prohibited:
            raise ProhibitedTestError(
                f"Test type '{test_name}' is prohibited under TIRwifi safety policy / engagement rules."
            )
        if self.engagement.permitted_tests:
            permitted = {t.strip().lower() for t in self.engagement.permitted_tests}
            if "*" not in permitted and norm not in permitted:
                raise ProhibitedTestError(
                    f"Test type '{test_name}' is not listed in engagement permitted_tests."
                )
