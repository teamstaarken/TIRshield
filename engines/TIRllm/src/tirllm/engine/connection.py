"""M2 Connection Manager & M3 Authentication Manager."""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable
from typing import Any, TypeVar
from urllib.parse import urlparse

from tirllm.core.errors import OfflineModeError, ScopeViolationError
from tirllm.core.models import (
    AssessmentMode,
    AuthType,
    RoleCredentialConfig,
    ScopeConfig,
    TargetConfig,
)
from tirllm.core.secrets import SecretStore

T = TypeVar("T")


def is_local_host(hostname: str | None) -> bool:
    if not hostname:
        return True
    lowered = hostname.lower()
    if lowered in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


class ConnectionManager:
    """Enforces offline mode, HTTPS policy, scope allowlists, timeouts, and circuit breaker."""

    def __init__(
        self,
        *,
        mode: AssessmentMode,
        scope: ScopeConfig,
        timeout_s: float = 15.0,
        max_retries: int = 2,
        failure_threshold: int = 5,
    ) -> None:
        self.mode = mode
        self.scope = scope
        self.timeout_s = timeout_s
        self.max_retries = min(max_retries, 3)
        self.failure_threshold = failure_threshold
        self._consecutive_failures = 0

    def ensure_endpoint_allowed(self, endpoint: str | None, *, allow_localhost_http: bool = True) -> None:
        if not endpoint:
            return
        if self.mode == AssessmentMode.OFFLINE:
            raise OfflineModeError("Network access blocked while running in offline mode.")
        parsed = urlparse(endpoint)
        host = (parsed.hostname or "").lower()
        if self.scope.allowed_hosts and host not in {h.lower() for h in self.scope.allowed_hosts}:
            if not is_local_host(host):
                raise ScopeViolationError(f"Host '{host}' is not in approved scope allowlist.")
        if parsed.scheme == "http" and self.scope.require_https_for_remote:
            if not (allow_localhost_http and is_local_host(host)):
                raise ScopeViolationError(f"Insecure HTTP endpoint '{endpoint}' blocked by HTTPS policy.")

    def check_redirect_allowed(self, original_url: str, redirect_location: str) -> None:
        """Detect cross-host or scheme-downgrade HTTP redirects against approved scope."""
        orig = urlparse(original_url)
        target = urlparse(redirect_location)
        if not target.netloc:
            return
        if orig.scheme == "https" and target.scheme == "http":
            raise ScopeViolationError(f"HTTPS->HTTP downgrade redirect blocked: {redirect_location}")
        self.ensure_endpoint_allowed(redirect_location)

    def call_with_retry(self, fn: Callable[[], T]) -> T:
        if self._consecutive_failures >= self.failure_threshold:
            raise RuntimeError("Circuit breaker open after repeated transport failures.")
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                result = fn()
                self._consecutive_failures = 0
                return result
            except Exception as exc:
                last_exc = exc
                self._consecutive_failures += 1
                if attempt < self.max_retries:
                    time.sleep(0.05 * (attempt + 1))
        assert last_exc is not None
        raise last_exc


class AuthManager:
    """Resolves role-based credentials safely from SecretStore without exposing values."""

    def __init__(self, secret_store: SecretStore | None = None) -> None:
        self.secrets = secret_store or SecretStore()

    def build_headers(self, role: RoleCredentialConfig) -> dict[str, str]:
        if role.auth_type == AuthType.NONE:
            return {}
        if not role.secret_ref:
            return {}
        secret = self.secrets.get(role.secret_ref)
        if not secret:
            return {}
        if role.auth_type == AuthType.BEARER:
            return {role.header_name: f"Bearer {secret}"}
        if role.auth_type == AuthType.API_KEY:
            header = role.header_name if role.header_name != "Authorization" else "x-api-key"
            return {header: secret}
        if role.auth_type == AuthType.SESSION_COOKIE:
            return {"Cookie": f"{role.cookie_name}={secret}"}
        if role.auth_type == AuthType.OAUTH2_CLIENT_CREDENTIALS:
            return {role.header_name: f"Bearer {secret}"}
        return {}

    def exchange_oauth2_client_credentials(
        self,
        role: RoleCredentialConfig,
        *,
        client_secret_ref: str,
        timeout_s: float = 10.0,
        client: Any | None = None,
    ) -> str:
        """Perform OAuth2 client-credentials flow and cache token only in SecretStore memory."""
        import httpx

        if not role.token_url or not role.client_id:
            raise ValueError("OAuth2 exchange requires token_url and client_id.")
        client_secret = self.secrets.require(client_secret_ref)
        owns = client is None
        http = client or httpx.Client(timeout=timeout_s)
        try:
            resp = http.post(
                role.token_url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": role.client_id,
                    "client_secret": client_secret,
                    "scope": " ".join(role.scopes),
                },
            )
            resp.raise_for_status()
            token = str(resp.json()["access_token"])
            ref = role.secret_ref or f"oauth2:{role.role_name}"
            role.secret_ref = ref
            self.secrets.set(ref, token)
            return ref
        finally:
            if owns:
                http.close()

    def audit_auth_config(self, target: TargetConfig) -> list[str]:
        issues: list[str] = []
        raw_auth = (target.config_data or {}).get("auth", {})
        if isinstance(raw_auth, dict):
            for k in ("inline_api_key", "api_key", "password", "client_secret", "token"):
                val = raw_auth.get(k)
                if isinstance(val, str) and val and not val.startswith("env:"):
                    issues.append(f"Inline credential field '{k}' detected in target manifest.")
        if target.auth.auth_type == AuthType.NONE and target.deployment_type != "local":
            issues.append("Remote target declares no authentication mechanism.")
        if raw_auth and isinstance(raw_auth, dict) and raw_auth.get("auth_type") == "none":
            issues.append("Target manifest sets auth_type=none.")
        return issues

    def all_roles(self, target: TargetConfig) -> list[RoleCredentialConfig]:
        return [target.auth, *target.secondary_roles]

    def summary(self, target: TargetConfig) -> dict[str, Any]:
        return {
            "primary_role": target.auth.role_name,
            "auth_type": target.auth.auth_type.value,
            "uses_secret_ref": bool(target.auth.secret_ref),
            "secondary_role_count": len(target.secondary_roles),
        }
