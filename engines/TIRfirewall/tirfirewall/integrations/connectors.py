"""Safe read-only REST API, SSH, NETCONF, and Cloud connector abstractions (Module M23)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from tirfirewall.core.exceptions import SecurityViolationError
from tirfirewall.security.scope import (
    enforce_readonly_http_request,
    enforce_readonly_ssh_command,
    validate_authorization,
    validate_target_in_scope,
)


@dataclass
class ConnectionSpec:
    host: str
    port: int = 443
    scheme: str = "https"
    verify_tls: bool = True
    allow_http_lab: bool = False
    timeout_seconds: float = 20.0
    max_response_bytes: int = 25 * 1024 * 1024
    authorized: bool = False
    authorization_ref: str | None = None
    allowed_scope: list[str] = field(default_factory=list)


class ReadOnlyHttpConnector:
    """Hardened read-only HTTP client enforcing scope, TLS verification, and response size caps."""

    def __init__(self, spec: ConnectionSpec) -> None:
        validate_authorization(spec.authorized, spec.authorization_ref)
        validate_target_in_scope(spec.host, spec.allowed_scope)
        self.spec = spec

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> bytes:
        base = f"{self.spec.scheme}://{self.spec.host}:{self.spec.port}"
        url = f"{base}/{path.lstrip('/')}"
        enforce_readonly_http_request(method, url, allow_http_lab=self.spec.allow_http_lab)
        with httpx.Client(
            verify=self.spec.verify_tls,
            timeout=self.spec.timeout_seconds,
            follow_redirects=False,  # SSRF guard: never follow cross-origin redirects blindly
        ) as client:
            with client.stream(method.upper(), url, headers=headers, params=params, json=json_body) as resp:
                resp.raise_for_status()
                buf = bytearray()
                for chunk in resp.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) > self.spec.max_response_bytes:
                        raise SecurityViolationError("HTTP response exceeded configured safety byte limit.")
                return bytes(buf)


class ReadOnlySSHConnector:
    """Optional Paramiko-backed read-only SSH collector with strict command allowlist."""

    def __init__(self, spec: ConnectionSpec) -> None:
        validate_authorization(spec.authorized, spec.authorization_ref)
        validate_target_in_scope(spec.host, spec.allowed_scope)
        self.spec = spec

    def run_readonly(self, username: str, password: str | None, command: str, key_filename: str | None = None) -> str:
        enforce_readonly_ssh_command(command)
        try:
            import paramiko  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError(
                "Optional dependency 'paramiko' is not installed. Install with: pip install tirfirewall[ssh]"
            ) from exc

        client = paramiko.SSHClient()
        # Reject unknown host keys by default to prevent MitM; analyst must pre-populate known_hosts
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(
                hostname=self.spec.host,
                port=self.spec.port,
                username=username,
                password=password,
                key_filename=key_filename,
                timeout=self.spec.timeout_seconds,
                allow_agent=False,
                look_for_keys=False,
            )
            _, stdout, _ = client.exec_command(command, timeout=self.spec.timeout_seconds)  # noqa: S601
            data = stdout.read(self.spec.max_response_bytes)
            return data.decode("utf-8", errors="replace")
        finally:
            client.close()
