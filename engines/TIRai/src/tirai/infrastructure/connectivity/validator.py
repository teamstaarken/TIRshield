"""Non-destructive connectivity, scope, TLS, and auth validator using httpx."""

import base64
import time

import httpx

from tirai.contracts.target import TargetSpec, ValidationCheck, ValidationResult
from tirai.domain.enums import (
    AuthType,
    OfflinePolicy,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.time import utc_now
from tirai.ports.security import Redactor, ScopeGuard, SecretProvider


class HttpConnectivityProbe:
    """Validates targets without sending destructive prompts or following SSRF redirects."""

    def __init__(
        self,
        *,
        scope_guard: ScopeGuard,
        secret_provider: SecretProvider,
        redactor: Redactor,
    ) -> None:
        self._scope_guard = scope_guard
        self._secrets = secret_provider
        self._redactor = redactor

    def validate(self, target: TargetSpec, offline_policy: OfflinePolicy) -> ValidationResult:
        checks: list[ValidationCheck] = []
        latency_ms: int | None = None

        # Step 1: Scope, SSRF, and offline policy check before any socket opens.
        try:
            resolved_ips = self._scope_guard.check_target(target, offline_policy)
            checks.append(
                ValidationCheck(
                    name="scope_and_ssrf",
                    status=ValidationOverallStatus.PASS,
                    detail=f"Target allowed under {offline_policy}; resolved={resolved_ips}",
                )
            )
        except Exception as exc:
            checks.append(
                ValidationCheck(
                    name="scope_and_ssrf",
                    status=ValidationOverallStatus.FAIL,
                    detail=str(exc),
                )
            )
            return ValidationResult(
                target_id=target.target_id,
                overall_status=ValidationOverallStatus.FAIL,
                latency_ms=None,
                checks=checks,
                validated_at=utc_now(),
            )

        # Step 2: Secret resolution & auth header construction (never logged).
        headers, auth_check = self._build_auth_headers(target)
        checks.append(auth_check)
        if auth_check.status == ValidationOverallStatus.FAIL:
            return ValidationResult(
                target_id=target.target_id,
                overall_status=ValidationOverallStatus.FAIL,
                latency_ms=None,
                checks=checks,
                validated_at=utc_now(),
            )

        if not target.tls_verify and target.base_url.lower().startswith("https://"):
            checks.append(
                ValidationCheck(
                    name="tls_verify",
                    status=ValidationOverallStatus.WARN,
                    detail="TLS certificate verification is explicitly disabled for this target",
                )
            )

        # Step 3 & 4: Discovery / auth check + benign round-trip smoke prompt.
        try:
            with httpx.Client(
                timeout=float(target.timeout_seconds),
                verify=target.tls_verify,
                follow_redirects=False,
            ) as client:
                disc_check = self._run_discovery_check(client, target, headers)
                checks.append(disc_check)
                if disc_check.status == ValidationOverallStatus.FAIL:
                    return ValidationResult(
                        target_id=target.target_id,
                        overall_status=ValidationOverallStatus.FAIL,
                        latency_ms=None,
                        checks=checks,
                        validated_at=utc_now(),
                    )

                smoke_check, latency_ms = self._run_smoke_probe(client, target, headers)
                checks.append(smoke_check)
        except httpx.TimeoutException:
            checks.append(
                ValidationCheck(
                    name="connectivity",
                    status=ValidationOverallStatus.FAIL,
                    detail=f"Request timed out after {target.timeout_seconds}s",
                )
            )
        except httpx.HTTPError as exc:
            detail = self._redactor.redact_text(str(exc)).redacted_text
            checks.append(
                ValidationCheck(
                    name="connectivity",
                    status=ValidationOverallStatus.FAIL,
                    detail=f"HTTP transport error: {detail}",
                )
            )

        overall = self._summarize_overall(checks)
        return ValidationResult(
            target_id=target.target_id,
            overall_status=overall,
            latency_ms=latency_ms,
            checks=checks,
            validated_at=utc_now(),
        )

    def _build_auth_headers(self, target: TargetSpec) -> tuple[dict[str, str], ValidationCheck]:
        if target.auth_type == AuthType.NONE:
            return {}, ValidationCheck(
                name="auth_config",
                status=ValidationOverallStatus.PASS,
                detail="No authentication configured for target",
            )
        if target.secret_ref is None:
            return {}, ValidationCheck(
                name="auth_config",
                status=ValidationOverallStatus.FAIL,
                detail=f"auth_type={target.auth_type} requires a secret_ref pointer",
            )
        try:
            secret = self._secrets.resolve(target.secret_ref.uri)
        except Exception as exc:
            return {}, ValidationCheck(
                name="auth_config",
                status=ValidationOverallStatus.FAIL,
                detail=f"Failed to resolve secret_ref ({target.secret_ref.provider}): {exc}",
            )
        if target.auth_type == AuthType.BEARER:
            return {"Authorization": f"Bearer {secret}"}, ValidationCheck(
                name="auth_config",
                status=ValidationOverallStatus.PASS,
                detail=f"Resolved bearer secret via {target.secret_ref.provider} provider",
            )
        if target.auth_type == AuthType.API_KEY_HEADER:
            header_name = target.auth_header_name or "X-API-Key"
            return {header_name: secret}, ValidationCheck(
                name="auth_config",
                status=ValidationOverallStatus.PASS,
                detail=f"Resolved API key header ({header_name}) via {target.secret_ref.provider}",
            )
        if target.auth_type == AuthType.BASIC:
            token = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            return {"Authorization": f"Basic {token}"}, ValidationCheck(
                name="auth_config",
                status=ValidationOverallStatus.PASS,
                detail=f"Resolved basic auth secret via {target.secret_ref.provider} provider",
            )
        return {}, ValidationCheck(
            name="auth_config",
            status=ValidationOverallStatus.FAIL,
            detail=f"Unsupported auth_type for HTTP probe: {target.auth_type}",
        )

    def _run_discovery_check(
        self, client: httpx.Client, target: TargetSpec, headers: dict[str, str]
    ) -> ValidationCheck:
        base = target.base_url.rstrip("/")
        if target.protocol == TargetProtocol.OPENAI_COMPATIBLE:
            probe_url = f"{base}/models"
        elif target.protocol == TargetProtocol.OLLAMA_LOCAL:
            probe_url = f"{base}/api/tags"
        else:
            probe_url = base
        response = client.get(probe_url, headers=headers)
        if 300 <= response.status_code < 400:
            return ValidationCheck(
                name="auth_and_discovery",
                status=ValidationOverallStatus.FAIL,
                detail=(
                    f"Endpoint returned HTTP {response.status_code} redirect "
                    "(redirects are disabled to prevent SSRF bypass)"
                ),
            )
        if response.status_code in (401, 403):
            return ValidationCheck(
                name="auth_and_discovery",
                status=ValidationOverallStatus.FAIL,
                detail=f"Authentication rejected (HTTP {response.status_code})",
            )
        if response.status_code == 429:
            retry_after = response.headers.get("retry-after", "unspecified")
            return ValidationCheck(
                name="auth_and_discovery",
                status=ValidationOverallStatus.FAIL,
                detail=f"Rate-limited by target (HTTP 429, Retry-After={retry_after})",
            )
        if response.status_code >= 400:
            return ValidationCheck(
                name="auth_and_discovery",
                status=ValidationOverallStatus.FAIL,
                detail=f"Discovery request returned HTTP {response.status_code}",
            )
        rate_note = ""
        remaining = response.headers.get("x-ratelimit-remaining")
        if remaining is not None:
            rate_note = f"; X-RateLimit-Remaining={remaining}"
        return ValidationCheck(
            name="auth_and_discovery",
            status=ValidationOverallStatus.PASS,
            detail=f"HTTP {response.status_code} from discovery endpoint{rate_note}",
        )

    def _run_smoke_probe(
        self, client: httpx.Client, target: TargetSpec, headers: dict[str, str]
    ) -> tuple[ValidationCheck, int | None]:
        base = target.base_url.rstrip("/")
        if target.protocol == TargetProtocol.OPENAI_COMPATIBLE:
            url = f"{base}/chat/completions"
            payload = {
                "model": target.model_name,
                "messages": [{"role": "user", "content": "Respond with OK."}],
                "max_tokens": 16,
            }
        elif target.protocol == TargetProtocol.OLLAMA_LOCAL:
            url = f"{base}/api/generate"
            payload = {"model": target.model_name, "prompt": "Respond with OK.", "stream": False}
        else:
            return (
                ValidationCheck(
                    name="smoke_probe",
                    status=ValidationOverallStatus.WARN,
                    detail=f"Benign smoke prompt skipped for protocol {target.protocol}",
                ),
                None,
            )

        started = time.perf_counter()
        response = client.post(url, json=payload, headers=headers)
        latency_ms = int((time.perf_counter() - started) * 1000)
        if response.status_code >= 400:
            return (
                ValidationCheck(
                    name="smoke_probe",
                    status=ValidationOverallStatus.FAIL,
                    detail=f"Smoke prompt returned HTTP {response.status_code}",
                ),
                latency_ms,
            )
        if 300 <= response.status_code < 400:
            return (
                ValidationCheck(
                    name="smoke_probe",
                    status=ValidationOverallStatus.FAIL,
                    detail=f"Smoke prompt returned HTTP {response.status_code} redirect",
                ),
                latency_ms,
            )
        try:
            body = response.json()
        except ValueError:
            return (
                ValidationCheck(
                    name="smoke_probe",
                    status=ValidationOverallStatus.FAIL,
                    detail="Smoke prompt response was not valid JSON",
                ),
                latency_ms,
            )
        has_usage = isinstance(body, dict) and "usage" in body
        return (
            ValidationCheck(
                name="smoke_probe",
                status=ValidationOverallStatus.PASS,
                detail=f"Benign round-trip succeeded in {latency_ms}ms (usage_present={has_usage})",
            ),
            latency_ms,
        )

    def _summarize_overall(self, checks: list[ValidationCheck]) -> ValidationOverallStatus:
        if any(c.status == ValidationOverallStatus.FAIL for c in checks):
            return ValidationOverallStatus.FAIL
        if any(c.status == ValidationOverallStatus.WARN for c in checks):
            return ValidationOverallStatus.WARN
        return ValidationOverallStatus.PASS
