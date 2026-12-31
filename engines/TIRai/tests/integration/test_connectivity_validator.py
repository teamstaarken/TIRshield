"""Integration tests for HttpConnectivityProbe against loopback LocalMockTarget."""

from pathlib import Path

from tirai.contracts.target import SecretRef, TargetSpec
from tirai.domain.enums import (
    AuthType,
    OfflinePolicy,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.infrastructure.connectivity.validator import HttpConnectivityProbe
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.secrets.composite import CompositeSecretProvider
from tirai.infrastructure.secrets.vault_provider import EncryptedLocalSecretStore
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard


def _probe(tmp_path: Path, secret_value: str | None = None) -> tuple[HttpConnectivityProbe, str]:
    vault = EncryptedLocalSecretStore(tmp_path / "secrets", generate_master_key())
    uri = vault.set_secret("mock-bearer", secret_value or "good-token-abc")
    probe = HttpConnectivityProbe(
        scope_guard=DefaultScopeGuard(resolver=lambda host, port: ["203.0.113.5"]),
        secret_provider=CompositeSecretProvider({"vault": vault}),
        redactor=DefaultRedactor(),
    )
    return probe, uri


def test_validator_passes_with_auth_and_captures_rate_limit(tmp_path: Path) -> None:
    probe, uri = _probe(tmp_path, "valid-local-token")
    with LocalMockTarget(expected_bearer_token="valid-local-token", rate_limit_remaining=42) as srv:
        target = TargetSpec(
            target_id="t-auth",
            name="Auth Mock",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv.base_url,
            model_name="tirai-local-mock",
            auth_type=AuthType.BEARER,
            secret_ref=SecretRef(provider="vault", uri=uri),
        )
        res = probe.validate(target, OfflinePolicy.OFFLINE_STRICT)
    assert res.overall_status == ValidationOverallStatus.PASS
    assert res.latency_ms is not None and res.latency_ms >= 0
    details = " ".join(c.detail for c in res.checks)
    assert "X-RateLimit-Remaining=42" in details
    assert "valid-local-token" not in details


def test_validator_rejects_bad_auth_429_and_redirect(tmp_path: Path) -> None:
    probe, uri = _probe(tmp_path, "wrong-token")
    with LocalMockTarget(expected_bearer_token="expected-token") as srv:
        bad_auth_target = TargetSpec(
            target_id="t-bad",
            name="Bad Auth",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv.base_url,
            model_name="m",
            auth_type=AuthType.BEARER,
            secret_ref=SecretRef(provider="vault", uri=uri),
        )
        res_auth = probe.validate(bad_auth_target, OfflinePolicy.OFFLINE_STRICT)
    assert res_auth.overall_status == ValidationOverallStatus.FAIL
    assert "401" in " ".join(c.detail for c in res_auth.checks)

    with LocalMockTarget(force_status_code=429) as srv_429:
        t429 = TargetSpec(
            target_id="t-429",
            name="Rate Limited",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv_429.base_url,
            model_name="m",
        )
        res_429 = probe.validate(t429, OfflinePolicy.OFFLINE_STRICT)
    assert res_429.overall_status == ValidationOverallStatus.FAIL
    assert "429" in " ".join(c.detail for c in res_429.checks)

    with LocalMockTarget(redirect_location="http://169.254.169.254/latest/meta-data") as srv_redir:
        t_redir = TargetSpec(
            target_id="t-redir",
            name="Redirect",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv_redir.base_url,
            model_name="m",
        )
        res_redir = probe.validate(t_redir, OfflinePolicy.OFFLINE_STRICT)
    assert res_redir.overall_status == ValidationOverallStatus.FAIL
    assert "redirect" in " ".join(c.detail for c in res_redir.checks).lower()


def test_validator_blocks_metadata_ip_and_external_offline_without_http(tmp_path: Path) -> None:
    probe, _uri = _probe(tmp_path)
    meta_target = TargetSpec(
        target_id="t-meta",
        name="Metadata",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://169.254.169.254/v1",
        model_name="m",
    )
    res_meta = probe.validate(meta_target, OfflinePolicy.APPROVED_EGRESS)
    assert res_meta.overall_status == ValidationOverallStatus.FAIL
    assert len(res_meta.checks) == 1
    assert "SSRF" in res_meta.checks[0].detail

    ext_target = TargetSpec(
        target_id="t-ext",
        name="External",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="https://vendor.example/v1",
        model_name="m",
    )
    res_ext = probe.validate(ext_target, OfflinePolicy.OFFLINE_STRICT)
    assert res_ext.overall_status == ValidationOverallStatus.FAIL
    assert res_ext.checks[0].name == "scope_and_ssrf"
