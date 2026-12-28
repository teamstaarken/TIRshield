from __future__ import annotations

import pytest
from fastapi import HTTPException

from backend.app.core.security import _load_api_keys
from backend.app.core.scope import validate_assessment_scope, validate_live_profile
from backend.app.services.auth.models import AuthProfile, ProviderType


def test_unconfigured_scope_is_allowed_only_for_offline_development(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.delenv("TIRCLOUD_ALLOWED_SCOPES", raising=False)

    assert validate_assessment_scope("AWS", "123456789012") == ("aws", "123456789012")
    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope("aws", "123456789012", require_allowlist=True)
    assert exc.value.status_code == 503


def test_scope_allowlist_matches_provider_and_scope_exactly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:123456789012, GCP:project-prod ")

    assert validate_assessment_scope("AWS", "123456789012") == ("aws", "123456789012")
    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope("aws", "999999999999")
    assert exc.value.status_code == 403


def test_production_without_scope_allowlist_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("TIRCLOUD_ALLOWED_SCOPES", raising=False)

    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope("aws", "123456789012")
    assert exc.value.status_code == 503


def test_staging_without_scope_allowlist_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "staging")
    monkeypatch.delenv("TIRCLOUD_ALLOWED_SCOPES", raising=False)

    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope("aws", "123456789012")
    assert exc.value.status_code == 503


def test_live_scope_requires_read_only_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:123456789012")
    monkeypatch.setenv("READ_ONLY_MODE", "false")

    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope(
            "aws",
            "123456789012",
            require_allowlist=True,
            require_read_only=True,
        )
    assert exc.value.status_code == 503


def test_restricted_environment_requires_explicit_read_only_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:123456789012")
    monkeypatch.delenv("READ_ONLY_MODE", raising=False)

    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope(
            "aws",
            "123456789012",
            require_allowlist=True,
            require_read_only=True,
        )
    assert exc.value.status_code == 503


def test_invalid_scope_allowlist_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:")

    with pytest.raises(HTTPException) as exc:
        validate_assessment_scope("aws", "123456789012")
    assert exc.value.status_code == 503


def test_production_does_not_use_development_api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.delenv("TIRCLOUD_API_KEYS", raising=False)

    assert _load_api_keys() == {}


def test_staging_does_not_use_development_api_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "staging")
    monkeypatch.delenv("TIRCLOUD_API_KEYS", raising=False)

    assert _load_api_keys() == {}


def test_malformed_api_key_configuration_fails_explicitly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("TIRCLOUD_API_KEYS", "missing-role-separator")

    with pytest.raises(RuntimeError, match="malformed entry"):
        _load_api_keys()


def test_production_live_profile_rejects_client_supplied_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "azure:subscription-01")
    profile = AuthProfile(
        profile_id="azure-prod",
        provider=ProviderType.AZURE,
        scope_id="subscription-01",
        azure_client_secret="client-supplied-secret",
    )

    with pytest.raises(HTTPException) as exc:
        validate_live_profile(profile)
    assert exc.value.status_code == 403


def test_kubernetes_live_profile_requires_matching_context_and_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "development")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "kubernetes:approved-cluster")
    profile = AuthProfile(
        profile_id="k8s-prod",
        provider=ProviderType.KUBERNETES,
        scope_id="approved-cluster",
        kube_context="different-cluster",
    )

    with pytest.raises(HTTPException) as exc:
        validate_live_profile(profile)
    assert exc.value.status_code == 403
