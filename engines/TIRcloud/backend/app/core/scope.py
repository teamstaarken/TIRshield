from __future__ import annotations

import logging
import os
from enum import Enum

from fastapi import HTTPException, status

from backend.app.services.auth.models import AuthProfile, ProviderType

_SUPPORTED_PROVIDERS = {"aws", "azure", "gcp", "kubernetes"}
_READ_ONLY_VALUES = {"1", "true", "yes", "on"}
_DEVELOPMENT_ENVIRONMENTS = {"dev", "development", "local", "test", "testing"}
_audit_logger = logging.getLogger("tircloud.audit")


def is_restricted_environment() -> bool:
    return os.getenv("ENV", "development").strip().lower() not in _DEVELOPMENT_ENVIRONMENTS


def get_allowed_scopes(*, require_config: bool = False) -> set[tuple[str, str]] | None:
    raw = os.getenv("TIRCLOUD_ALLOWED_SCOPES", "").strip()
    if not raw:
        if require_config or is_restricted_environment():
            _audit_logger.error("SCOPE_POLICY_UNCONFIGURED")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Approved assessment scopes are not configured.",
            )
        return None

    allowed: set[tuple[str, str]] = set()
    for entry in raw.split(","):
        provider, separator, scope_id = entry.strip().partition(":")
        provider = provider.strip().lower()
        scope_id = scope_id.strip()
        if (
            not separator
            or provider not in _SUPPORTED_PROVIDERS
            or not scope_id
            or any(ord(character) < 32 for character in scope_id)
        ):
            _audit_logger.error("SCOPE_POLICY_INVALID")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Approved assessment scope configuration is invalid.",
            )
        allowed.add((provider, scope_id))

    return allowed


def validate_assessment_scope(
    provider: str | Enum,
    scope_id: str,
    *,
    require_allowlist: bool = False,
    require_read_only: bool = False,
) -> tuple[str, str]:
    provider_value = provider.value if isinstance(provider, Enum) else provider
    normalized_provider = str(provider_value).strip().lower()
    if normalized_provider not in _SUPPORTED_PROVIDERS:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Unsupported assessment provider.",
        )
    if (
        not scope_id
        or scope_id != scope_id.strip()
        or any(ord(character) < 32 for character in scope_id)
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Assessment scope ID is invalid.",
        )

    if require_read_only:
        read_only_setting = os.getenv("READ_ONLY_MODE")
        read_only_enabled = (
            read_only_setting.strip().lower() in _READ_ONLY_VALUES
            if read_only_setting is not None
            else not is_restricted_environment()
        )
        if not read_only_enabled:
            _audit_logger.warning(
                "LIVE_ASSESSMENT_DENIED_READ_ONLY_DISABLED provider=%s scope=%s",
                normalized_provider,
                scope_id,
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Live assessments are disabled because read-only mode is not enabled.",
            )

    allowed_scopes = get_allowed_scopes(require_config=require_allowlist)
    if allowed_scopes is not None and (normalized_provider, scope_id) not in allowed_scopes:
        _audit_logger.warning(
            "ASSESSMENT_SCOPE_DENIED provider=%s scope=%s",
            normalized_provider,
            scope_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Assessment scope is not authorized.",
        )
    return normalized_provider, scope_id


def validate_live_profile(profile: AuthProfile) -> None:
    if not profile.read_only:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Live assessments require a read-only profile.",
        )
    if profile.provider == ProviderType.KUBERNETES and profile.kube_context != profile.scope_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The Kubernetes context must match the authorized cluster scope.",
        )
    if is_restricted_environment() and (profile.azure_client_secret or profile.kubeconfig_path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Production credentials and kubeconfig paths must be configured on the server.",
        )
    validate_assessment_scope(
        profile.provider,
        profile.scope_id,
        require_allowlist=True,
        require_read_only=True,
    )
