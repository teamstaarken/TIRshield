from __future__ import annotations

import logging
import os
from datetime import UTC, datetime
from enum import Enum
from fastapi import Depends, HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader
from pydantic import BaseModel

from backend.app.core.scope import is_restricted_environment

audit_logger = logging.getLogger("tircloud.audit")
if not audit_logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s [AUDIT] %(message)s"))
    audit_logger.addHandler(handler)
    audit_logger.setLevel(logging.INFO)


class UserRole(str, Enum):
    ADMIN = "admin"
    ASSESSOR = "assessor"
    VIEWER = "viewer"


class AuthenticatedPrincipal(BaseModel):
    subject: str
    role: UserRole


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def _load_api_keys() -> dict[str, AuthenticatedPrincipal]:
    """Load configured API keys from TIRCLOUD_API_KEYS (format: key1:admin,key2:assessor,key3:viewer)."""
    raw = os.getenv("TIRCLOUD_API_KEYS")
    if raw is None:
        if is_restricted_environment():
            return {}
        raw = "tir-admin-dev-key:admin,tir-assessor-dev-key:assessor,tir-viewer-dev-key:viewer"

    registry: dict[str, AuthenticatedPrincipal] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if not item:
            continue
        if ":" not in item:
            raise RuntimeError("TIRCLOUD_API_KEYS contains a malformed entry.")
        token, role_str = item.split(":", 1)
        token = token.strip()
        role_clean = role_str.strip().lower()
        if not token or role_clean not in {role.value for role in UserRole} or token in registry:
            raise RuntimeError("TIRCLOUD_API_KEYS contains an invalid or duplicate key entry.")
        registry[token] = AuthenticatedPrincipal(
            subject=f"{role_clean}-principal",
            role=UserRole(role_clean),
        )
    return registry


def get_current_principal(
    request: Request,
    api_key: str | None = Security(api_key_header),
) -> AuthenticatedPrincipal:
    if not api_key:
        audit_logger.warning(
            "DENIED_MISSING_KEY method=%s path=%s client=%s",
            request.method,
            request.url.path,
            request.client.host if request.client else "unknown",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )

    registry = _load_api_keys()
    if not registry:
        audit_logger.error("DENIED_AUTH_NOT_CONFIGURED method=%s path=%s", request.method, request.url.path)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured.",
        )
    principal = registry.get(api_key)
    if principal is None:
        audit_logger.warning(
            "DENIED_INVALID_KEY method=%s path=%s client=%s",
            request.method,
            request.url.path,
            request.client.host if request.client else "unknown",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )

    # RBAC: Viewers may only perform safe read-only GET/HEAD/OPTIONS calls
    if principal.role == UserRole.VIEWER and request.method not in {"GET", "HEAD", "OPTIONS"}:
        audit_logger.warning(
            "FORBIDDEN_RBAC subject=%s role=%s method=%s path=%s",
            principal.subject,
            principal.role.value,
            request.method,
            request.url.path,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Role 'viewer' is restricted to read-only endpoints.",
        )

    audit_logger.info(
        "AUTHORIZED subject=%s role=%s method=%s path=%s at=%s",
        principal.subject,
        principal.role.value,
        request.method,
        request.url.path,
        datetime.now(UTC).isoformat(),
    )
    return principal


def require_roles(*allowed_roles: UserRole):
    def _dependency(
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        if allowed_roles and principal.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role.value}' lacks permission for this action.",
            )
        return principal

    return _dependency
