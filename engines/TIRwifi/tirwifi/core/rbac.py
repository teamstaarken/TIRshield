"""Role-Based Access Control (RBAC) enforcement & PBKDF2-SHA256 operator credential verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from typing import Any

from .models import OperatorRole, RBACOperator

ROLE_PERMISSIONS: dict[OperatorRole, set[str]] = {
    OperatorRole.ADMIN: {
        "engagement_create",
        "engagement_authorize",
        "passive_assess",
        "active_validate",
        "reviewer_override",
        "report_generate",
        "db_backup_restore",
        "db_sanitize",
        "rbac_manage",
        "sensor_manage",
        "audit_verify",
        "update_verify",
        "plugin_run",
        "dashboard_serve",
    },
    OperatorRole.LEAD_ASSESSOR: {
        "engagement_create",
        "engagement_authorize",
        "passive_assess",
        "active_validate",
        "reviewer_override",
        "report_generate",
        "db_backup_restore",
        "sensor_manage",
        "audit_verify",
        "update_verify",
        "plugin_run",
        "dashboard_serve",
    },
    OperatorRole.ASSESSOR: {
        "engagement_create",
        "passive_assess",
        "active_validate",
        "report_generate",
        "sensor_manage",
        "plugin_run",
    },
    OperatorRole.REVIEWER: {
        "passive_assess",
        "reviewer_override",
        "report_generate",
        "audit_verify",
        "dashboard_serve",
    },
    OperatorRole.AUDITOR: {
        "report_generate",
        "audit_verify",
        "dashboard_serve",
    },
}


class RBACPermissionError(PermissionError):
    """Raised when an operator lacks permission or fails credential verification for an action."""


def hash_operator_secret(secret: str, *, iterations: int = 310_000) -> str:
    """Hash an operator passphrase/token with random 16-byte salt and PBKDF2-HMAC-SHA256."""
    if not secret or len(secret) < 8:
        raise ValueError("Operator secret/token must be at least 8 characters.")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(dk).decode('ascii')}"
    )


def verify_operator_secret(secret: str, stored_hash: str) -> bool:
    """Constant-time verification of an operator secret against stored PBKDF2-SHA256 hash."""
    if not secret or not stored_hash:
        return False
    try:
        scheme, iter_s, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        derived = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def assert_role_permission(role: OperatorRole | str, action: str) -> None:
    op_role = role if isinstance(role, OperatorRole) else OperatorRole(str(role).strip().lower())
    allowed = ROLE_PERMISSIONS.get(op_role, set())
    if action not in allowed:
        raise RBACPermissionError(
            f"Operator role '{op_role.value}' is not permitted to perform '{action}'."
        )


def authorize_operator_action(
    storage: Any | None,
    *,
    action: str,
    username: str | None = None,
    secret: str | None = None,
    fallback_role: OperatorRole | str = OperatorRole.ASSESSOR,
    require_registered_operator: bool = False,
) -> RBACOperator | None:
    """Authenticate an operator if configured/supplied and enforce RBAC permission for `action`.

    If `username` is supplied (or `require_registered_operator=True` when operators are registered),
    verifies `op.active` and PBKDF2-SHA256 `credential_hash` before checking role permissions.
    """
    registered: list[RBACOperator] = []
    if storage is not None and hasattr(storage, "list_rbac_operators"):
        registered = list(storage.list_rbac_operators())

    if username or (require_registered_operator and registered):
        if not username:
            raise RBACPermissionError("Registered RBAC operators exist; '--operator' username is required.")
        if storage is None:
            raise RBACPermissionError("Operator storage unavailable for credential verification.")
        op: RBACOperator | None = storage.get_rbac_operator(username)
        if op is None or not op.active:
            raise RBACPermissionError(f"Operator '{username}' is not registered or inactive.")
        if op.credential_hash:
            if not secret or not verify_operator_secret(secret, op.credential_hash):
                raise RBACPermissionError(f"Authentication failed for operator '{username}'.")
        assert_role_permission(op.role, action)
        return op

    assert_role_permission(fallback_role, action)
    return None
