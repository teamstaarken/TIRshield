"""Optional multi-user RBAC & session token management for the M30 enterprise dashboard."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

from tirllm.core.models import UserAccount
from tirllm.db.repository import TIRllmRepository

VALID_ROLES = {"admin", "assessor", "reviewer", "viewer"}
ROLE_HIERARCHY = {"viewer": 1, "reviewer": 2, "assessor": 3, "admin": 4}


def hash_password(password: str, *, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt_val.encode("utf-8"), n=16384, r=8, p=1)
    return f"scrypt${salt_val}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_val, expected_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        candidate = hash_password(password, salt=salt_val)
        return hmac.compare_digest(candidate, stored_hash)
    except ValueError:
        return False


def create_user(repo: TIRllmRepository, *, username: str, password: str, role: str = "assessor") -> UserAccount:
    if role not in VALID_ROLES:
        raise ValueError(f"Role must be one of {sorted(VALID_ROLES)}.")
    user = UserAccount(username=username, role=role, password_hash=hash_password(password))
    return repo.save_user(user)


def authenticate_user(repo: TIRllmRepository, *, username: str, password: str, ttl_hours: int = 8) -> dict[str, str] | None:
    user = repo.get_user(username)
    if not user or not user.active or not verify_password(password, user.password_hash):
        return None
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    expires = (datetime.now(UTC) + timedelta(hours=ttl_hours)).isoformat()
    repo.save_session(token_hash, user, expires)
    return {"token": raw_token, "username": user.username, "role": user.role, "expires_at": expires}


def validate_session_token(repo: TIRllmRepository, token: str) -> dict[str, str] | None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    sess = repo.get_session(token_hash)
    if not sess:
        return None
    if datetime.fromisoformat(sess["expires_at"]) < datetime.now(UTC):
        return None
    return sess


def has_role(actual_role: str, required_role: str) -> bool:
    return ROLE_HIERARCHY.get(actual_role, 0) >= ROLE_HIERARCHY.get(required_role, 99)
