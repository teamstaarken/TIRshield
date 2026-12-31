"""Constant-time bearer-token authentication and RBAC dependency helpers."""

import hmac
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status

from tirai.domain.enums import Role


@dataclass(frozen=True)
class ApiPrincipal:
    user_id: str
    username: str
    role: Role


class TokenAuthStore:
    """Maps static/provisioned bearer tokens to principals (compared via hmac.compare_digest)."""

    def __init__(self, token_map: dict[str, ApiPrincipal]) -> None:
        self._tokens = dict(token_map)

    def authenticate(self, auth_header: str | None) -> ApiPrincipal | None:
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        presented = auth_header.removeprefix("Bearer ").strip()
        if not presented:
            return None
        matched: ApiPrincipal | None = None
        for token, principal in self._tokens.items():
            if hmac.compare_digest(presented.encode("utf-8"), token.encode("utf-8")):
                matched = principal
        return matched


def require_principal(request: Request) -> ApiPrincipal:
    store: TokenAuthStore = request.app.state.auth_store
    principal = store.authenticate(request.headers.get("Authorization"))
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return principal


def require_roles(*allowed_roles: Role) -> Callable[[ApiPrincipal], ApiPrincipal]:
    allowed = frozenset(allowed_roles)

    def _checker(principal: ApiPrincipal = Depends(require_principal)) -> ApiPrincipal:  # noqa: B008
        if principal.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{principal.role}' lacks permission for this operation",
            )
        return principal

    return _checker
