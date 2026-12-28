"""Centralized multi-user and multi-role identity management for BOLA/BFLA testing."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, Field

from ..models import AuthContext

RoleTier = Literal["anonymous", "user", "manager", "admin", "service"]

ROLE_RANK: dict[str, int] = {
    "anonymous": 0,
    "user": 1,
    "manager": 2,
    "admin": 3,
    "service": 3,
}


class IdentityProfile(BaseModel):
    """Named test identity with privilege tier, AuthContext, and optional login/refresh flow."""

    name: str
    role: RoleTier = "user"
    auth: AuthContext = Field(default_factory=AuthContext)
    tenant_id: str | None = None
    owned_ids: list[str] = Field(default_factory=list)
    login_url: str | None = None
    username: str | None = None
    password: str | None = None
    token_json_path: str = "access_token"
    refresh_url: str | None = None
    refresh_token: str | None = None


def _extract_json_path(obj: Any, path: str) -> str | None:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return str(cur) if cur is not None else None


async def acquire_identity_token(
    profile: IdentityProfile,
    client: httpx.AsyncClient,
    base_url: str,
) -> bool:
    """Acquire or refresh a Bearer/cookie session dynamically from configured login/refresh endpoints."""
    from urllib.parse import urljoin

    if profile.refresh_url and profile.refresh_token:
        target_url = profile.refresh_url if profile.refresh_url.startswith(("http://", "https://")) else urljoin(base_url, profile.refresh_url)
        try:
            resp = await client.post(target_url, json={"refresh_token": profile.refresh_token})
            if 200 <= resp.status_code < 300:
                tok = _extract_json_path(resp.json(), profile.token_json_path)
                if tok:
                    profile.auth.bearer_token = tok
                    return True
        except (httpx.HTTPError, ValueError):
            pass

    if profile.login_url and profile.username and profile.password:
        target_url = profile.login_url if profile.login_url.startswith(("http://", "https://")) else urljoin(base_url, profile.login_url)
        try:
            resp = await client.post(
                target_url,
                json={"username": profile.username, "email": profile.username, "password": profile.password},
            )
            if 200 <= resp.status_code < 300:
                for k, v in resp.cookies.items():
                    profile.auth.cookies[k] = v
                try:
                    data = resp.json()
                    for cand_path in (profile.token_json_path, "token", "access_token", "data.token"):
                        tok = _extract_json_path(data, cand_path)
                        if tok:
                            profile.auth.bearer_token = tok
                            break
                except ValueError:
                    pass
                return profile.auth.is_authenticated
        except httpx.HTTPError:
            pass
    return False


class IdentityPool(BaseModel):
    """Collection of test identities supporting role comparison and BOLA/BFLA matrix assessment."""

    identities: list[IdentityProfile] = Field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> IdentityPool:
        """Load multi-role identities from JSON or YAML configuration."""
        content = path.read_text(encoding="utf-8")
        raw = json.loads(content) if path.suffix.lower() == ".json" else yaml.safe_load(content)
        if not raw:
            return cls()

        profiles: list[IdentityProfile] = []
        if isinstance(raw, dict) and "identities" in raw:
            for item in raw["identities"]:
                profiles.append(cls._parse_entry(item.get("name", "unnamed"), item))
        elif isinstance(raw, dict) and "roles" in raw:
            for name, entry in raw["roles"].items():
                profiles.append(cls._parse_entry(name, entry or {}))
        elif isinstance(raw, dict):
            for name, entry in raw.items():
                if isinstance(entry, dict):
                    profiles.append(cls._parse_entry(name, entry))
        elif isinstance(raw, list):
            for idx, entry in enumerate(raw, start=1):
                profiles.append(cls._parse_entry(entry.get("name", f"identity_{idx}"), entry))

        return cls(identities=profiles)

    @staticmethod
    def _parse_entry(name: str, entry: dict) -> IdentityProfile:
        raw_auth = entry.get("auth")
        auth_data: dict = raw_auth if isinstance(raw_auth, dict) else entry
        auth_ctx = AuthContext(
            headers=dict(auth_data.get("headers") or {}),
            bearer_token=auth_data.get("bearer_token"),
            cookies=dict(auth_data.get("cookies") or {}),
        )
        raw_role = str(entry.get("role", name if name in ROLE_RANK else "user")).lower()
        role: RoleTier = raw_role if raw_role in ROLE_RANK else "user"  # type: ignore[assignment]
        owned = [str(x) for x in (entry.get("owned_ids") or [])]
        return IdentityProfile(
            name=name,
            role=role,
            auth=auth_ctx,
            tenant_id=entry.get("tenant_id"),
            owned_ids=owned,
            login_url=entry.get("login_url"),
            username=entry.get("username"),
            password=entry.get("password"),
            token_json_path=str(entry.get("token_json_path", "access_token")),
            refresh_url=entry.get("refresh_url"),
            refresh_token=entry.get("refresh_token"),
        )

    @classmethod
    def from_auth_contexts(
        cls,
        primary: AuthContext,
        secondary: AuthContext | None = None,
    ) -> IdentityPool:
        """Construct an IdentityPool from legacy primary/secondary AuthContext inputs."""
        profiles = [IdentityProfile(name="anonymous", role="anonymous", auth=AuthContext())]
        if secondary and secondary.is_authenticated:
            profiles.append(IdentityProfile(name="secondary_user", role="user", auth=secondary))
        if primary.is_authenticated:
            role: RoleTier = "admin" if secondary and secondary.is_authenticated else "user"
            profiles.append(IdentityProfile(name="primary_user", role=role, auth=primary))
        return cls(identities=profiles)

    def ensure_anonymous(self) -> list[IdentityProfile]:
        """Return all identities ensuring an anonymous baseline is included."""
        has_anon = any(p.role == "anonymous" for p in self.identities)
        ordered = list(self.identities)
        if not has_anon:
            ordered.insert(0, IdentityProfile(name="anonymous", role="anonymous", auth=AuthContext()))
        return sorted(ordered, key=lambda p: ROLE_RANK.get(p.role, 1))

    def authenticated_identities(self) -> list[IdentityProfile]:
        """Return only identities with active credentials."""
        return [p for p in self.identities if p.role != "anonymous" and p.auth.is_authenticated]

    def redacted_summary(self) -> list[dict[str, object]]:
        return [
            {
                "name": p.name,
                "role": p.role,
                "tenant_id": p.tenant_id,
                "owned_ids_count": len(p.owned_ids),
                **p.auth.redacted_summary(),
            }
            for p in self.identities
        ]
