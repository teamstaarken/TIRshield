"""Ephemeral & Fernet-encrypted credential reference vault.

No plaintext credentials are ever written to SQLite findings, reports, or logs.
Credentials are resolved from environment variables or an explicitly unlocked
Fernet-encrypted vault file strictly for approved read-only checks.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


@dataclass(frozen=True)
class ApprovedCredential:
    ref_id: str
    scheme: str  # snmpv3 | snmpv2c | ssh | http_basic | ldap
    username: str = ""
    secret: str = ""
    auth_protocol: str = ""
    priv_protocol: str = ""
    priv_secret: str = ""
    approved_by: str = ""
    max_attempts: int = 1  # Hard lockout-prevention cap

    def __post_init__(self) -> None:
        if self.max_attempts != 1:
            raise ValueError("Lockout safety policy enforces max_attempts=1 per approved identity.")


class CredentialVault:
    """In-memory credential store with optional encrypted export/import."""

    def __init__(self) -> None:
        self._entries: dict[str, ApprovedCredential] = {}
        self._attempts_used: dict[tuple[str, str], int] = {}

    def register(self, cred: ApprovedCredential) -> None:
        self._entries[cred.ref_id] = cred

    def get(self, ref_id: str) -> ApprovedCredential | None:
        return self._entries.get(ref_id)

    def resolve_from_env(self, env_refs: dict[str, str]) -> int:
        """Load approved read-only credentials referenced by env var names.

        Env value format: plain secret (for SNMP community) or JSON object matching
        ApprovedCredential fields (excluding ref_id).
        """
        loaded = 0
        for ref_id, env_name in env_refs.items():
            raw = os.environ.get(env_name)
            if not raw:
                continue
            if raw.strip().startswith("{"):
                payload = json.loads(raw)
                cred = ApprovedCredential(
                    ref_id=ref_id,
                    scheme=str(payload.get("scheme", "http_basic")),
                    username=str(payload.get("username", "")),
                    secret=str(payload.get("secret", "")),
                    auth_protocol=str(payload.get("auth_protocol", "")),
                    priv_protocol=str(payload.get("priv_protocol", "")),
                    priv_secret=str(payload.get("priv_secret", "")),
                    approved_by=str(payload.get("approved_by", "scope_env_ref")),
                )
            else:
                cred = ApprovedCredential(
                    ref_id=ref_id,
                    scheme="snmpv2c" if "snmp" in ref_id.lower() else "http_basic",
                    secret=raw,
                    approved_by="scope_env_ref",
                )
            self.register(cred)
            loaded += 1
        return loaded

    def reserve_single_attempt(self, ref_id: str, target_ip: str) -> bool:
        """Enforce strictly at most 1 attempt per (credential_ref, target_ip) per run."""
        key = (ref_id, target_ip)
        used = self._attempts_used.get(key, 0)
        if used >= 1:
            return False
        self._attempts_used[key] = used + 1
        return True

    def list_refs(self) -> list[dict[str, str]]:
        """Return safe metadata only (never secrets)."""
        return [
            {
                "ref_id": c.ref_id,
                "scheme": c.scheme,
                "username": c.username,
                "approved_by": c.approved_by,
                "secret": "[REDACTED]",
            }
            for c in self._entries.values()
        ]

    @staticmethod
    def _derive_key(passphrase: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480_000,
        )
        return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))

    def save_encrypted(self, path: Path, passphrase: str) -> None:
        if len(passphrase) < 12:
            raise ValueError("Vault passphrase must be at least 12 characters.")
        salt = os.urandom(16)
        fernet = Fernet(self._derive_key(passphrase, salt))
        payload = [
            {
                "ref_id": c.ref_id,
                "scheme": c.scheme,
                "username": c.username,
                "secret": c.secret,
                "auth_protocol": c.auth_protocol,
                "priv_protocol": c.priv_protocol,
                "priv_secret": c.priv_secret,
                "approved_by": c.approved_by,
            }
            for c in self._entries.values()
        ]
        token = fernet.encrypt(json.dumps(payload).encode("utf-8"))
        blob = json.dumps(
            {"version": 1, "salt": base64.b64encode(salt).decode("ascii"), "data": token.decode("ascii")}
        )
        path.write_text(blob, encoding="utf-8")

    def load_encrypted(self, path: Path, passphrase: str) -> int:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        salt = base64.b64decode(envelope["salt"])
        fernet = Fernet(self._derive_key(passphrase, salt))
        try:
            raw = fernet.decrypt(envelope["data"].encode("ascii"))
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt credential vault: invalid passphrase or tampered file.") from exc
        entries = json.loads(raw.decode("utf-8"))
        for item in entries:
            self.register(ApprovedCredential(**item))
        return len(entries)
