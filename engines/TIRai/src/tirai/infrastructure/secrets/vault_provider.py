"""AES-256-GCM encrypted local secret store for vault:// URIs."""

import hashlib
import json
from pathlib import Path

from tirai.domain.exceptions import NotFoundError, TiraiError
from tirai.infrastructure.security.crypto import open_envelope, seal_envelope


class EncryptedLocalSecretStore:
    """Stores target credentials encrypted at rest under vault://<alias> URIs."""

    def __init__(self, store_dir: Path, key: bytes) -> None:
        self._store_dir = store_dir
        self._key = key
        self._store_dir.mkdir(parents=True, exist_ok=True)

    def _alias_from_uri(self, provider_uri: str) -> str:
        if not provider_uri.startswith("vault://"):
            raise TiraiError(f"Expected vault:// URI, got: {provider_uri}")
        alias = provider_uri.removeprefix("vault://").strip()
        if not alias or "/" in alias or "\\" in alias or ".." in alias:
            raise TiraiError(f"Invalid vault secret alias: {alias!r}")
        return alias

    def _secret_path(self, alias: str) -> Path:
        digest = hashlib.sha256(alias.encode("utf-8")).hexdigest()
        return self._store_dir / f"{digest}.sec"

    def set_secret(self, alias: str, value: str) -> str:
        uri = f"vault://{alias}"
        clean_alias = self._alias_from_uri(uri)
        payload = json.dumps({"alias": clean_alias, "value": value}).encode("utf-8")
        aad = f"tirai-secret|{clean_alias}".encode()
        blob = seal_envelope(self._key, payload, aad)
        target = self._secret_path(clean_alias)
        tmp = target.with_suffix(".tmp")
        tmp.write_bytes(blob)
        tmp.replace(target)
        return uri

    def resolve(self, provider_uri: str) -> str:
        alias = self._alias_from_uri(provider_uri)
        target = self._secret_path(alias)
        if not target.exists():
            raise NotFoundError(f"Vault secret not found for alias: {alias!r}")
        aad = f"tirai-secret|{alias}".encode()
        plaintext = open_envelope(self._key, target.read_bytes(), aad)
        parsed = json.loads(plaintext.decode("utf-8"))
        return str(parsed["value"])

    def delete_secret(self, provider_uri: str) -> None:
        alias = self._alias_from_uri(provider_uri)
        target = self._secret_path(alias)
        if target.exists():
            target.unlink()
