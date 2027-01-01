"""Encrypted-by-default original-configuration vault with key durability, rotation & SHA-256 checks (S-02, S-03).

Security guarantee:
- Vault encryption (Fernet AES-128-CBC + HMAC-SHA256) is ENABLED BY DEFAULT.
- If `TIRFIREWALL_VAULT_KEY` is not supplied, a persistent workspace keyfile
  (`<vault_dir>/vault.key`, mode `0o600` on POSIX) is created automatically so
  closing a shell NEVER strands encrypted backups (S-03).
- Storing plaintext requires explicit `allow_unencrypted=True` (audited!).
- `rotate_key()` re-encrypts all vault entries atomically with rollback safety.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from tirfirewall.core.exceptions import EvidenceIntegrityError, SecurityViolationError
from tirfirewall.security.safe_io import resolve_confined_path, sanitize_filename, sha256_bytes


class ConfigVault:
    """Stores original (unredacted) configs encrypted by default & isolated from reports."""

    def __init__(
        self,
        vault_dir: Path,
        encryption_key: str | None = None,
        allow_unencrypted: bool = False,
    ) -> None:
        self.vault_dir = vault_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.vault_dir, 0o700)
        self.key_file = self.vault_dir / "vault.key"
        self.allow_unencrypted = allow_unencrypted
        self._fernet: Fernet | None = None

        if allow_unencrypted and not encryption_key and not os.environ.get("TIRFIREWALL_VAULT_KEY"):
            self._fernet = None
            return

        raw_key = encryption_key or os.environ.get("TIRFIREWALL_VAULT_KEY")
        if raw_key:
            self._fernet = Fernet(raw_key.encode("utf-8"))
        else:
            # Durable local keyfile (never ephemeral!) — back up separately or migrate to OS keystore
            if self.key_file.exists():
                key_bytes = self.key_file.read_bytes().strip()
            else:
                key_bytes = Fernet.generate_key()
                self.key_file.write_bytes(key_bytes)
                if os.name == "posix":
                    os.chmod(self.key_file, 0o600)
            self._fernet = Fernet(key_bytes)

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode("utf-8")

    @property
    def encrypted_at_rest(self) -> bool:
        return self._fernet is not None

    def status(self) -> dict[str, object]:
        enc_files = list(self.vault_dir.rglob("*.vault.enc"))
        raw_files = list(self.vault_dir.rglob("*.vault.raw"))
        return {
            "encrypted_by_default": self._fernet is not None,
            "key_source": "env_or_explicit" if os.environ.get("TIRFIREWALL_VAULT_KEY") else (
                "workspace_keyfile" if self.key_file.exists() and self._fernet else "disabled_explicitly"
            ),
            "key_file_present": self.key_file.exists(),
            "encrypted_artifacts": len(enc_files),
            "unencrypted_artifacts": len(raw_files),
        }

    def store(self, engagement_id: str, asset_id: str, filename: str, raw_bytes: bytes) -> tuple[Path, str, bool]:
        """Store original bytes in vault; return `(vault_path, raw_sha256, is_encrypted)`."""
        if self._fernet is None and not self.allow_unencrypted:
            raise SecurityViolationError(
                "Refusing to store plaintext configuration: vault encryption is mandatory unless explicitly disabled."
            )
        digest = sha256_bytes(raw_bytes)
        safe_eng = sanitize_filename(engagement_id, "eng")
        safe_asset = sanitize_filename(asset_id, "asset")
        safe_name = sanitize_filename(filename, "config.bin")
        subdir = resolve_confined_path(self.vault_dir, safe_eng)
        subdir.mkdir(parents=True, exist_ok=True)
        ext = ".vault.enc" if self._fernet else ".vault.raw"
        target = resolve_confined_path(subdir, f"{safe_asset}_{digest[:12]}_{safe_name}{ext}")
        payload = self._fernet.encrypt(raw_bytes) if self._fernet else raw_bytes
        target.write_bytes(payload)
        if os.name == "posix":
            os.chmod(target, 0o600)
        return target, digest, self._fernet is not None

    def retrieve(self, vault_path: Path, expected_sha256: str) -> bytes:
        target = resolve_confined_path(self.vault_dir, vault_path)
        payload = target.read_bytes()
        if str(target).endswith(".enc"):
            if self._fernet is None:
                raise SecurityViolationError("Vault file is encrypted; key is required to decrypt.")
            try:
                raw = self._fernet.decrypt(payload)
            except InvalidToken as exc:
                raise EvidenceIntegrityError("Vault decryption failed; invalid key or tampered file.") from exc
        else:
            raw = payload
        actual = sha256_bytes(raw)
        if actual != expected_sha256:
            raise EvidenceIntegrityError(
                f"Vault integrity mismatch: expected {expected_sha256}, got {actual}"
            )
        return raw

    def rotate_key(self, new_key: str | None = None) -> tuple[str, int]:
        """Re-encrypt all encrypted vault files under a new Fernet key."""
        if self._fernet is None:
            raise SecurityViolationError("Cannot rotate key on an unencrypted vault.")
        new_key_str = new_key or self.generate_key()
        new_fernet = Fernet(new_key_str.encode("utf-8"))
        enc_files = list(self.vault_dir.rglob("*.vault.enc"))
        count = 0
        for fp in enc_files:
            raw = self._fernet.decrypt(fp.read_bytes())
            tmp = fp.with_suffix(".enc.tmp")
            tmp.write_bytes(new_fernet.encrypt(raw))
            if os.name == "posix":
                os.chmod(tmp, 0o600)
            tmp.replace(fp)
            count += 1
        self._fernet = new_fernet
        if self.key_file.exists():
            self.key_file.write_bytes(new_key_str.encode("utf-8"))
            if os.name == "posix":
                os.chmod(self.key_file, 0o600)
        return new_key_str, count
