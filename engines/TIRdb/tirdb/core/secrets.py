"""Encrypted credential vault and centralized log/evidence secret redaction."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import platform
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

_DEFAULT_VAULT_DIR = Path.home() / ".tirdb" / "vault"

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Connection URIs: scheme://user:password@host
    (
        re.compile(
            r"((?:mysql|mariadb|postgres|postgresql|mssql|sqlserver|oracle|mongodb(?:\+srv)?|redis|rediss)://[^:\s/@]+:)([^@\s]+)(@)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
    # Key=Value / Key: Value pairs for passwords, tokens, keys, hashes
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|db_pass|db_password|secret|api_key|apikey|token|bearer|cpassword|ntlm_hash|private_key)\b\s*[:=]\s*)([\"']?)([^\s,;\"']+)\2"
        ),
        r"\1\2[REDACTED]\2",
    ),
    # IDENTIFIED BY 'secret' or PASSWORD('secret') in SQL
    (
        re.compile(r"(?i)(IDENTIFIED\s+BY\s+)([\"'])([^\"']+)\2"),
        r"\1\2[REDACTED]\2",
    ),
    # PEM private keys
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
)


class SecretRedactor:
    """Scrubs plaintext passwords, DSN secrets, tokens, and private keys before logging or reporting."""

    @staticmethod
    def redact_text(text: str | None, known_secrets: list[str] | None = None) -> str:
        if not text:
            return ""
        cleaned = str(text)
        for pattern, replacement in _SECRET_PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        if known_secrets:
            for secret in known_secrets:
                if secret and len(secret) >= 2:
                    cleaned = cleaned.replace(secret, "[REDACTED]")
        return cleaned

    @classmethod
    def redact_mapping(
        cls,
        data: dict[str, Any],
        known_secrets: list[str] | None = None,
    ) -> dict[str, Any]:
        sanitized: dict[str, Any] = {}
        sensitive_keys = {"password", "passwd", "pwd", "secret", "api_key", "token", "private_key"}
        for key, val in data.items():
            if key.lower() in sensitive_keys and val:
                sanitized[key] = "[REDACTED]"
            elif isinstance(val, str):
                sanitized[key] = cls.redact_text(val, known_secrets)
            elif isinstance(val, dict):
                sanitized[key] = cls.redact_mapping(val, known_secrets)
            elif isinstance(val, list):
                sanitized[key] = [
                    cls.redact_mapping(item, known_secrets)
                    if isinstance(item, dict)
                    else cls.redact_text(str(item), known_secrets)
                    if isinstance(item, str)
                    else item
                    for item in val
                ]
            else:
                sanitized[key] = val
        return sanitized


def _restrict_file_permissions(path: Path) -> None:
    """Apply restrictive owner-only file permissions on POSIX and best-effort ACLs on Windows."""
    try:
        if platform.system() != "Windows":
            os.chmod(path, 0o600)
        else:
            user = os.environ.get("USERNAME", "")
            if user:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
    except OSError:
        pass


def wipe_byte_buffer(buf: bytearray | None) -> None:
    """Zero out mutable secret buffers in memory after use."""
    if not buf:
        return
    for i in range(len(buf)):
        buf[i] = 0


@dataclass
class CredentialLease:
    """In-memory credential lease enforcing TTL auto-expiry and explicit zeroing."""

    secret_ref: str
    username: str
    _secret_buf: bytearray
    expires_at: float

    def get_password(self) -> str:
        if time.monotonic() > self.expires_at:
            self.wipe()
            raise TimeoutError(f"Credential lease expired for '{self.secret_ref}'; re-unlock vault.")
        return bytes(self._secret_buf).decode("utf-8")

    def wipe(self) -> None:
        wipe_byte_buffer(self._secret_buf)


class OSSecretStoreAdapter:
    """Optional OS-backed secret store adapter (keyring / Windows Credential Manager)."""

    SERVICE_PREFIX = "TIRdb"

    @classmethod
    def is_available(cls) -> bool:
        if platform.system() == "Windows":
            return True
        try:
            __import__("keyring")
            return True
        except ImportError:
            return False

    @classmethod
    def store(cls, engagement_id: str, secret_ref: str, secret_json: str) -> bool:
        target = f"{cls.SERVICE_PREFIX}:{engagement_id}:{secret_ref}"
        try:
            kr = __import__("keyring")
            kr.set_password(cls.SERVICE_PREFIX, f"{engagement_id}:{secret_ref}", secret_json)
            return True
        except ImportError:
            pass
        if platform.system() == "Windows":
            try:
                cred_blob = secret_json.encode("utf-16-le")
                class CREDENTIALW(ctypes.Structure):
                    _fields_ = [
                        ("Flags", ctypes.c_uint32),
                        ("Type", ctypes.c_uint32),
                        ("TargetName", ctypes.c_wchar_p),
                        ("Comment", ctypes.c_wchar_p),
                        ("LastWritten", ctypes.c_uint64),
                        ("CredentialBlobSize", ctypes.c_uint32),
                        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                        ("Persist", ctypes.c_uint32),
                        ("AttributeCount", ctypes.c_uint32),
                        ("Attributes", ctypes.c_void_p),
                        ("TargetAlias", ctypes.c_wchar_p),
                        ("UserName", ctypes.c_wchar_p),
                    ]
                blob_arr = (ctypes.c_ubyte * len(cred_blob)).from_buffer_copy(cred_blob)
                cred = CREDENTIALW(
                    Flags=0,
                    Type=1,
                    TargetName=target,
                    Comment="TIRdb Encrypted Credential",
                    LastWritten=0,
                    CredentialBlobSize=len(cred_blob),
                    CredentialBlob=blob_arr,
                    Persist=2,
                    AttributeCount=0,
                    Attributes=None,
                    TargetAlias=None,
                    UserName=secret_ref,
                )
                return bool(ctypes.windll.advapi32.CredWriteW(ctypes.byref(cred), 0))  # type: ignore[attr-defined]
            except Exception:
                return False
        return False

    @classmethod
    def load(cls, engagement_id: str, secret_ref: str) -> str | None:
        try:
            kr = __import__("keyring")
            return kr.get_password(cls.SERVICE_PREFIX, f"{engagement_id}:{secret_ref}")
        except ImportError:
            return None


class EncryptedSecretVault:
    """Hardened encrypted credential vault with configurable KDF, key rotation, recovery, brute-force guard, and TTL leases."""

    DEFAULT_KDF_ITERATIONS = 310_000

    def __init__(
        self,
        vault_dir: Path | None = None,
        passphrase: str | None = None,
        *,
        kdf_iterations: int | None = None,
        max_unlock_failures: int = 5,
        credential_ttl_sec: int = 1800,
        use_os_store: bool = False,
    ) -> None:
        self.vault_dir = Path(vault_dir or os.environ.get("TIRDB_VAULT_DIR", _DEFAULT_VAULT_DIR))
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._passphrase = passphrase or os.environ.get("TIRDB_VAULT_PASSPHRASE")
        self._master_key_file = self.vault_dir / ".master.key"
        self.kdf_iterations = max(
            100_000,
            int(kdf_iterations or os.environ.get("TIRDB_KDF_ITERATIONS", self.DEFAULT_KDF_ITERATIONS)),
        )
        self.max_unlock_failures = max_unlock_failures
        self.credential_ttl_sec = credential_ttl_sec
        self.use_os_store = use_os_store
        self._failed_attempts: dict[str, int] = {}
        self._active_leases: list[CredentialLease] = []

    def _get_salt(self, engagement_id: str, rotate: bool = False) -> bytes:
        salt_path = self.vault_dir / f"{self._safe_name(engagement_id)}.salt"
        if not rotate and salt_path.exists():
            return salt_path.read_bytes()
        salt = os.urandom(32)
        salt_path.write_bytes(salt)
        _restrict_file_permissions(salt_path)
        return salt

    def _derive_fernet(
        self,
        engagement_id: str,
        *,
        passphrase_override: str | None = None,
        salt_override: bytes | None = None,
        iterations_override: int | None = None,
    ) -> Fernet:
        pw = passphrase_override if passphrase_override is not None else self._passphrase
        if pw:
            secret_material = pw.encode("utf-8")
        else:
            if not self._master_key_file.exists():
                key_material = base64.urlsafe_b64encode(os.urandom(32))
                self._master_key_file.write_bytes(key_material)
                _restrict_file_permissions(self._master_key_file)
            secret_material = self._master_key_file.read_bytes().strip()

        salt = salt_override if salt_override is not None else self._get_salt(engagement_id)
        iters = iterations_override or self.kdf_iterations
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iters,
        )
        derived = base64.urlsafe_b64encode(kdf.derive(secret_material))
        return Fernet(derived)

    @staticmethod
    def _safe_name(value: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]", "_", value)

    def _vault_path(self, engagement_id: str) -> Path:
        return self.vault_dir / f"{self._safe_name(engagement_id)}.vault.enc"

    def _load_payload(self, engagement_id: str) -> dict[str, Any]:
        path = self._vault_path(engagement_id)
        if not path.exists():
            return {}
        fails = self._failed_attempts.get(engagement_id, 0)
        if fails >= self.max_unlock_failures:
            raise ValueError(
                f"Vault brute-force protection triggered for '{engagement_id}' after {fails} failed unlocks."
            )

        raw = path.read_bytes()
        salt_to_use = self._get_salt(engagement_id)
        iters_to_use = self.kdf_iterations
        ciphertext = raw

        # Support structured envelope with embedded salt/kdf metadata as well as legacy raw Fernet blobs
        if raw.startswith(b"{"):
            try:
                env = json.loads(raw.decode("utf-8"))
                salt_to_use = base64.b64decode(env["salt_b64"])
                iters_to_use = int(env.get("kdf_iterations", self.kdf_iterations))
                ciphertext = env["ciphertext"].encode("ascii")
            except Exception:
                pass

        fernet = self._derive_fernet(
            engagement_id,
            salt_override=salt_to_use,
            iterations_override=iters_to_use,
        )
        try:
            decrypted = fernet.decrypt(ciphertext)
            self._failed_attempts[engagement_id] = 0
        except InvalidToken as exc:
            self._failed_attempts[engagement_id] = fails + 1
            time.sleep(min(0.5 * (2 ** fails), 2.0))
            raise ValueError(
                f"Failed to decrypt credential vault for engagement '{engagement_id}'. "
                "Verify TIRDB_VAULT_PASSPHRASE or vault key integrity."
            ) from exc
        buf = bytearray(decrypted)
        try:
            data = json.loads(buf.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        finally:
            wipe_byte_buffer(buf)

    def _save_payload(
        self,
        engagement_id: str,
        payload: dict[str, Any],
        *,
        rotate_salt: bool = False,
        passphrase_override: str | None = None,
        iterations_override: int | None = None,
    ) -> None:
        path = self._vault_path(engagement_id)
        salt = self._get_salt(engagement_id, rotate=rotate_salt)
        iters = iterations_override or self.kdf_iterations
        fernet = self._derive_fernet(
            engagement_id,
            passphrase_override=passphrase_override,
            salt_override=salt,
            iterations_override=iters,
        )
        raw_buf = bytearray(json.dumps(payload).encode("utf-8"))
        try:
            ciphertext = fernet.encrypt(bytes(raw_buf)).decode("ascii")
        finally:
            wipe_byte_buffer(raw_buf)
        envelope = {
            "vault_version": 2,
            "kdf": "PBKDF2-HMAC-SHA256",
            "kdf_iterations": iters,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "ciphertext": ciphertext,
        }
        path.write_text(json.dumps(envelope), encoding="utf-8")
        _restrict_file_permissions(path)

    def rotate_key(
        self,
        engagement_id: str,
        new_passphrase: str,
        new_kdf_iterations: int | None = None,
    ) -> None:
        """Rotate vault encryption key, per-vault salt, and optional KDF work factor."""
        payload = self._load_payload(engagement_id)
        iters = new_kdf_iterations or self.kdf_iterations
        self._save_payload(
            engagement_id,
            payload,
            rotate_salt=True,
            passphrase_override=new_passphrase,
            iterations_override=iters,
        )
        self._passphrase = new_passphrase
        self.kdf_iterations = iters

    def export_recovery_key(self, engagement_id: str) -> tuple[str, Path]:
        """Create an encrypted recovery backup wrapped with a generated 256-bit recovery key."""
        payload = self._load_payload(engagement_id)
        recovery_key = Fernet.generate_key().decode("ascii")
        rec_fernet = Fernet(recovery_key.encode("ascii"))
        rec_path = self.vault_dir / f"{self._safe_name(engagement_id)}.recovery.enc"
        rec_path.write_bytes(rec_fernet.encrypt(json.dumps(payload).encode("utf-8")))
        _restrict_file_permissions(rec_path)
        return recovery_key, rec_path

    def recover_vault(
        self,
        engagement_id: str,
        recovery_key: str,
        new_passphrase: str,
    ) -> int:
        """Recover a locked engagement vault using its recovery key and assign a new passphrase."""
        rec_path = self.vault_dir / f"{self._safe_name(engagement_id)}.recovery.enc"
        if not rec_path.exists():
            raise FileNotFoundError(f"No recovery bundle found for '{engagement_id}'.")
        rec_fernet = Fernet(recovery_key.encode("ascii"))
        decrypted = rec_fernet.decrypt(rec_path.read_bytes())
        payload = json.loads(decrypted.decode("utf-8"))
        self._failed_attempts[engagement_id] = 0
        self._passphrase = new_passphrase
        self._save_payload(
            engagement_id,
            payload,
            rotate_salt=True,
            passphrase_override=new_passphrase,
        )
        return len(payload)

    def clear_memory_cache(self) -> None:
        """Wipe all active credential leases from memory."""
        for lease in self._active_leases:
            lease.wipe()
        self._active_leases.clear()

    def store_credential(
        self,
        engagement_id: str,
        secret_ref: str,
        username: str,
        password: str,
        extra: dict[str, Any] | None = None,
    ) -> str:
        """Encrypt and persist a database credential bundle under `secret_ref`."""
        if not secret_ref:
            digest = hashlib.sha256(f"{engagement_id}|{username}".encode("utf-8")).hexdigest()[:10]
            secret_ref = f"CRED-{digest.upper()}"
        entry = {
            "username": username,
            "password": password,
            "extra": extra or {},
        }
        if self.use_os_store:
            OSSecretStoreAdapter.store(engagement_id, secret_ref, json.dumps(entry))
        payload = self._load_payload(engagement_id)
        payload[secret_ref] = entry
        self._save_payload(engagement_id, payload)
        return secret_ref

    def get_credential_lease(self, engagement_id: str, secret_ref: str) -> CredentialLease | None:
        entry = self.get_credential(engagement_id, secret_ref)
        if not entry:
            return None
        lease = CredentialLease(
            secret_ref=secret_ref,
            username=str(entry.get("username", "")),
            _secret_buf=bytearray(str(entry.get("password", "")).encode("utf-8")),
            expires_at=time.monotonic() + self.credential_ttl_sec,
        )
        self._active_leases.append(lease)
        return lease

    def get_credential(self, engagement_id: str, secret_ref: str) -> dict[str, Any] | None:
        if not secret_ref:
            return None
        if self.use_os_store:
            raw_os = OSSecretStoreAdapter.load(engagement_id, secret_ref)
            if raw_os:
                return dict(json.loads(raw_os))
        payload = self._load_payload(engagement_id)
        entry = payload.get(secret_ref)
        return dict(entry) if isinstance(entry, dict) else None

    def delete_credential(self, engagement_id: str, secret_ref: str) -> bool:
        payload = self._load_payload(engagement_id)
        if secret_ref in payload:
            del payload[secret_ref]
            self._save_payload(engagement_id, payload)
            return True
        return False

    def list_references(self, engagement_id: str) -> list[dict[str, str]]:
        """List stored credential references and usernames WITHOUT exposing passwords."""
        payload = self._load_payload(engagement_id)
        return [
            {"secret_ref": ref, "username": str(entry.get("username", ""))}
            for ref, entry in payload.items()
            if isinstance(entry, dict)
        ]

    def get_known_secrets(self, engagement_id: str) -> list[str]:
        """Return secret strings solely for in-memory SecretRedactor scrubbing."""
        payload = self._load_payload(engagement_id)
        secrets: list[str] = []
        for entry in payload.values():
            if isinstance(entry, dict):
                pw = entry.get("password")
                if isinstance(pw, str) and pw:
                    secrets.append(pw)
                extra = entry.get("extra", {})
                if isinstance(extra, dict):
                    for val in extra.values():
                        if isinstance(val, str) and val:
                            secrets.append(val)
        return secrets
