"""Wireless credential vault & centralized secret redaction (zero plaintext PSK/secret logging)."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import platform
import re
import subprocess
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Optional reuse of TIRdb redactor while always enforcing wireless-specific redaction rules
try:
    from tirdb.core.secrets import SecretRedactor as _TIRBaseRedactor  # type: ignore[import-not-found]
except ImportError:
    _TIRBaseRedactor = None  # type: ignore[assignment]

_DEFAULT_VAULT_DIR = Path.home() / ".tirwifi" / "vault"

_WIFI_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Wi-Fi PSK / passphrase / RADIUS shared secret / EAP password / SNMP community
    (
        re.compile(
            r"(?i)(\b(?:psk|passphrase|pre_shared_key|preshared_key|shared_secret|radius_secret|"
            r"wpa_passphrase|keyMaterial|pmk|pmkid|password|passwd|pwd|secret|token|api_key|"
            r"snmp_community|private_key_passwd)\b\s*[:=]\s*)([\"']?)([^\s,;\"'<>]+)\2"
        ),
        r"\1\2[REDACTED]\2",
    ),
    # Windows WLAN XML <keyMaterial>...</keyMaterial>
    (
        re.compile(r"(?is)(<keyMaterial>)(.*?)(</keyMaterial>)"),
        r"\1[REDACTED]\3",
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

_SENSITIVE_KEYS = {
    "psk",
    "passphrase",
    "pre_shared_key",
    "radius_secret",
    "shared_secret",
    "keymaterial",
    "password",
    "passwd",
    "pwd",
    "secret",
    "api_key",
    "token",
    "private_key",
    "private_key_passwd",
    "snmp_community",
}


def restrict_file_permissions(path: Path) -> None:
    """Apply restrictive owner-only permissions on POSIX or best-effort ACLs on Windows."""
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


class SecretRedactor:
    """Scrubs Wi-Fi PSKs, RADIUS secrets, SNMP communities, EAP credentials, and private keys."""

    @staticmethod
    def redact_text(text: str | None, known_secrets: list[str] | None = None) -> str:
        if not text:
            return ""
        cleaned = str(text)
        if _TIRBaseRedactor is not None:
            cleaned = _TIRBaseRedactor.redact_text(cleaned, known_secrets)
        for pattern, replacement in _WIFI_SECRET_PATTERNS:
            cleaned = pattern.sub(replacement, cleaned)
        if known_secrets:
            for secret in known_secrets:
                if secret and len(secret) >= 2:
                    cleaned = cleaned.replace(secret, "[REDACTED]")
        return cleaned

    @classmethod
    def redact_mapping(cls, data: dict[str, Any], known_secrets: list[str] | None = None) -> dict[str, Any]:
        sanitized: dict[str, Any] = {}
        for key, val in data.items():
            if isinstance(val, Enum):
                val = val.value
            if key.lower() in _SENSITIVE_KEYS and val:
                sanitized[key] = "[REDACTED]"
            elif isinstance(val, str):
                sanitized[key] = cls.redact_text(val, known_secrets)
            elif isinstance(val, dict):
                sanitized[key] = cls.redact_mapping(val, known_secrets)
            elif isinstance(val, list):
                sanitized[key] = [
                    cls.redact_mapping(item, known_secrets)
                    if isinstance(item, dict)
                    else item.value
                    if isinstance(item, Enum)
                    else cls.redact_text(str(item), known_secrets)
                    if isinstance(item, str)
                    else item
                    for item in val
                ]
            else:
                sanitized[key] = val
        return sanitized


class EncryptedSecretVault:
    """Engagement-scoped PBKDF2-SHA256 + Fernet vault with Windows DPAPI & Secret Service master-key protection."""

    DEFAULT_KDF_ITERATIONS = 310_000

    def __init__(
        self,
        vault_dir: Path | None = None,
        passphrase: str | None = None,
        kdf_iterations: int = DEFAULT_KDF_ITERATIONS,
        use_os_protection: bool = True,
    ) -> None:
        self.vault_dir = Path(vault_dir or os.environ.get("TIRWIFI_VAULT_DIR") or _DEFAULT_VAULT_DIR)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._passphrase = passphrase or os.environ.get("TIRWIFI_VAULT_PASSPHRASE")
        self._master_key_file = self.vault_dir / ".master.key"
        self._dpapi_key_file = self.vault_dir / ".master.dpapi"
        self.kdf_iterations = max(100_000, int(kdf_iterations))
        self.use_os_protection = use_os_protection

    @staticmethod
    def os_protection_backend() -> str:
        if platform.system() == "Windows":
            return "Windows DPAPI (CryptProtectData)"
        try:
            __import__("keyring")
            return "OS Keyring / Secret Service"
        except ImportError:
            return "File ACL Fallback (0600)"

    @staticmethod
    def _dpapi_protect(raw: bytes) -> bytes | None:
        if platform.system() != "Windows":
            return None
        try:
            class DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
            in_blob = DATA_BLOB(len(raw), buf)
            out_blob = DATA_BLOB()
            crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            if not crypt32.CryptProtectData(ctypes.byref(in_blob), "TIRwifiVault", None, None, None, 0, ctypes.byref(out_blob)):
                return None
            try:
                return ctypes.string_at(out_blob.pbData, out_blob.cbData)
            finally:
                kernel32.LocalFree(out_blob.pbData)
        except Exception:
            return None

    @staticmethod
    def _dpapi_unprotect(enc: bytes) -> bytes | None:
        if platform.system() != "Windows":
            return None
        try:
            class DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

            buf = (ctypes.c_ubyte * len(enc)).from_buffer_copy(enc)
            in_blob = DATA_BLOB(len(enc), buf)
            out_blob = DATA_BLOB()
            crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
                return None
            try:
                return ctypes.string_at(out_blob.pbData, out_blob.cbData)
            finally:
                kernel32.LocalFree(out_blob.pbData)
        except Exception:
            return None

    @staticmethod
    def _safe_name(value: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]", "_", value)

    def _vault_path(self, engagement_id: str) -> Path:
        return self.vault_dir / f"{self._safe_name(engagement_id)}.vault.enc"

    def _load_or_create_master_material(self) -> bytes:
        if self._passphrase:
            return self._passphrase.encode("utf-8")
        if self.use_os_protection and self._dpapi_key_file.exists():
            plain = self._dpapi_unprotect(self._dpapi_key_file.read_bytes())
            if plain:
                return plain
        if self._master_key_file.exists():
            return self._master_key_file.read_bytes().strip()

        raw_key = base64.urlsafe_b64encode(os.urandom(32))
        if self.use_os_protection:
            if platform.system() == "Windows":
                dpapi_blob = self._dpapi_protect(raw_key)
                if dpapi_blob is not None:
                    self._dpapi_key_file.write_bytes(dpapi_blob)
                    restrict_file_permissions(self._dpapi_key_file)
                    return raw_key
            else:
                try:
                    kr = __import__("keyring")
                    kr.set_password("TIRwifi", f"master:{self.vault_dir}", raw_key.decode("ascii"))
                    return raw_key
                except Exception:
                    pass
        self._master_key_file.write_bytes(raw_key)
        restrict_file_permissions(self._master_key_file)
        return raw_key

    def _derive_fernet(self, engagement_id: str, salt: bytes, iters: int) -> Fernet:
        material = self._load_or_create_master_material()
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iters)
        key = base64.urlsafe_b64encode(kdf.derive(material))
        return Fernet(key)

    def _load_dict(self, engagement_id: str) -> tuple[dict[str, Any], bytes, int]:
        path = self._vault_path(engagement_id)
        if not path.exists():
            return {}, os.urandom(32), self.kdf_iterations
        env = json.loads(path.read_text(encoding="utf-8"))
        salt = base64.b64decode(env["salt_b64"])
        iters = int(env.get("kdf_iterations", self.kdf_iterations))
        fernet = self._derive_fernet(engagement_id, salt, iters)
        try:
            plain = fernet.decrypt(env["ciphertext"].encode("ascii"))
        except InvalidToken as exc:
            raise ValueError(f"Failed to decrypt TIRwifi vault for '{engagement_id}'.") from exc
        return json.loads(plain.decode("utf-8")), salt, iters

    def _save_dict(self, engagement_id: str, data: dict[str, Any], salt: bytes, iters: int) -> None:
        fernet = self._derive_fernet(engagement_id, salt, iters)
        ciphertext = fernet.encrypt(json.dumps(data).encode("utf-8")).decode("ascii")
        env = {
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "kdf_iterations": iters,
            "ciphertext": ciphertext,
        }
        path = self._vault_path(engagement_id)
        path.write_text(json.dumps(env, indent=2), encoding="utf-8")
        restrict_file_permissions(path)

    def _audit_event(
        self,
        *,
        action: str,
        engagement_id: str,
        secret_ref: str,
        actor: str = "system",
        status: str = "OK",
        details: str = "",
    ) -> None:
        """Append a redacted vault access event to the local JSONL credential audit log."""
        audit_path = self.vault_dir / "vault_audit.jsonl"
        entry = {
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": action,
            "engagement_id": engagement_id,
            "secret_ref": secret_ref,
            "actor": actor,
            "status": status,
            "details": SecretRedactor.redact_text(details),
        }
        with audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        restrict_file_permissions(audit_path)

    def read_audit_trail(self, *, engagement_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        audit_path = self.vault_dir / "vault_audit.jsonl"
        if not audit_path.exists():
            return []
        out: list[dict[str, Any]] = []
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if engagement_id and row.get("engagement_id") != engagement_id:
                continue
            out.append(row)
        return out[-limit:]

    def backend_info(self) -> dict[str, Any]:
        """Report configured OS/keyring credential protection mechanism without exposing keys."""
        sys_name = platform.system().lower()
        keyring_avail = False
        try:
            __import__("keyring")
            keyring_avail = True
        except ImportError:
            keyring_avail = False
        if sys_name == "windows" and self.use_os_protection:
            backend = "Windows DPAPI (CryptProtectData) + Windows Credential Manager support"
        elif keyring_avail and self.use_os_protection:
            backend = "OS Keyring (SecretService/Keychain)"
        else:
            backend = "Restricted ACL Master Keyfile (PBKDF2-HMAC-SHA256 + Fernet AES)"
        return {
            "os": sys_name,
            "prefer_os_keystore": self.use_os_protection,
            "keyring_available": keyring_avail,
            "dpapi_master_present": self._dpapi_key_file.exists(),
            "active_backend": backend,
            "vault_dir": str(self.vault_dir),
        }

    def set_secret(
        self,
        engagement_id: str,
        secret_ref: str,
        username: str,
        secret_value: str,
        *,
        expires_at: str = "",
        credential_type: str = "generic",
        actor: str = "system",
    ) -> None:
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        data, salt, iters = self._load_dict(engagement_id)
        prev = data.get(secret_ref, {}) if isinstance(data.get(secret_ref), dict) else {}
        data[secret_ref] = {
            "username": username,
            "secret": secret_value,
            "credential_type": credential_type,
            "expires_at": expires_at,
            "created_at": prev.get("created_at") or now_iso,
            "updated_at": now_iso,
        }
        self._save_dict(engagement_id, data, salt, iters)
        self._audit_event(
            action="set_secret",
            engagement_id=engagement_id,
            secret_ref=secret_ref,
            actor=actor,
            details=f"type={credential_type}, expires_at={expires_at or 'none'}",
        )

    def get_secret(
        self,
        engagement_id: str,
        secret_ref: str,
        *,
        actor: str = "system",
    ) -> tuple[str, str] | None:
        data, _, _ = self._load_dict(engagement_id)
        item = data.get(secret_ref)
        if not item:
            self._audit_event(
                action="get_secret",
                engagement_id=engagement_id,
                secret_ref=secret_ref,
                actor=actor,
                status="MISS",
                details="Secret ref not found.",
            )
            return None
        self._audit_event(
            action="get_secret",
            engagement_id=engagement_id,
            secret_ref=secret_ref,
            actor=actor,
            status="OK",
            details=f"Retrieved non-disclosing credential for type={item.get('credential_type', 'generic')}.",
        )
        return str(item.get("username", "")), str(item.get("secret", ""))

    def delete_secret(self, engagement_id: str, secret_ref: str, *, actor: str = "system") -> bool:
        data, salt, iters = self._load_dict(engagement_id)
        if secret_ref not in data:
            return False
        del data[secret_ref]
        self._save_dict(engagement_id, data, salt, iters)
        self._audit_event(
            action="delete_secret",
            engagement_id=engagement_id,
            secret_ref=secret_ref,
            actor=actor,
            details="Credential removed from encrypted vault.",
        )
        return True

    def list_secret_metadata(
        self,
        engagement_id: str,
        *,
        warn_days: int = 14,
    ) -> list[dict[str, Any]]:
        """List non-disclosing metadata, validity, and expiry status for all credentials in scope."""
        data, _, _ = self._load_dict(engagement_id)
        now = datetime.now(UTC)
        items: list[dict[str, Any]] = []
        for ref, raw in sorted(data.items()):
            if not isinstance(raw, dict):
                continue
            secret_val = str(raw.get("secret", ""))
            exp_raw = str(raw.get("expires_at", "") or "")
            expired = False
            expiring_soon = False
            days_remaining: int | None = None
            if exp_raw:
                try:
                    exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=UTC)
                    delta_days = (exp_dt - now).days
                    days_remaining = delta_days
                    expired = exp_dt <= now
                    expiring_soon = (not expired) and delta_days <= warn_days
                except ValueError:
                    pass
            valid = bool(secret_val.strip()) and not expired
            items.append(
                {
                    "secret_ref": ref,
                    "username": str(raw.get("username", "")),
                    "credential_type": str(raw.get("credential_type", "generic")),
                    "created_at": str(raw.get("created_at", "")),
                    "updated_at": str(raw.get("updated_at", "")),
                    "expires_at": exp_raw,
                    "expired": expired,
                    "expiring_soon": expiring_soon,
                    "days_remaining": days_remaining,
                    "valid": valid,
                }
            )
        return items

    def check_credential_health(
        self,
        engagement_id: str,
        *,
        warn_days: int = 14,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Validate all stored credentials and generate non-disclosing expiry/validity diagnostics."""
        meta = self.list_secret_metadata(engagement_id, warn_days=warn_days)
        expired = [m for m in meta if m["expired"]]
        expiring_soon = [m for m in meta if m["expiring_soon"]]
        invalid = [m for m in meta if not m["valid"]]
        self._audit_event(
            action="health_check",
            engagement_id=engagement_id,
            secret_ref="*",
            actor=actor,
            status="WARN" if (invalid or expiring_soon) else "OK",
            details=f"total={len(meta)}, valid={len(meta) - len(invalid)}, expired={len(expired)}, expiring_soon={len(expiring_soon)}",
        )
        return {
            "engagement_id": engagement_id,
            "backend": self.backend_info(),
            "total_credentials": len(meta),
            "valid_count": len(meta) - len(invalid),
            "expired_refs": [m["secret_ref"] for m in expired],
            "expiring_soon_refs": [m["secret_ref"] for m in expiring_soon],
            "invalid_refs": [m["secret_ref"] for m in invalid],
            "credentials": meta,
        }
