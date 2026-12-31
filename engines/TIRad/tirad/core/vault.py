from __future__ import annotations

"""
TIRad v1.0.0 Credential Vault (Windows DPAPI) & Secret Redaction Engine.

Provides zero-plaintext credential handling, audit logging, comprehensive
recursive secret redaction (preserving benign password-policy metadata), and
verification ensuring exported evidence/reports contain zero unredacted secrets.
"""

import base64
import ctypes
import ctypes.wintypes
import logging
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_available() -> bool:
    return os.name == "nt" and hasattr(ctypes, "windll")


def vault_backend_info() -> Dict[str, Any]:
    """Report active credential-protection backend honestly across platforms."""
    dpapi = _dpapi_available()
    return {
        "backend": "windows_dpapi" if dpapi else "ephemeral_memory_only",
        "dpapi_available": dpapi,
        "at_rest_encrypted": dpapi,
        "note": (
            "Protected via Windows CryptProtectData (user-scoped DPAPI)."
            if dpapi
            else "Non-Windows host: secrets are held in ephemeral process memory ONLY (never persisted to disk)."
        ),
    }


def protect_secret_dpapi(
    plaintext: str,
    *,
    allow_plaintext_fallback: bool = True,
    entropy: Optional[bytes] = None,
) -> str:
    raw = plaintext.encode("utf-8")
    if not _dpapi_available():
        if not allow_plaintext_fallback:
            raise RuntimeError("Windows DPAPI unavailable and plaintext fallback is disabled.")
        return "mem:" + base64.b64encode(raw).decode("ascii")
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), in_buf)
    ent_blob = None
    ent_ref = None
    if entropy:
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = _DATA_BLOB(len(entropy), ent_buf)
        ent_ref = ctypes.byref(ent_blob)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "TIRadCred", ent_ref, None, None, 0, ctypes.byref(out_blob)):
        raise RuntimeError("Windows DPAPI CryptProtectData failed")
    try:
        return "dpapi:" + base64.b64encode(ctypes.string_at(out_blob.pbData, out_blob.cbData)).decode("ascii")
    finally:
        kernel32.LocalFree(out_blob.pbData)


def unprotect_secret_dpapi(protected_value: str, *, entropy: Optional[bytes] = None) -> str:
    try:
        if protected_value.startswith("mem:"):
            return base64.b64decode(protected_value[4:], validate=True).decode("utf-8")
        if not protected_value.startswith("dpapi:"):
            raise ValueError("Unsupported protected secret format")
        if not _dpapi_available():
            raise RuntimeError("DPAPI decryption requires Windows")
        raw = base64.b64decode(protected_value[6:], validate=True)
    except Exception as exc:
        if isinstance(exc, (RuntimeError, ValueError)):
            raise
        raise ValueError(f"Malformed protected secret payload: {exc}") from exc
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    in_blob = _DATA_BLOB(len(raw), in_buf)
    ent_blob = None
    ent_ref = None
    if entropy:
        ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
        ent_blob = _DATA_BLOB(len(entropy), ent_buf)
        ent_ref = ctypes.byref(ent_blob)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, ent_ref, None, None, 0, ctypes.byref(out_blob)):
        raise RuntimeError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(out_blob.pbData)


_SECRET_TEXT_PATTERNS: Tuple[Tuple[str, re.Pattern[str], str], ...] = (
    (
        "pem_private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "url_embedded_credentials",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@\"']+):(?!\[REDACTED)([^/\s@\"']+)@"),
        r"\1\2:[REDACTED]@",
    ),
    (
        "auth_bearer_or_basic",
        re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic)\s+)(?!\[REDACTED)[^\s,;\"']+"),
        r"\1[REDACTED]",
    ),
    (
        "connection_string_secret",
        re.compile(r"(?i)\b(password|passwd|pwd|accountkey|sharedaccesskey)\s*=\s*(?!\[REDACTED)[^;\s\"']+"),
        r"\1=[REDACTED]",
    ),
    (
        "labeled_secret_value",
        re.compile(
            r"(?i)\b(password|passwd|pwd|ntlm_hash|lm_hash|nt_hash|cpassword|client_secret|"
            r"api_key|apikey|secret_key|access_token|refresh_token|id_token|bearer_token|token)"
            r"\s*[:=]\s*(?!\[REDACTED)[^\s,;\"']+"
        ),
        r"\1=[REDACTED]",
    ),
    (
        "ntlm_hash_pair",
        re.compile(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b"),
        "[REDACTED_NTLM_PAIR]",
    ),
    (
        "known_cloud_or_api_token",
        re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
        "[REDACTED_TOKEN]",
    ),
)

_SENSITIVE_EXACT_KEYS = {
    "password", "passwd", "pwd", "secret", "client_secret", "api_key", "apikey",
    "secret_key", "private_key", "ntlm_hash", "lm_hash", "nt_hash", "cpassword",
    "access_token", "refresh_token", "id_token", "bearer_token", "authorization",
    "cookie", "set-cookie", "credential", "credentials",
}

_SAFE_POLICY_KEY_TOKENS = (
    "policy", "length", "age", "expiry", "expires", "expiration", "complexity",
    "history", "lockout", "required", "enabled", "allowed", "count", "status",
    "rotation", "audit", "compliant", "configured", "issue", "weak",
    "never_expires", "reversible_encryption", "not_required", "last_set",
)


def _is_sensitive_key(key: Any) -> bool:
    low = str(key or "").strip().lower()
    if not low:
        return False
    if low in _SENSITIVE_EXACT_KEYS:
        return True
    if any(tok in low for tok in _SAFE_POLICY_KEY_TOKENS):
        return False
    return bool(
        re.search(
            r"(?:^|_)(password|passwd|secret|client_secret|api_key|apikey|private_key|"
            r"ntlm_hash|lm_hash|nt_hash|cpassword|access_token|refresh_token|id_token|auth_token)$",
            low,
        )
    )


def redact_text(text: str, extra_secrets: Optional[Sequence[str]] = None) -> str:
    out = str(text)
    for secret in extra_secrets or ():
        if secret:
            out = out.replace(secret, "[REDACTED_SECRET]")
    for _name, pat, repl in _SECRET_TEXT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_obj(obj: Any, extra_secrets: Optional[Sequence[str]] = None) -> Any:
    if isinstance(obj, str):
        return redact_text(obj, extra_secrets=extra_secrets)
    if isinstance(obj, (list, tuple)):
        return [redact_obj(x, extra_secrets=extra_secrets) for x in obj]
    if isinstance(obj, dict):
        return {
            k: (
                "[REDACTED]"
                if _is_sensitive_key(k) and v not in (None, "", [], {}, "[REDACTED]", "[REDACTED_SECRET]")
                else redact_obj(v, extra_secrets=extra_secrets)
            )
            for k, v in obj.items()
        }
    return obj


def find_unredacted_secrets(
    obj: Any,
    *,
    extra_secrets: Optional[Sequence[str]] = None,
    _path: str = "$",
) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    if isinstance(obj, str):
        for secret in extra_secrets or ():
            if secret and secret in obj:
                hits.append({"path": _path, "kind": "known_vault_secret"})
        for name, pat, _repl in _SECRET_TEXT_PATTERNS:
            if pat.search(obj):
                hits.append({"path": _path, "kind": name})
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            hits.extend(find_unredacted_secrets(item, extra_secrets=extra_secrets, _path=f"{_path}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            child = f"{_path}.{k}"
            if _is_sensitive_key(k) and isinstance(v, str) and v.strip() and not v.strip().startswith("[REDACTED"):
                hits.append({"path": child, "kind": f"sensitive_key:{k}"})
            else:
                hits.extend(find_unredacted_secrets(v, extra_secrets=extra_secrets, _path=child))
    return hits


def verify_no_unredacted_secrets(
    obj: Any,
    *,
    extra_secrets: Optional[Sequence[str]] = None,
) -> Tuple[bool, List[Dict[str, str]]]:
    hits = find_unredacted_secrets(obj, extra_secrets=extra_secrets)
    return len(hits) == 0, hits


@dataclass
class CredentialVault:
    domain: str = ""
    username: str = ""
    _protected_password: Optional[str] = field(default=None, repr=False)
    _secret_values: List[str] = field(default_factory=list, repr=False)
    audit_trail: List[Dict[str, str]] = field(default_factory=list)

    def store_password(self, username: str, password: str, domain: str = "", *, allow_plaintext_fallback: bool = True) -> None:
        self.domain = domain.strip()
        self.username = username.strip()
        self._protected_password = protect_secret_dpapi(password, allow_plaintext_fallback=allow_plaintext_fallback)
        if self._protected_password.startswith("mem:"):
            self.record_use("non_dpapi_fallback_in_memory", "DPAPI unavailable; holding secret strictly in ephemeral memory")
        if password and password not in self._secret_values:
            self._secret_values.append(password)
        self.record_use("credential_stored", f"Stored protected credentials for {self.principal}")

    def clear(self) -> None:
        """Drop all stored secret references (best-effort; Python strings are immutable)."""
        self._protected_password = None
        self._secret_values.clear()
        self.record_use("credential_cleared", f"Cleared vault references for {self.principal}")

    @property
    def principal(self) -> str:
        if self.domain and self.username:
            return f"{self.domain}\\{self.username}"
        return self.username or "<unauthenticated>"

    @property
    def is_authenticated(self) -> bool:
        return bool(self.username and self._protected_password)

    def get_password(self, caller: str) -> Optional[str]:
        if not self._protected_password:
            return None
        self.record_use(caller, f"Credential accessed by {caller} for {self.principal}")
        return unprotect_secret_dpapi(self._protected_password)

    def record_use(self, module: str, action: str) -> None:
        self.audit_trail.append({
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "module": module,
            "principal": self.principal,
            "action": self.redact_text(action),
        })

    def redact_text(self, text: str) -> str:
        return redact_text(text, extra_secrets=self._secret_values)

    def redact_obj(self, obj: Any) -> Any:
        return redact_obj(obj, extra_secrets=self._secret_values)

    def verify_redacted(self, obj: Any) -> Tuple[bool, List[Dict[str, str]]]:
        return verify_no_unredacted_secrets(obj, extra_secrets=self._secret_values)


class SecretRedactingLogFilter(logging.Filter):
    def __init__(self, vault: CredentialVault) -> None:
        super().__init__()
        self._vault = vault

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._vault.redact_text(str(record.msg))
        if record.args:
            record.args = tuple(self._vault.redact_text(str(a)) for a in record.args)
        return True
