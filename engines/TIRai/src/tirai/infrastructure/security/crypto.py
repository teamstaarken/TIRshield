"""Shared AES-256-GCM envelope helpers and master-key loading."""

import base64
import contextlib
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tirai.domain.exceptions import AuditIntegrityError, TiraiError

ENVELOPE_MAGIC = b"TIRV1"
NONCE_SIZE = 12
KEY_SIZE = 32


def generate_master_key() -> bytes:
    """Generate a cryptographically random 256-bit key."""
    return os.urandom(KEY_SIZE)


def load_master_key_from_env(env_var: str = "TIRAI_MASTER_KEY") -> bytes | None:
    """Decode a base64 32-byte master key from env, or return None if unset."""
    raw = os.environ.get(env_var)
    if not raw:
        return None
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except Exception as exc:
        raise TiraiError(f"Invalid base64 encoding in {env_var}") from exc
    if len(key) != KEY_SIZE:
        raise TiraiError(f"{env_var} must decode to exactly {KEY_SIZE} bytes (got {len(key)})")
    return key


def load_or_create_local_key(
    key_file: Path, env_var: str = "TIRAI_MASTER_KEY"
) -> tuple[str, bytes]:
    """Load key from env or local keyfile; create a new 256-bit keyfile if absent."""
    env_key = load_master_key_from_env(env_var)
    if env_key is not None:
        key_id = "env-" + hashlib.sha256(env_key).hexdigest()[:12]
        return key_id, env_key

    if key_file.exists():
        raw = key_file.read_text(encoding="utf-8").strip()
        try:
            key = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise TiraiError(f"Corrupt master key file: {key_file}") from exc
        if len(key) != KEY_SIZE:
            raise TiraiError(f"Master key file {key_file} must decode to {KEY_SIZE} bytes")
        key_id = "local-" + hashlib.sha256(key).hexdigest()[:12]
        return key_id, key

    key = generate_master_key()
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(base64.b64encode(key).decode("ascii") + "\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        # Windows ACLs are managed outside POSIX mode bits.
        os.chmod(key_file, 0o600)
    key_id = "local-" + hashlib.sha256(key).hexdigest()[:12]
    return key_id, key


def seal_envelope(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt plaintext with AES-256-GCM bound to authenticated associated data."""
    if len(key) != KEY_SIZE:
        raise TiraiError(f"Encryption key must be {KEY_SIZE} bytes")
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return ENVELOPE_MAGIC + nonce + ciphertext


def open_envelope(key: bytes, blob: bytes, aad: bytes) -> bytes:
    """Decrypt and authenticate an AES-256-GCM envelope."""
    min_len = len(ENVELOPE_MAGIC) + NONCE_SIZE + 16
    if len(blob) < min_len or not blob.startswith(ENVELOPE_MAGIC):
        raise AuditIntegrityError("Encrypted envelope header is invalid or truncated")
    nonce_start = len(ENVELOPE_MAGIC)
    nonce = blob[nonce_start : nonce_start + NONCE_SIZE]
    ciphertext = blob[nonce_start + NONCE_SIZE :]
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuditIntegrityError(
            "Encrypted envelope authentication failed (tampered data, wrong key, or AAD mismatch)"
        ) from exc
