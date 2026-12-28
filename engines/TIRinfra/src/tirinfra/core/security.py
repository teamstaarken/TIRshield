"""Self-security helpers: path containment, safe XML, hashing, and Ed25519/HMAC verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from defusedxml import ElementTree as DefusedET

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def validate_identifier(value: str, label: str = "identifier") -> str:
    """Ensure engagement/asset/bundle IDs are safe for filesystem & API paths."""
    if not _SAFE_ID_RE.match(value):
        raise ValueError(f"Invalid {label}: {value!r}. Allowed: [A-Za-z0-9._-], max 64 chars.")
    return value


def safe_resolve_child(base_dir: Path, relative_path: str | Path) -> Path:
    """Resolve a path strictly inside `base_dir`, preventing path traversal."""
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / relative_path).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise ValueError(f"Path traversal blocked: {relative_path!r} escapes {base_resolved}") from exc
    return candidate


def parse_xml_safely(source: Path | bytes | str) -> Element:
    """Parse XML with defusedxml to block XXE, DTD expansion, and Billion Laughs."""
    if isinstance(source, Path):
        data = source.read_bytes()
    elif isinstance(source, str):
        data = source.encode("utf-8")
    else:
        data = source
    return DefusedET.fromstring(data)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Return raw (private_key_bytes, public_key_bytes) for offline update signing."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    return priv.private_bytes_raw(), pub.public_bytes_raw()


def sign_ed25519(private_key_bytes: bytes, message: bytes) -> str:
    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(message).hex()


def verify_ed25519(public_key_hex: str, message: bytes, signature_hex: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def sign_hmac_sha256(secret: bytes, message: bytes) -> str:
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_hmac_sha256(secret: bytes, message: bytes, signature_hex: str) -> bool:
    expected = sign_hmac_sha256(secret, message)
    return hmac.compare_digest(expected, signature_hex.lower())
