"""Canonical JSON serialization and SHA-256 evidence hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and tamper verification."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def sha256_text(text: str) -> str:
    """Compute SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_obj(data: Any) -> str:
    """Compute SHA-256 hex digest of canonicalized JSON data."""
    return sha256_text(canonical_json(data))


def verify_digest(data: Any, expected_hex: str) -> bool:
    """Verify SHA-256 integrity of a stored evidence payload."""
    actual = sha256_text(data) if isinstance(data, str) else sha256_obj(data)
    return actual == expected_hex
