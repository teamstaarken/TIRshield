"""Offline cryptographic report signing and verification (HMAC-SHA256, zero external dependencies).

When TIRSHIELD_SIGNING_KEY is configured, every generated report bundle carries a verifiable
HMAC-SHA256 signature proving both integrity and signer key possession. When unset, reports
are honestly marked 'unsigned' with instructions to enable signing.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Any


def sign_digest(provenance_sha256: str, signing_key: str | None = None) -> dict[str, Any]:
    """Return signature metadata dictionary for a bundle's canonical provenance SHA-256."""
    key = signing_key if signing_key is not None else os.environ.get("TIRSHIELD_SIGNING_KEY", "")
    if not key:
        return {
            "signed": False,
            "algorithm": "none",
            "key_id": "",
            "signature_hex": "",
            "note": "Unsigned (set TIRSHIELD_SIGNING_KEY to enable offline HMAC-SHA256 report signing).",
        }
    key_bytes = key.encode("utf-8")
    sig = hmac.new(key_bytes, provenance_sha256.encode("utf-8"), hashlib.sha256).hexdigest()
    key_id = hashlib.sha256(key_bytes).hexdigest()[:12]
    return {
        "signed": True,
        "algorithm": "HMAC-SHA256",
        "key_id": f"hmac-{key_id}",
        "signature_hex": sig,
        "note": "Signed offline using HMAC-SHA256 over provenance_sha256.",
    }


def verify_signature(bundle: dict[str, Any], signing_key: str) -> bool:
    """Verify a signed bundle's HMAC-SHA256 signature using constant-time comparison."""
    sig_info = bundle.get("signature")
    prov = str(bundle.get("provenance_sha256") or "")
    if not isinstance(sig_info, dict) or not sig_info.get("signed") or not prov:
        return False
    expected = hmac.new(signing_key.encode("utf-8"), prov.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(sig_info.get("signature_hex") or ""))
