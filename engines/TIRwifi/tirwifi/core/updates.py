"""Ed25519 Signed Application Update & Release Artifact Verifier."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .models import utc_now_iso


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _ver_tuple(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", ver or "")
    return tuple(int(n) for n in nums[:4]) or (0, 0, 0)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ReleaseUpdateVerifier:
    """Signs, verifies, and checks TIRwifi software update artifacts with Ed25519 + SHA-256."""

    @staticmethod
    def sign_release_manifest(
        artifact_path: Path,
        *,
        version: str,
        private_key_pem: bytes,
        release_notes: str = "",
        channel: str = "stable",
        manifest_out: Path | None = None,
    ) -> Path:
        art = Path(artifact_path)
        if not art.exists():
            raise FileNotFoundError(f"Release artifact not found: {art}")
        priv = serialization.load_pem_private_key(private_key_pem, password=None)
        if not isinstance(priv, ed25519.Ed25519PrivateKey):
            raise TypeError("Private key must be an Ed25519 key.")
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        payload = {
            "product": "TIRwifi",
            "version": version,
            "channel": channel,
            "artifact_filename": art.name,
            "artifact_size_bytes": art.stat().st_size,
            "artifact_sha256": _sha256_file(art),
            "release_notes": release_notes,
            "published_at": utc_now_iso(),
        }
        canonical = _canonical_json(payload)
        sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
        manifest = {
            **payload,
            "signature": {
                "algorithm": "Ed25519",
                "payload_sha256": hashlib.sha256(canonical).hexdigest(),
                "public_key_pem": pub_pem,
                "signature_b64": sig_b64,
            },
        }
        out = Path(manifest_out or art.with_suffix(art.suffix + ".sig.json"))
        out.write_bytes(json.dumps(manifest, indent=2).encode("utf-8"))
        return out

    @staticmethod
    def verify_release_artifact(
        manifest_path: Path,
        artifact_path: Path,
        *,
        trusted_public_key_pem: str | None = None,
        min_version: str | None = None,
    ) -> tuple[bool, str]:
        m_path = Path(manifest_path)
        a_path = Path(artifact_path)
        if not m_path.exists():
            return False, f"Release manifest not found: {m_path}"
        if not a_path.exists():
            return False, f"Release artifact not found: {a_path}"

        raw = json.loads(m_path.read_text(encoding="utf-8"))
        sig_block = raw.get("signature")
        if not isinstance(sig_block, dict):
            return False, "Missing Ed25519 signature block in release manifest."

        payload = {k: v for k, v in raw.items() if k != "signature"}
        canonical = _canonical_json(payload)
        if hashlib.sha256(canonical).hexdigest() != sig_block.get("payload_sha256"):
            return False, "Release manifest payload SHA-256 mismatch."

        pub_pem = trusted_public_key_pem or str(sig_block.get("public_key_pem", ""))
        try:
            pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                return False, "Release public key is not Ed25519."
            pub.verify(base64.b64decode(str(sig_block.get("signature_b64", ""))), canonical)
        except (InvalidSignature, Exception) as exc:
            return False, f"Invalid Ed25519 release signature: {exc}"

        if min_version and _ver_tuple(str(payload.get("version", ""))) < _ver_tuple(min_version):
            return False, f"Anti-rollback check failed: release version {payload.get('version')} < minimum {min_version}."

        actual_sha = _sha256_file(a_path)
        expected_sha = str(payload.get("artifact_sha256", ""))
        if actual_sha != expected_sha:
            return False, f"Artifact SHA-256 mismatch (expected {expected_sha}, got {actual_sha})."

        return True, f"Verified signed release TIRwifi v{payload.get('version')} ({a_path.name})."

    @staticmethod
    def check_updates_online(
        feed_url: str,
        *,
        current_version: str,
        trusted_public_key_pem: str | None = None,
        timeout: float = 8.0,
        transport: httpx.BaseTransport | None = None,
    ) -> dict[str, Any]:
        """Query an HTTPS release metadata feed and validate optional Ed25519 feed signature."""
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.get(feed_url)
            resp.raise_for_status()
            feed = resp.json()

        sig_valid: bool | None = None
        sig_msg = "Unsigned feed"
        if isinstance(feed.get("signature"), dict):
            payload = {k: v for k, v in feed.items() if k != "signature"}
            canonical = _canonical_json(payload)
            sig_block = feed["signature"]
            pub_pem = trusted_public_key_pem or str(sig_block.get("public_key_pem", ""))
            try:
                pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
                assert isinstance(pub, ed25519.Ed25519PublicKey)
                pub.verify(base64.b64decode(str(sig_block.get("signature_b64", ""))), canonical)
                sig_valid = hashlib.sha256(canonical).hexdigest() == sig_block.get("payload_sha256")
                sig_msg = "Verified Ed25519 feed signature" if sig_valid else "Feed payload SHA-256 mismatch"
            except Exception as exc:
                sig_valid = False
                sig_msg = f"Invalid feed signature: {exc}"
        elif trusted_public_key_pem is not None:
            sig_valid = False
            sig_msg = "Missing mandatory Ed25519 feed signature."

        latest = str(feed.get("version") or feed.get("latest_version") or current_version)
        available = _ver_tuple(latest) > _ver_tuple(current_version)
        return {
            "current_version": current_version,
            "latest_version": latest,
            "update_available": available,
            "signature_valid": sig_valid,
            "signature_message": sig_msg,
            "manifest": feed,
        }
