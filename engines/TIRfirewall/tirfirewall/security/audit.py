"""Tamper-evident SHA-256 hash-chained & Ed25519 asymmetrically signed audit logger (M24 / Sec 4.2).

Defends against truncation AND full-database rewrite + chain recomputation via
Ed25519 asymmetric checkpoint signatures:
- Private signing key stored protected (`0o600` POSIX) or via `TIRFIREWALL_AUDIT_PRIVKEY_PATH`.
- External verifiers need ONLY the public key (`audit_ed25519.pub`), never a shared secret!
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    actor: str,
    action: str,
    target: str,
    details_json: str,
) -> str:
    payload = f"{prev_hash}|{timestamp}|{actor}|{action}|{target}|{details_json}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def generate_ed25519_keypair(priv_path: Path, pub_path: Path | None = None) -> tuple[Path, Path]:
    """Generate an Ed25519 signing keypair for audit checkpoints and intel bundles."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_path.write_bytes(priv_bytes)
    if os.name == "posix":
        os.chmod(priv_path, 0o600)
    pub_out = pub_path or priv_path.with_suffix(".pub")
    pub_out.write_bytes(pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return priv_path, pub_out


def _load_or_create_ed25519(key_path: Path | None = None) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    env_path = os.environ.get("TIRFIREWALL_AUDIT_PRIVKEY_PATH")
    target = Path(env_path) if env_path else key_path
    if target is not None:
        if target.exists():
            loaded = serialization.load_pem_private_key(target.read_bytes(), password=None)
            assert isinstance(loaded, Ed25519PrivateKey)
            return loaded, loaded.public_key()
        generate_ed25519_keypair(target, target.with_suffix(".pub"))
        loaded = serialization.load_pem_private_key(target.read_bytes(), password=None)
        assert isinstance(loaded, Ed25519PrivateKey)
        return loaded, loaded.public_key()
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


class AuditLogger:
    """Append-only hash-chained audit trail with Ed25519 asymmetrically signed checkpoints."""

    def __init__(self, conn: sqlite3.Connection, signing_key_path: Path | None = None) -> None:
        self.conn = conn
        self._priv_key, self._pub_key = _load_or_create_ed25519(signing_key_path)

    def public_key_pem(self) -> bytes:
        return self._pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def log(
        self,
        action: str,
        actor: str = "system",
        target: str = "",
        engagement_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> str:
        ts = datetime.now(UTC).isoformat()
        details_json = json.dumps(details or {}, sort_keys=True, default=str)
        row = self.conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = row[0] if row else GENESIS_HASH
        entry_hash = _compute_entry_hash(prev_hash, ts, actor, action, target, details_json)
        self.conn.execute(
            """
            INSERT INTO audit_log (timestamp, actor, action, target, engagement_id, details_json, prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, actor, action, target, engagement_id, details_json, prev_hash, entry_hash),
        )
        self.conn.commit()
        return entry_hash

    def verify_chain(self) -> tuple[bool, int, str | None]:
        """Verify SHA-256 chain continuity AND Ed25519 signed checkpoints."""
        rows = self.conn.execute(
            "SELECT seq, timestamp, actor, action, target, details_json, prev_hash, entry_hash "
            "FROM audit_log ORDER BY seq ASC"
        ).fetchall()
        expected_prev = GENESIS_HASH
        hash_by_seq: dict[int, str] = {}
        for seq, ts, actor, action, target, details_json, prev_hash, entry_hash in rows:
            if prev_hash != expected_prev:
                return False, len(rows), f"Chain break at seq={seq}: prev_hash mismatch"
            computed = _compute_entry_hash(prev_hash, ts, actor, action, target, details_json)
            if computed != entry_hash:
                return False, len(rows), f"Tampered payload at seq={seq}: entry_hash mismatch"
            hash_by_seq[seq] = entry_hash
            expected_prev = entry_hash

        checkpoints = self.conn.execute(
            "SELECT checkpoint_id, last_seq, last_entry_hash, signature_hmac FROM audit_checkpoints"
        ).fetchall()
        for cp_id, last_seq, last_hash, sig_b64 in checkpoints:
            msg = f"{cp_id}|{last_seq}|{last_hash}".encode()
            try:
                self._pub_key.verify(base64.b64decode(sig_b64), msg)
            except (InvalidSignature, ValueError):
                return False, len(rows), f"Ed25519 checkpoint signature invalid for {cp_id}"
            if last_seq not in hash_by_seq or hash_by_seq[last_seq] != last_hash:
                return False, len(rows), f"Chain diverged/truncated from signed checkpoint {cp_id} at seq={last_seq}"

        return True, len(rows), None

    def create_signed_checkpoint(self, export_path: Path | None = None) -> dict[str, Any]:
        """Create an Ed25519 signed checkpoint and optionally export off-host."""
        row = self.conn.execute(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        last_seq = int(row[0]) if row else 0
        last_hash = str(row[1]) if row else GENESIS_HASH
        cp_id = f"CHK-{uuid.uuid4().hex[:10].upper()}"
        ts = datetime.now(UTC).isoformat()
        msg = f"{cp_id}|{last_seq}|{last_hash}".encode()
        sig_b64 = base64.b64encode(self._priv_key.sign(msg)).decode("ascii")
        exp_str = str(export_path) if export_path else None
        self.conn.execute(
            """
            INSERT INTO audit_checkpoints (checkpoint_id, last_seq, last_entry_hash, signature_hmac, created_at, exported_path)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (cp_id, last_seq, last_hash, sig_b64, ts, exp_str),
        )
        self.conn.commit()
        record = {
            "algorithm": "Ed25519",
            "checkpoint_id": cp_id,
            "last_seq": last_seq,
            "last_entry_hash": last_hash,
            "signature_b64": sig_b64,
            "created_at": ts,
        }
        if export_path is not None:
            export_path.parent.mkdir(parents=True, exist_ok=True)
            export_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
        return record

    def verify_external_checkpoint(self, checkpoint_path: Path, public_key_path: Path | None = None) -> tuple[bool, str]:
        """Verify database audit chain against an off-host checkpoint using only the public key."""
        rec = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        cp_id, last_seq, last_hash = rec["checkpoint_id"], int(rec["last_seq"]), rec["last_entry_hash"]
        sig_b64 = rec["signature_b64"]
        pub = self._pub_key
        if public_key_path is not None:
            loaded_pub = serialization.load_pem_public_key(public_key_path.read_bytes())
            assert isinstance(loaded_pub, Ed25519PublicKey)
            pub = loaded_pub
        try:
            pub.verify(base64.b64decode(sig_b64), f"{cp_id}|{last_seq}|{last_hash}".encode())
        except (InvalidSignature, ValueError):
            return False, f"External Ed25519 checkpoint signature INVALID for {cp_id}"
        if last_seq == 0:
            return True, f"External checkpoint {cp_id} valid (empty log)."
        row = self.conn.execute("SELECT entry_hash FROM audit_log WHERE seq = ?", (last_seq,)).fetchone()
        if not row or row[0] != last_hash:
            return False, f"Audit log truncated or rewritten relative to checkpoint {cp_id} at seq={last_seq}"
        return True, f"External Ed25519 checkpoint {cp_id} verified intact at seq={last_seq}."
