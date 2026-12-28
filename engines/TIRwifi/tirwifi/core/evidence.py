"""Signed Evidence Manifest (Ed25519) & Chain-of-Custody Evidence Engine."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .models import EvidenceItem, Finding, SignedEvidenceManifest, utc_now_iso
from .secrets import restrict_file_permissions

_DEFAULT_KEY_DIR = Path.home() / ".tirwifi" / "keys"


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


class EvidenceManifestSigner:
    """Signs and verifies engagement evidence & finding integrity using Ed25519."""

    def __init__(self, key_dir: Path | None = None) -> None:
        self.key_dir = Path(key_dir or os.environ.get("TIRWIFI_KEY_DIR") or _DEFAULT_KEY_DIR)
        self.key_dir.mkdir(parents=True, exist_ok=True)
        self._priv_path = self.key_dir / "manifest_ed25519.pem"
        self._pub_path = self.key_dir / "manifest_ed25519.pub.pem"

    def _get_or_create_keypair(self) -> tuple[ed25519.Ed25519PrivateKey, str]:
        if self._priv_path.exists():
            priv = serialization.load_pem_private_key(self._priv_path.read_bytes(), password=None)
            assert isinstance(priv, ed25519.Ed25519PrivateKey)
        else:
            priv = ed25519.Ed25519PrivateKey.generate()
            priv_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            self._priv_path.write_bytes(priv_pem)
            restrict_file_permissions(self._priv_path)

        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        self._pub_path.write_text(pub_pem, encoding="utf-8")
        return priv, pub_pem

    def create_signed_manifest(
        self,
        *,
        engagement_id: str,
        signer: str,
        evidence_items: list[EvidenceItem],
        findings: list[Finding],
    ) -> SignedEvidenceManifest:
        priv, pub_pem = self._get_or_create_keypair()
        ev_hashes = {ev.evidence_id: ev.sha256_hash for ev in sorted(evidence_items, key=lambda e: e.evidence_id)}
        findings_digest = hashlib.sha256(
            _canonical_json(
                [
                    {
                        "finding_id": f.finding_id,
                        "fingerprint": f.fingerprint,
                        "severity": f.severity.value,
                        "validation_status": f.validation_status.value,
                        "evidence": f.evidence,
                    }
                    for f in sorted(findings, key=lambda x: x.finding_id)
                ]
            )
        ).hexdigest()

        payload = {
            "engagement_id": engagement_id,
            "signer": signer,
            "evidence_hashes": ev_hashes,
            "findings_digest": findings_digest,
        }
        canonical = _canonical_json(payload)
        sig = priv.sign(canonical)
        return SignedEvidenceManifest(
            manifest_id=f"MAN-{uuid.uuid4().hex[:10].upper()}",
            engagement_id=engagement_id,
            signer=signer,
            public_key_pem=pub_pem,
            evidence_hashes=ev_hashes,
            findings_digest=findings_digest,
            canonical_payload_sha256=hashlib.sha256(canonical).hexdigest(),
            signature_b64=base64.b64encode(sig).decode("ascii"),
            created_at=utc_now_iso(),
        )

    @staticmethod
    def verify_manifest(
        manifest: SignedEvidenceManifest,
        *,
        evidence_items: list[EvidenceItem] | None = None,
        findings: list[Finding] | None = None,
    ) -> tuple[bool, str]:
        """Verify Ed25519 signature AND optionally verify live DB evidence & findings haven't drifted."""
        payload = {
            "engagement_id": manifest.engagement_id,
            "signer": manifest.signer,
            "evidence_hashes": manifest.evidence_hashes,
            "findings_digest": manifest.findings_digest,
        }
        canonical = _canonical_json(payload)
        if hashlib.sha256(canonical).hexdigest() != manifest.canonical_payload_sha256:
            return False, "Canonical payload SHA-256 mismatch."
        try:
            pub = serialization.load_pem_public_key(manifest.public_key_pem.encode("ascii"))
            assert isinstance(pub, ed25519.Ed25519PublicKey)
            pub.verify(base64.b64decode(manifest.signature_b64), canonical)
        except (InvalidSignature, Exception) as exc:
            return False, f"Ed25519 signature verification failed: {exc}"

        if evidence_items is not None:
            cur_ev = {ev.evidence_id: ev.sha256_hash for ev in evidence_items}
            if cur_ev != manifest.evidence_hashes:
                return False, "Evidence hash inventory changed since manifest was signed."

        if findings is not None:
            cur_digest = hashlib.sha256(
                _canonical_json(
                    [
                        {
                            "finding_id": f.finding_id,
                            "fingerprint": f.fingerprint,
                            "severity": f.severity.value,
                            "validation_status": f.validation_status.value,
                            "evidence": f.evidence,
                        }
                        for f in sorted(findings, key=lambda x: x.finding_id)
                    ]
                )
            ).hexdigest()
            if cur_digest != manifest.findings_digest:
                return False, "Findings digest changed since manifest was signed."

        return True, "Signed evidence manifest verified intact."
