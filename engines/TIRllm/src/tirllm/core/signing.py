"""Ed25519 signing/verification for approved test packs (Pack C) and client evidence ZIP bundles (M37)."""

from __future__ import annotations

import base64
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from tirllm.core.hashing import canonical_json, sha256_text
from tirllm.core.models import ReportBundle


def generate_ed25519_keypair(out_dir: str | Path, *, prefix: str = "tirllm_pack") -> tuple[Path, Path]:
    """Generate an Ed25519 PEM keypair outside SQLite."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path = target / f"{prefix}_private.pem"
    pub_path = target / f"{prefix}_public.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path


def sign_payload(data: dict[str, Any], private_key_path: str | Path) -> str:
    """Return base64 Ed25519 signature over canonical JSON of data (excluding 'signature')."""
    payload = {k: v for k, v in data.items() if k != "signature"}
    priv = serialization.load_pem_private_key(Path(private_key_path).read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Private key must be Ed25519.")
    sig = priv.sign(canonical_json(payload).encode("utf-8"))
    return base64.b64encode(sig).decode("ascii")


def verify_payload_signature(data: dict[str, Any], signature_b64: str, public_key_path: str | Path) -> bool:
    """Verify base64 Ed25519 signature over canonical JSON of data (excluding 'signature')."""
    payload = {k: v for k, v in data.items() if k != "signature"}
    pub = serialization.load_pem_public_key(Path(public_key_path).read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Public key must be Ed25519.")
    try:
        pub.verify(base64.b64decode(signature_b64.encode("ascii")), canonical_json(payload).encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def build_evidence_package_zip(
    bundle: ReportBundle,
    output_zip: str | Path,
    *,
    private_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Assemble a client-ready sanitized evidence ZIP package with SHA-256 manifest and optional Ed25519 signature (M37)."""
    out = Path(output_zip)
    out.parent.mkdir(parents=True, exist_ok=True)
    files: dict[str, str] = {
        "report.json": bundle.model_dump_json(indent=2),
        "poc_summary.json": json.dumps(
            [
                {
                    "finding_id": f.finding_id,
                    "test_id": f.test_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "component": f.affected_component.value,
                    "reproduction_steps": f.reproduction_steps,
                    "sanitized_request": f.sanitized_request,
                    "sanitized_response": f.sanitized_response,
                    "remediation": f.remediation,
                    "evidence_hash": f.evidence_hash,
                }
                for f in bundle.findings
            ],
            indent=2,
        ),
        "evidence_records.json": json.dumps([e.model_dump(mode="json") for e in bundle.evidence], indent=2),
        "remediation_roadmap.json": json.dumps(bundle.remediation_roadmap, indent=2),
        "architecture_map.json": json.dumps(bundle.architecture_map, indent=2),
        "ai_bom.json": json.dumps(bundle.ai_bom, indent=2),
    }
    hashes = {name: sha256_text(content) for name, content in sorted(files.items())}
    manifest: dict[str, Any] = {
        "package_format": "TIRllm-Evidence-Package",
        "version": "1.0",
        "generated_at": datetime.now(UTC).isoformat(),
        "engagement_id": bundle.engagement.engagement_id,
        "run_id": bundle.run.run_id,
        "sha256_manifest": hashes,
    }
    if private_key_path:
        manifest["signature_alg"] = "Ed25519"
        manifest["signature"] = sign_payload(manifest, private_key_path)

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
    return {"zip_path": str(out), "files": len(files) + 1, "signed": bool(private_key_path), "manifest": manifest}


def verify_evidence_package_zip(zip_path: str | Path, *, public_key_path: str | Path | None = None) -> dict[str, Any]:
    """Verify SHA-256 digests (and optional Ed25519 signature) of a client evidence ZIP package."""
    mismatches: list[str] = []
    with zipfile.ZipFile(Path(zip_path), "r") as zf:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        for name, expected in manifest.get("sha256_manifest", {}).items():
            if name not in zf.namelist():
                mismatches.append(f"missing:{name}")
                continue
            actual = sha256_text(zf.read(name).decode("utf-8"))
            if actual != expected:
                mismatches.append(name)
        sig_valid: bool | None = None
        if public_key_path:
            sig = manifest.get("signature")
            sig_valid = bool(sig) and verify_payload_signature(manifest, str(sig), public_key_path)
    return {
        "valid": len(mismatches) == 0 and (sig_valid is not False),
        "mismatches": mismatches,
        "signature_valid": sig_valid,
    }
