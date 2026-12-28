"""Signed offline intelligence bundle manager with integrity verification & rollback (M19).

No mandatory internet dependency. Supports Ed25519 signature verification, anti-downgrade
version checks, SHA-256 file manifests, atomic installation, status inspection, and rollback.
"""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path
from typing import Any

from tirinfra.core.config import INTEL_SEED_DIR, RuntimePaths
from tirinfra.core.db import Database
from tirinfra.core.security import (
    canonical_json_bytes,
    sha256_file,
    sign_ed25519,
    verify_ed25519,
)


def _version_tuple(version: str) -> tuple[int, ...]:
    parts: list[int] = []
    for tok in version.replace("-", ".").split("."):
        digits = "".join(ch for ch in tok if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def create_signed_bundle(
    source_dir: Path,
    output_zip: Path,
    private_key_bytes: bytes,
    package_id: str,
    version: str,
    signer: str = "Staarken InfoSec Release Key",
) -> dict[str, Any]:
    """Build a SHA-256 + Ed25519 signed offline update bundle (.zip)."""
    files_map: dict[str, str] = {}
    for item in sorted(source_dir.iterdir()):
        if item.is_file() and item.name != "manifest.json":
            files_map[item.name] = sha256_file(item)

    unsigned_manifest = {
        "package_id": package_id,
        "version": version,
        "signer": signer,
        "signature_alg": "ed25519",
        "files": files_map,
    }
    signature = sign_ed25519(private_key_bytes, canonical_json_bytes(unsigned_manifest))
    manifest = {**unsigned_manifest, "signature": signature}

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        for fname in files_map:
            zf.write(source_dir / fname, arcname=fname)
    return manifest


class IntelStore:
    """Manages local offline CVE/EOL/signature intelligence bundles with rollback."""

    def __init__(self, paths: RuntimePaths, db: Database) -> None:
        self.paths = paths
        self.db = db

    def active_bundle_dir(self) -> Path:
        packages = [p for p in self.db.list_intel_packages() if p.get("active")]
        if packages:
            candidate = Path(str(packages[0]["bundle_path"]))
            if candidate.exists():
                return candidate
        return INTEL_SEED_DIR

    def load_cves(self) -> list[dict[str, Any]]:
        path = self.active_bundle_dir() / "cves.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    def load_eol(self) -> list[dict[str, Any]]:
        path = self.active_bundle_dir() / "eol.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    def load_signatures(self) -> list[dict[str, Any]]:
        path = self.active_bundle_dir() / "signatures.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []

    def status(self) -> dict[str, Any]:
        packages = self.db.list_intel_packages()
        active_dir = self.active_bundle_dir()
        manifest_path = active_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
        return {
            "active_source": str(active_dir),
            "active_package_id": manifest.get("package_id", "tirinfra-intel-core"),
            "active_version": manifest.get("version", "seed"),
            "signature_alg": manifest.get("signature_alg", "seed-unsigned-local"),
            "cve_entries": len(self.load_cves()),
            "eol_entries": len(self.load_eol()),
            "signature_entries": len(self.load_signatures()),
            "installed_packages": packages,
        }

    def install_signed_bundle(
        self,
        bundle_zip: Path,
        trusted_public_key_hex: str,
        *,
        allow_downgrade: bool = False,
    ) -> dict[str, Any]:
        """Verify Ed25519 signature, anti-downgrade version, and SHA-256 checksums before install."""
        if not bundle_zip.exists():
            raise FileNotFoundError(f"Update bundle not found: {bundle_zip}")

        with zipfile.ZipFile(bundle_zip, "r") as zf:
            names = zf.namelist()
            if "manifest.json" not in names:
                raise ValueError("Invalid bundle: missing manifest.json")
            # Block Zip Slip path traversal entries
            for name in names:
                if name.startswith("/") or ".." in Path(name).parts:
                    raise ValueError(f"Unsafe path in update bundle: {name!r}")

            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            signature = str(manifest.get("signature", ""))
            if manifest.get("signature_alg") != "ed25519" or not signature:
                raise ValueError("Unsigned or unsupported signature algorithm in update bundle.")

            unsigned = {k: v for k, v in manifest.items() if k != "signature"}
            if not verify_ed25519(trusted_public_key_hex, canonical_json_bytes(unsigned), signature):
                raise ValueError("Bundle signature verification failed (Ed25519 mismatch).")

            package_id = str(manifest["package_id"])
            version = str(manifest["version"])

            # Anti-downgrade guard
            existing = [
                p for p in self.db.list_intel_packages() if p["package_id"] == package_id and p["active"]
            ]
            if existing and not allow_downgrade:
                if _version_tuple(version) <= _version_tuple(str(existing[0]["version"])):
                    raise ValueError(
                        f"Downgrade/replay blocked: incoming {version} <= active {existing[0]['version']}"
                    )

            dest = self.paths.intel_dir / package_id / version
            staging = self.paths.intel_dir / f".staging-{package_id}-{version}"
            if staging.exists():
                shutil.rmtree(staging)
            staging.mkdir(parents=True, exist_ok=True)
            try:
                zf.extractall(staging)
                expected_files: dict[str, str] = manifest.get("files", {})
                for fname, expected_sha in expected_files.items():
                    fpath = staging / fname
                    if not fpath.exists():
                        raise ValueError(f"Bundle missing file declared in manifest: {fname}")
                    actual_sha = sha256_file(fpath)
                    if actual_sha.lower() != expected_sha.lower():
                        raise ValueError(f"SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}")

                if dest.exists():
                    shutil.rmtree(dest)
                dest.parent.mkdir(parents=True, exist_ok=True)
                staging.rename(dest)
            except Exception:
                if staging.exists():
                    shutil.rmtree(staging)
                raise

        manifest_sha = sha256_file(dest / "manifest.json")
        self.db.register_intel_package(
            package_id=package_id,
            version=version,
            manifest_sha256=manifest_sha,
            signature_alg="ed25519",
            signer=str(manifest.get("signer", "")),
            bundle_path=str(dest),
            activate=True,
        )
        return {"package_id": package_id, "version": version, "manifest_sha256": manifest_sha, "path": str(dest)}

    def rollback(self, package_id: str, target_version: str) -> bool:
        """Roll back the active intelligence pack to a previously installed verified version."""
        return self.db.set_active_intel_version(package_id, target_version)
