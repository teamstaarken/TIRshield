"""D12 — Fail-closed SQLite/vault backup, restore, AES-256-GCM key rotation, audit checkpoint."""

import hashlib
import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from tirai.domain.exceptions import AuditIntegrityError, TiraiError
from tirai.domain.time import utc_now
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def backup_workspace(
    *,
    sqlite_db_path: Path,
    vault_dir: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Create a consistent SQLite backup + encrypted vault copy with SHA-256 manifest."""
    if not sqlite_db_path.is_file():
        raise TiraiError(f"SQLite database not found: {sqlite_db_path}")
    output_dir.mkdir(parents=True, exist_ok=True)
    db_dest = output_dir / "tirai.db"
    src_conn = sqlite3.connect(str(sqlite_db_path))
    dst_conn = sqlite3.connect(str(db_dest))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    files_manifest: list[dict[str, Any]] = [
        {"relpath": "tirai.db", "sha256": _sha256_file(db_dest), "size": db_dest.stat().st_size}
    ]

    vault_dest = output_dir / "vault"
    if vault_dir.is_dir():
        if vault_dest.exists():
            shutil.rmtree(vault_dest)
        shutil.copytree(vault_dir, vault_dest)
        for item in sorted(vault_dest.rglob("*")):
            if item.is_file():
                rel = item.relative_to(output_dir).as_posix()
                files_manifest.append(
                    {"relpath": rel, "sha256": _sha256_file(item), "size": item.stat().st_size}
                )

    manifest = {
        "schema": "tirai.backup_manifest/1.0.0",
        "created_at": utc_now().isoformat(),
        "file_count": len(files_manifest),
        "files": files_manifest,
    }
    (output_dir / "backup_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def restore_workspace(*, backup_dir: Path, target_dir: Path) -> dict[str, Any]:
    """Verify SHA-256 manifest completely BEFORE restoring database and vault files."""
    manifest_path = backup_dir / "backup_manifest.json"
    if not manifest_path.is_file():
        raise TiraiError(f"Backup manifest missing: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = list(manifest.get("files", []))
    if not files:
        raise TiraiError("Backup manifest contains no files")

    # Fail-closed integrity check prior to touching target_dir.
    for entry in files:
        rel = str(entry["relpath"])
        src = (backup_dir / rel).resolve()
        if not src.is_relative_to(backup_dir.resolve()) or not src.is_file():
            raise AuditIntegrityError(f"Backup file missing or invalid path: {rel}")
        actual = _sha256_file(src)
        if actual != entry["sha256"]:
            raise AuditIntegrityError(
                f"Backup integrity check failed for {rel}: "
                f"expected {entry['sha256']}, got {actual}"
            )

    target_dir.mkdir(parents=True, exist_ok=True)
    for entry in files:
        rel = str(entry["relpath"])
        src = backup_dir / rel
        dst = (target_dir / rel).resolve()
        if not dst.is_relative_to(target_dir.resolve()):
            raise TiraiError(f"Unsafe restore target path: {rel}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    return {
        "restored_to": str(target_dir),
        "files_verified_and_restored": len(files),
        "verified": True,
    }


def rotate_vault_key(
    *,
    uow: UnitOfWork,
    old_vault: EncryptedEvidenceVault,
    new_vault: EncryptedEvidenceVault,
    audit_logger: AuditLogger,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Re-encrypt every vault artifact under a new AES-256-GCM key and verify round-trip."""
    records = uow.list_raw_artifacts()
    rotated = 0
    for rec in records:
        plaintext = old_vault.get_bytes(rec.storage_relpath, rec.sha256)
        filename = Path(rec.storage_relpath).name.split("__")[0]
        if filename.endswith(".enc"):
            filename = f"{rec.id[:8]}.bin"
        write_res = new_vault.put_bytes(rec.execution_id, rec.artifact_type, filename, plaintext)
        # Confirm new blob decrypts to identical SHA-256 before updating DB pointer.
        verify_bytes = new_vault.get_bytes(write_res.storage_relpath, rec.sha256)
        if verify_bytes != plaintext:
            raise AuditIntegrityError(f"Key rotation verification failed for {rec.id}")
        uow.update_raw_artifact_encryption(
            artifact_id=rec.id,
            storage_relpath=write_res.storage_relpath,
            encryption_key_id=write_res.encryption_key_id,
        )
        rotated += 1

    audit_logger.record(
        actor_id=actor_id,
        action="vault.key_rotated",
        entity_type="evidence_vault",
        entity_id=new_vault.key_id,
        payload={
            "old_key_id": old_vault.key_id,
            "new_key_id": new_vault.key_id,
            "artifacts_rotated": rotated,
        },
    )
    return {
        "old_key_id": old_vault.key_id,
        "new_key_id": new_vault.key_id,
        "artifacts_rotated": rotated,
        "verified": True,
    }


def write_audit_checkpoint(
    *,
    uow: UnitOfWork,
    audit_logger: AuditLogger,
    output_path: Path,
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Verify hash chain and emit an external tamper-evident tip checkpoint JSON file."""
    ok, count, detail = audit_logger.verify_chain()
    if not ok:
        raise AuditIntegrityError(f"Cannot checkpoint broken audit chain: {detail}")
    tip_hash = uow.get_latest_audit_hash()
    body = {
        "schema": "tirai.audit_checkpoint/1.0.0",
        "event_count": count,
        "tip_hash": tip_hash,
        "checkpointed_at": utc_now().isoformat(),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["checkpoint_sha256"] = hashlib.sha256(canonical).hexdigest()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(body, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    audit_logger.record(
        actor_id=actor_id,
        action="audit.checkpoint_created",
        entity_type="audit_chain",
        entity_id=tip_hash[:16],
        payload={
            "event_count": count,
            "tip_hash": tip_hash,
            "checkpoint_sha256": body["checkpoint_sha256"],
            "output_path": str(output_path),
        },
    )
    return body
