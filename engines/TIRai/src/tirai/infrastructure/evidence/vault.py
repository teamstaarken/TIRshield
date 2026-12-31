"""AES-256-GCM encrypted, immutable, SHA-256 verified Evidence Vault."""

import hashlib
from pathlib import Path

from tirai.domain.enums import ArtifactType
from tirai.domain.exceptions import AuditIntegrityError, NotFoundError, TiraiError
from tirai.infrastructure.security.crypto import open_envelope, seal_envelope
from tirai.ports.storage import ArtifactWriteResult


def _safe_segment(value: str) -> str:
    if not value or "/" in value or "\\" in value or ".." in value:
        raise TiraiError(f"Unsafe vault path segment: {value!r}")
    return value


class EncryptedEvidenceVault:
    """Stores raw engine artifacts encrypted at rest with strict AAD binding and SHA-256 checks."""

    def __init__(self, vault_root: Path, key_id: str, key: bytes) -> None:
        self._root = vault_root.resolve()
        self._key_id = _safe_segment(key_id)
        self._key = key
        self._root.mkdir(parents=True, exist_ok=True)

    @property
    def key_id(self) -> str:
        return self._key_id

    def _resolve_safe_path(self, relpath: str) -> Path:
        candidate = (self._root / relpath).resolve()
        if not candidate.is_relative_to(self._root):
            raise TiraiError(f"Blocked path traversal attempt in evidence vault: {relpath!r}")
        return candidate

    def _build_aad(self, *, key_id: str, execution_id: str, sha256: str) -> bytes:
        return f"tirai-evidence|{key_id}|{execution_id}|{sha256}".encode()

    def put_bytes(
        self,
        execution_id: str,
        artifact_type: ArtifactType,
        filename: str,
        data: bytes,
    ) -> ArtifactWriteResult:
        safe_exec_id = _safe_segment(execution_id)
        safe_filename = _safe_segment(filename)
        safe_type = _safe_segment(str(artifact_type))
        digest = hashlib.sha256(data).hexdigest()
        tag = hashlib.sha256(f"{safe_type}:{safe_filename}".encode()).hexdigest()[:8]
        relpath = f"{self._key_id}/{safe_exec_id}/{tag}__{digest}.enc"
        dest = self._resolve_safe_path(relpath)
        dest.parent.mkdir(parents=True, exist_ok=True)

        if dest.exists():
            # Enforce immutability: confirm existing object decrypts to the identical digest.
            existing_plain = self.get_bytes(relpath, digest)
            if existing_plain != data:
                raise AuditIntegrityError(f"Immutable vault collision detected for {relpath}")
            return ArtifactWriteResult(
                storage_relpath=relpath,
                sha256=digest,
                size_bytes=len(data),
                encryption_key_id=self._key_id,
            )

        aad = self._build_aad(key_id=self._key_id, execution_id=safe_exec_id, sha256=digest)
        sealed = seal_envelope(self._key, data, aad)
        tmp = dest.with_suffix(".tmp")
        tmp.write_bytes(sealed)
        tmp.replace(dest)
        return ArtifactWriteResult(
            storage_relpath=relpath,
            sha256=digest,
            size_bytes=len(data),
            encryption_key_id=self._key_id,
        )

    def get_bytes(self, storage_relpath: str, expected_sha256: str) -> bytes:
        path = self._resolve_safe_path(storage_relpath)
        if not path.exists():
            raise NotFoundError(f"Evidence artifact missing from vault: {storage_relpath}")
        parts = Path(storage_relpath).parts
        if len(parts) != 3:
            raise AuditIntegrityError(f"Malformed evidence storage path: {storage_relpath!r}")
        key_id, execution_id, filename = parts
        if not filename.endswith(".enc"):
            raise AuditIntegrityError(f"Unexpected evidence file extension: {filename!r}")
        path_sha = filename.removesuffix(".enc").rsplit("__", 1)[-1]
        if path_sha != expected_sha256:
            raise AuditIntegrityError(
                f"Evidence digest mismatch between path ({path_sha}) and DB ({expected_sha256})"
            )
        aad = self._build_aad(key_id=key_id, execution_id=execution_id, sha256=expected_sha256)
        plaintext = open_envelope(self._key, path.read_bytes(), aad)
        recomputed = hashlib.sha256(plaintext).hexdigest()
        if recomputed != expected_sha256:
            raise AuditIntegrityError(
                f"Decrypted evidence SHA-256 mismatch: expected {expected_sha256}, got {recomputed}"
            )
        return plaintext
