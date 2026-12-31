"""Application service archiving and verifying immutable encrypted evidence."""

from tirai.domain.enums import ArtifactType
from tirai.domain.exceptions import AuditIntegrityError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import RawArtifactRecord, UnitOfWork
from tirai.ports.security import AuditLogger
from tirai.ports.storage import EvidenceStore


class EvidenceService:
    """Coordinates encrypted vault writes, DB manifests, and audited integrity checks."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        store: EvidenceStore,
        audit_logger: AuditLogger,
    ) -> None:
        self._uow = uow
        self._store = store
        self._audit = audit_logger

    def archive_bytes(
        self,
        *,
        actor_id: str | None,
        execution_id: str,
        artifact_type: ArtifactType,
        filename: str,
        data: bytes,
        is_redacted: bool = False,
    ) -> RawArtifactRecord:
        write_res = self._store.put_bytes(execution_id, artifact_type, filename, data)
        artifact_id = new_id()
        captured_at = utc_now()
        self._uow.save_raw_artifact(
            artifact_id=artifact_id,
            execution_id=execution_id,
            artifact_type=artifact_type,
            storage_relpath=write_res.storage_relpath,
            sha256=write_res.sha256,
            size_bytes=write_res.size_bytes,
            encryption_key_id=write_res.encryption_key_id,
            is_redacted=is_redacted,
            captured_at=captured_at,
        )
        self._audit.record(
            actor_id=actor_id,
            action="evidence.archived",
            entity_type="raw_artifact",
            entity_id=artifact_id,
            payload={
                "execution_id": execution_id,
                "artifact_type": str(artifact_type),
                "sha256": write_res.sha256,
                "size_bytes": write_res.size_bytes,
                "is_redacted": is_redacted,
            },
        )
        return RawArtifactRecord(
            id=artifact_id,
            execution_id=execution_id,
            artifact_type=artifact_type,
            storage_relpath=write_res.storage_relpath,
            sha256=write_res.sha256,
            size_bytes=write_res.size_bytes,
            encryption_key_id=write_res.encryption_key_id,
            is_redacted=is_redacted,
            captured_at=captured_at,
        )

    def retrieve_verified_bytes(self, *, actor_id: str | None, artifact_id: str) -> bytes:
        record = self._uow.get_raw_artifact(artifact_id)
        try:
            data = self._store.get_bytes(record.storage_relpath, record.sha256)
        except AuditIntegrityError as exc:
            self._audit.record(
                actor_id=actor_id,
                action="evidence.integrity_failure",
                entity_type="raw_artifact",
                entity_id=artifact_id,
                payload={"reason": str(exc), "expected_sha256": record.sha256},
            )
            raise
        self._audit.record(
            actor_id=actor_id,
            action="evidence.read",
            entity_type="raw_artifact",
            entity_id=artifact_id,
            payload={
                "execution_id": record.execution_id,
                "artifact_type": str(record.artifact_type),
                "sha256": record.sha256,
            },
        )
        return data

    def verify_all(
        self, *, actor_id: str | None = None, execution_id: str | None = None
    ) -> tuple[bool, int, list[str]]:
        records = self._uow.list_raw_artifacts(execution_id=execution_id)
        errors: list[str] = []
        for record in records:
            try:
                self._store.get_bytes(record.storage_relpath, record.sha256)
            except Exception as exc:
                errors.append(f"{record.id}: {exc}")
                self._audit.record(
                    actor_id=actor_id,
                    action="evidence.integrity_failure",
                    entity_type="raw_artifact",
                    entity_id=record.id,
                    payload={"reason": str(exc)},
                )
        return len(errors) == 0, len(records), errors
