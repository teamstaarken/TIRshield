"""Immutable evidence vault port protocols."""

from dataclasses import dataclass
from typing import Protocol

from tirai.domain.enums import ArtifactType


@dataclass(frozen=True)
class ArtifactWriteResult:
    storage_relpath: str
    sha256: str
    size_bytes: int
    encryption_key_id: str


class EvidenceStore(Protocol):
    """Encrypted, content-addressed immutable evidence storage."""

    def put_bytes(
        self,
        execution_id: str,
        artifact_type: ArtifactType,
        filename: str,
        data: bytes,
    ) -> ArtifactWriteResult: ...

    def get_bytes(self, storage_relpath: str, expected_sha256: str) -> bytes: ...
