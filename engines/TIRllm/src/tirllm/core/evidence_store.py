"""Disk-backed tamper-evident EvidenceStore with SHA-256 sidecar verification."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tirllm.core.hashing import canonical_json, sha256_text
from tirllm.core.models import EvidenceRecord


class EvidenceStore:
    """Persists sanitized evidence artifacts to disk alongside SHA-256 integrity manifests."""

    def __init__(self, base_dir: str | Path = "evidence_store") -> None:
        self.base_dir = Path(base_dir)

    def _run_dir(self, run_id: str) -> Path:
        path = self.base_dir / run_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def write(self, record: EvidenceRecord) -> Path:
        run_dir = self._run_dir(record.run_id)
        artifact_path = run_dir / f"{record.evidence_id}.json"
        serialized = canonical_json(record.model_dump(mode="json"))
        artifact_path.write_text(serialized, encoding="utf-8")
        digest = sha256_text(serialized)
        sidecar = run_dir / f"{record.evidence_id}.sha256"
        sidecar.write_text(f"{digest}  {artifact_path.name}\n", encoding="utf-8")
        return artifact_path

    def verify_run(self, run_id: str) -> dict[str, Any]:
        run_dir = self.base_dir / run_id
        if not run_dir.exists():
            return {"run_id": run_id, "checked": 0, "valid": True, "mismatches": [], "missing_dir": True}
        checked = 0
        mismatches: list[str] = []
        for artifact in sorted(run_dir.glob("*.json")):
            checked += 1
            sidecar = artifact.with_suffix(".sha256")
            if not sidecar.exists():
                mismatches.append(artifact.name)
                continue
            expected = sidecar.read_text(encoding="utf-8").strip().split()[0]
            actual = sha256_text(artifact.read_text(encoding="utf-8"))
            if actual != expected:
                mismatches.append(artifact.name)
        return {
            "run_id": run_id,
            "checked": checked,
            "valid": len(mismatches) == 0,
            "mismatches": mismatches,
            "missing_dir": False,
        }

    def read(self, run_id: str, evidence_id: str) -> dict[str, Any] | None:
        artifact = self.base_dir / run_id / f"{evidence_id}.json"
        if not artifact.exists():
            return None
        return json.loads(artifact.read_text(encoding="utf-8"))
