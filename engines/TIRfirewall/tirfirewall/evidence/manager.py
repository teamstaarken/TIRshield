"""First-class evidence store with SHA-256 integrity verification and secret redaction."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Any

from tirfirewall.core.exceptions import EvidenceIntegrityError
from tirfirewall.database.repository import TIRRepository
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.redaction import redact_secrets
from tirfirewall.security.safe_io import resolve_confined_path, sanitize_filename, sha256_bytes, sha256_text


class EvidenceManager:
    """Stores, hashes, redacts, links, and verifies assessment evidence artifacts."""

    def __init__(self, evidence_dir: Path, repo: TIRRepository, audit: AuditLogger) -> None:
        self.evidence_dir = evidence_dir
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.repo = repo
        self.audit = audit

    def add_text_evidence(
        self,
        engagement_id: str,
        title: str,
        evidence_type: str,
        source: str,
        content: str,
        asset_id: str | None = None,
        finding_fingerprint: str | None = None,
        collected_by: str = "system",
    ) -> dict[str, Any]:
        redacted = redact_secrets(content).redacted_text
        raw_bytes = redacted.encode("utf-8")
        digest = sha256_bytes(raw_bytes)
        ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        safe_eng = sanitize_filename(engagement_id, "eng")
        subdir = resolve_confined_path(self.evidence_dir, safe_eng)
        subdir.mkdir(parents=True, exist_ok=True)
        dest = resolve_confined_path(subdir, f"{ev_id}.txt")
        dest.write_bytes(raw_bytes)
        if os.name == "posix":
            os.chmod(dest, 0o600)
        excerpt = redacted[:2000]
        self.repo.add_evidence(
            evidence_id=ev_id,
            engagement_id=engagement_id,
            asset_id=asset_id,
            finding_fingerprint=finding_fingerprint,
            evidence_type=evidence_type,
            title=title,
            source=source,
            sha256=digest,
            file_path=str(dest),
            redacted_excerpt=excerpt,
            collected_by=collected_by,
        )
        self.audit.log(
            action="evidence.added",
            actor=collected_by,
            target=ev_id,
            engagement_id=engagement_id,
            details={"type": evidence_type, "sha256": digest, "asset_id": asset_id},
        )
        return {"evidence_id": ev_id, "sha256": digest, "file_path": str(dest)}

    def add_file_evidence(
        self,
        engagement_id: str,
        title: str,
        evidence_type: str,
        file_path: Path,
        asset_id: str | None = None,
        finding_fingerprint: str | None = None,
        collected_by: str = "analyst",
        redact_if_text: bool = True,
    ) -> dict[str, Any]:
        if not file_path.exists() or not file_path.is_file() or file_path.is_symlink():
            raise FileNotFoundError(f"Invalid evidence file: {file_path}")
        raw = file_path.read_bytes()
        text_exts = {".txt", ".conf", ".cfg", ".log", ".json", ".yaml", ".yml", ".xml", ".csv", ".rsc"}
        if redact_if_text and file_path.suffix.lower() in text_exts:
            red = redact_secrets(raw.decode("utf-8", errors="replace")).redacted_text
            stored = red.encode("utf-8")
            excerpt = red[:2000]
        else:
            stored = raw
            excerpt = f"Binary artifact ({file_path.suffix}), {len(stored)} bytes"
        digest = sha256_bytes(stored)
        ev_id = f"EV-{uuid.uuid4().hex[:10].upper()}"
        safe_eng = sanitize_filename(engagement_id, "eng")
        safe_name = sanitize_filename(file_path.name, "evidence.bin")
        subdir = resolve_confined_path(self.evidence_dir, safe_eng)
        subdir.mkdir(parents=True, exist_ok=True)
        dest = resolve_confined_path(subdir, f"{ev_id}_{safe_name}")
        dest.write_bytes(stored)
        if os.name == "posix":
            os.chmod(dest, 0o600)
        self.repo.add_evidence(
            evidence_id=ev_id,
            engagement_id=engagement_id,
            asset_id=asset_id,
            finding_fingerprint=finding_fingerprint,
            evidence_type=evidence_type,
            title=title,
            source=str(file_path.name),
            sha256=digest,
            file_path=str(dest),
            redacted_excerpt=excerpt,
            collected_by=collected_by,
        )
        self.audit.log(
            action="evidence.file_uploaded",
            actor=collected_by,
            target=ev_id,
            engagement_id=engagement_id,
            details={"filename": safe_name, "sha256": digest, "bytes": len(stored)},
        )
        return {"evidence_id": ev_id, "sha256": digest, "file_path": str(dest)}

    def verify_integrity(self, engagement_id: str | None = None) -> tuple[bool, list[dict[str, Any]]]:
        """Re-hash every stored evidence artifact and report any tampering or missing file."""
        records = self.repo.list_evidence(engagement_id)
        issues: list[dict[str, Any]] = []
        for rec in records:
            fp = rec.get("file_path")
            if not fp:
                continue
            path = Path(fp)
            if not path.exists():
                issues.append({"evidence_id": rec["evidence_id"], "issue": "file_missing"})
                continue
            try:
                safe_path = resolve_confined_path(self.evidence_dir, path)
            except Exception as exc:
                issues.append({"evidence_id": rec["evidence_id"], "issue": f"path_violation: {exc}"})
                continue
            actual = sha256_bytes(safe_path.read_bytes())
            if actual != rec["sha256"]:
                issues.append({
                    "evidence_id": rec["evidence_id"],
                    "issue": "sha256_mismatch",
                    "expected": rec["sha256"],
                    "actual": actual,
                })
        return len(issues) == 0, issues

    def verify_evidence_hash(self, content: str, expected_sha256: str) -> None:
        if sha256_text(content) != expected_sha256:
            raise EvidenceIntegrityError("Evidence hash verification failed")
