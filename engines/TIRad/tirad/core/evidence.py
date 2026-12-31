from __future__ import annotations

"""
TIRad v1.0.0 Content-Addressed Evidence Repository.

Stores redacted, SHA-256-hashed, timestamped evidence artifacts with provenance
tracking, integrity verification, and optional ZIP export.
"""

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Finding
from tirad.core.vault import redact_obj, verify_no_unredacted_secrets


class EvidenceIntegrityError(RuntimeError):
    """Raised when stored evidence fails secret-redaction or SHA-256 integrity checks."""


class EvidenceRepository:
    def __init__(self, repo_dir: Path) -> None:
        self.repo_dir = Path(repo_dir).resolve()
        self.objects_dir = self.repo_dir / "objects"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self.index: Dict[str, Dict[str, Any]] = {}

    def _safe_object_path(self, sha256_hex: str) -> Path:
        clean = str(sha256_hex).strip().lower()
        if len(clean) != 64 or not all(c in "0123456789abcdef" for c in clean):
            raise EvidenceIntegrityError(f"Invalid SHA-256 identifier: '{sha256_hex}'")
        candidate = (self.objects_dir / clean).resolve()
        if self.objects_dir not in candidate.parents:
            raise EvidenceIntegrityError("Evidence storage path traversal blocked")
        return candidate

    def store_json(
        self,
        payload: Any,
        *,
        provenance: Dict[str, Any],
        extra_secrets: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Redact secrets, verify clean, hash with SHA-256, and persist immutably."""
        redacted = redact_obj(payload, extra_secrets=extra_secrets)
        clean_ok, leaks = verify_no_unredacted_secrets(redacted, extra_secrets=extra_secrets)
        if not clean_ok:
            raise EvidenceIntegrityError(f"Unredacted secret(s) detected prior to evidence storage: {leaks}")

        raw = json.dumps(redacted, sort_keys=True, indent=2, default=str).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        obj_path = self._safe_object_path(digest)
        if not obj_path.exists():
            obj_path.write_bytes(raw)

        ev_id = f"EV-{digest[:16]}"
        record = {
            "evidence_id": ev_id,
            "sha256": digest,
            "media_type": "application/json",
            "size_bytes": len(raw),
            "collected_utc": datetime.now(timezone.utc).isoformat(),
            "provenance": redact_obj(provenance, extra_secrets=extra_secrets),
            "storage_relpath": f"objects/{digest}",
        }
        self.index[ev_id] = record
        return record

    def ingest_findings(
        self,
        findings: List[Finding],
        *,
        engagement_id: str,
        assessment_mode: str = "unauth",
        extra_secrets: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        linked = 0
        for f in findings:
            f.evidence = redact_obj(f.evidence, extra_secrets=extra_secrets)
            rec = self.store_json(
                f.evidence,
                provenance={
                    "engagement_id": engagement_id,
                    "assessment_mode": assessment_mode,
                    "finding_id": f.finding_id,
                    "module": f.module,
                    "asset": f.asset,
                    "evidence_state": f.evidence_state.value,
                    "fingerprint": f.fingerprint,
                },
                extra_secrets=extra_secrets,
            )
            f.evidence_hash = rec["sha256"]
            refs = f.evidence.setdefault("evidence_refs", [])
            if not any(isinstance(r, dict) and r.get("evidence_id") == rec["evidence_id"] for r in refs):
                refs.append({"evidence_id": rec["evidence_id"], "sha256": rec["sha256"]})
            linked += 1
        return {"stored_objects": len(self.index), "findings_linked": linked, "repo_dir": str(self.repo_dir)}

    def verify_integrity(self) -> Tuple[bool, List[str]]:
        errors: List[str] = []
        for ev_id, rec in self.index.items():
            try:
                p = self._safe_object_path(rec["sha256"])
            except EvidenceIntegrityError as exc:
                errors.append(f"{ev_id}: {exc}")
                continue
            if not p.exists():
                errors.append(f"{ev_id}: missing blob {rec['sha256']}")
                continue
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            if actual != rec["sha256"]:
                errors.append(f"{ev_id}: hash mismatch expected={rec['sha256']} actual={actual}")
        return len(errors) == 0, errors

    def export_manifest(
        self,
        out_json: Path,
        *,
        engagement_id: str,
        zip_path: Optional[Path] = None,
    ) -> Dict[str, Any]:
        ok, errs = self.verify_integrity()
        if not ok:
            raise EvidenceIntegrityError(f"Evidence integrity failed before export: {errs}")
        manifest: Dict[str, Any] = {
            "schema": "tirad.evidence_manifest.v1",
            "engagement_id": engagement_id,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "object_count": len(self.index),
            "items": [self.index[k] for k in sorted(self.index.keys())],
        }
        raw = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")
        manifest["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        out_p = Path(out_json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(manifest, sort_keys=True, indent=2), encoding="utf-8")

        result: Dict[str, Any] = {
            "manifest_json": str(out_p),
            "manifest_sha256": manifest["manifest_sha256"],
            "object_count": len(self.index),
        }
        if zip_path is not None:
            zp = Path(zip_path)
            zp.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.write(out_p, arcname="evidence_manifest.json")
                for ev_id in sorted(self.index.keys()):
                    rec = self.index[ev_id]
                    blob = self._safe_object_path(rec["sha256"])
                    zf.write(blob, arcname=rec["storage_relpath"])
            result["bundle_zip"] = str(zp)
            result["bundle_zip_sha256"] = hashlib.sha256(zp.read_bytes()).hexdigest()
        return result
