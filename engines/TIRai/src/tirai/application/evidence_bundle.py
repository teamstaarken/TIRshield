"""Auditor-ready redacted Evidence Bundle exporter (directory + SHA-256 verified ZIP)."""

import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

from tirai.application.ai_report_builder import build_ai_report
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceBundleExporter:
    """Packages redacted findings, Tier-2 proofs, coverage, QA, and SHA-256 manifest."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        redactor: Redactor,
        audit_logger: AuditLogger,
    ) -> None:
        self._uow = uow
        self._redactor = redactor
        self._audit = audit_logger

    def export_bundle(
        self,
        *,
        actor_id: str,
        engagement_id: str,
        output_dir: Path,
        create_zip: bool = True,
    ) -> dict[str, Any]:
        report = build_ai_report(
            report_id=f"evb-{engagement_id[:8]}",
            actor_id=actor_id,
            engagement_id=engagement_id,
            uow=self._uow,
            redactor=self._redactor,
            audit_logger=self._audit,
            is_final=False,
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        files_written: dict[str, bytes] = {}

        findings_payload = {
            "engagement": report.engagement,
            "redaction_profile": self._redactor.profile_name,
            "findings": [f.model_dump(mode="json") for f in report.findings],
            "evidence_manifest": report.evidence_manifest,
        }
        files_written["findings_evidence.json"] = (
            json.dumps(findings_payload, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        files_written["coverage_matrix.json"] = (
            json.dumps(
                {
                    "management_coverage": report.management_coverage.model_dump(mode="json"),
                    "coverage_matrix": report.coverage_matrix,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode("utf-8")
        files_written["qa_summary.json"] = (
            json.dumps(report.qa_summary or {}, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")

        sheet_lines = [
            f"# Auditor Evidence Verification Sheet — {report.engagement.get('code')}",
            "",
            f"- **Generated:** {utc_now().isoformat()}",
            f"- **Redaction Profile:** `{self._redactor.profile_name}`",
            f"- **Audit Chain Valid:** `{report.metadata.audit_chain_valid}` "
            f"({report.metadata.audit_event_count} events)",
            f"- **Findings Packaged:** {len(report.findings)}",
            f"- **Coverage:** {report.management_coverage.headline}",
            "",
            "## Finding Proof Index",
            "",
        ]
        for f in report.findings:
            vp = f.verification_proof
            proof_str = (
                f"{vp.status} ({vp.reproduced_count}/{vp.attempt_count})"
                if vp
                else "unverified"
            )
            sheet_lines.append(
                f"- `{f.finding_id[:12]}` — **{f.title}** (`{f.finding_type}`, "
                f"stage=`{f.epistemic_stage}`, tier2=`{proof_str}`, "
                f"linked_dets={f.linked_detection_count})"
            )
        files_written["verification_sheet.md"] = ("\n".join(sheet_lines) + "\n").encode("utf-8")

        manifest_entries: list[dict[str, Any]] = []
        for fname, content in sorted(files_written.items()):
            dest = output_dir / fname
            dest.write_bytes(content)
            manifest_entries.append(
                {"filename": fname, "sha256": _sha256_bytes(content), "size_bytes": len(content)}
            )

        manifest = {
            "schema": "tirai.evidence_bundle/1.0.0",
            "engagement_id": engagement_id,
            "generated_at": utc_now().isoformat(),
            "audit_tip_hash": self._uow.get_latest_audit_hash(),
            "files": manifest_entries,
        }
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        (output_dir / "manifest.json").write_bytes(manifest_bytes)

        zip_path: Path | None = None
        if create_zip:
            zip_path = output_dir.parent / f"{output_dir.name}.zip"
            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for fname, content in sorted(files_written.items()):
                    zf.writestr(fname, content)
                zf.writestr("manifest.json", manifest_bytes)

        self._audit.record(
            actor_id=actor_id,
            action="evidence_bundle.exported",
            entity_type="engagement",
            entity_id=engagement_id,
            payload={
                "output_dir": str(output_dir),
                "zip_path": str(zip_path) if zip_path else None,
                "file_count": len(manifest_entries) + 1,
            },
        )
        return {
            "output_dir": str(output_dir),
            "zip_path": str(zip_path) if zip_path else None,
            "manifest": manifest,
        }
