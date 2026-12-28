from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backend.app.api.routes.assessments import _hydrate_run, _persist_evaluation
from backend.app.core.database import SessionLocal, init_db
from backend.app.models.db_models import AssessmentRunRecord
from backend.app.services.batch_runner import ScopeAssessmentTarget, execute_batch_assessments
from backend.app.services.evaluators.base import ResourceRecord
from backend.app.services.evaluators.deduplicator import DeduplicationSummary
from backend.app.services.reporting.exporter import (
    build_report_payload,
    export_report_excel,
    export_report_json,
)
from backend.app.services.reporting.pdf_exporter import export_report_pdf
from backend.app.services.schema_export import export_openapi_and_schemas


def seed_demo_run(run_id: str = "run-demo-2026") -> str:
    init_db()
    sample_resources = [
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="s3_bucket",
            resource_id="arn:aws:s3:::staarken-public-logs",
            region="us-east-1",
            attributes={"public_access": True, "block_public_access": False},
        ),
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="security_group",
            resource_id="sg-0a1b2c3d4e5f60718",
            region="us-east-1",
            attributes={
                "ingress_rules": [
                    {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]}
                ]
            },
        ),
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="iam_role",
            resource_id="arn:aws:iam::111122223333:role/OverprivilegedDeployer",
            region="global",
            attributes={"allowed_actions": ["*"], "allowed_resources": ["*"]},
        ),
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="ebs_volume",
            resource_id="vol-0987654321fedcba0",
            region="us-east-1",
            attributes={"encrypted": False},
        ),
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="audit_trail",
            resource_id="arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail",
            region="us-east-1",
            attributes={"is_logging": False, "log_file_validation": False},
        ),
    ]

    with SessionLocal() as db:
        existing = db.get(AssessmentRunRecord, run_id)
        if existing is not None:
            return run_id

        _persist_evaluation(
            db=db,
            run_id=run_id,
            provider="aws",
            scope_id="111122223333",
            granted_permissions={
                "iam:read",
                "storage:read",
                "network:read",
                "encryption:read",
                "logging:read",
                "k8s:pods:read",
                "k8s:rbac:read",
            },
            coverage_percentage=100.0,
            resources=sample_resources,
            warnings=[],
        )
    return run_id


def export_run_artifact(run_id: str, fmt: str, out_dir: Path) -> Path:
    init_db()
    with SessionLocal() as db:
        run_record = db.get(AssessmentRunRecord, run_id)
        if run_record is None:
            raise ValueError(f"Run '{run_id}' not found in database.")

        hydrated = _hydrate_run(run_record)
        dedup = DeduplicationSummary(
            active_findings=hydrated.active_findings,
            resolved_findings=hydrated.resolved_findings,
            suppressed_findings=hydrated.suppressed_findings,
        )
        payload = build_report_payload(
            run_id=hydrated.run_id,
            provider=hydrated.provider,
            scope_id=hydrated.scope_id,
            dedup_summary=dedup,
            compliance_results=hydrated.compliance_results,
            evaluated_rules=list(run_record.evaluated_rules),
            coverage_percentage=hydrated.coverage_percentage,
        )

        fmt_clean = fmt.lower()
        if fmt_clean == "json":
            return export_report_json(payload, out_dir / f"{run_id}.json")
        if fmt_clean == "xlsx":
            return export_report_excel(payload, out_dir / f"{run_id}.xlsx")
        if fmt_clean == "pdf":
            return export_report_pdf(payload, out_dir / f"{run_id}.pdf")
        raise ValueError(f"Unsupported format '{fmt}'. Use json, xlsx, or pdf.")


def run_batch_from_manifest(
    manifest_path: Path,
    export_format: str | None = None,
    out_dir: Path = Path("exports"),
) -> int:
    init_db()
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    batch_id = raw.get("batch_id")
    targets = [ScopeAssessmentTarget.model_validate(item) for item in raw.get("targets", [])]

    with SessionLocal() as db:
        summary = execute_batch_assessments(targets=targets, db=db, batch_id=batch_id)

    print(
        f"Batch '{summary.batch_id}': completed={summary.completed_scopes}/{summary.total_scopes}, "
        f"failed={summary.failed_scopes}, active_findings={summary.total_active_findings}"
    )
    if export_format:
        for res in summary.results:
            if res.status == "COMPLETED":
                artifact = export_run_artifact(res.run_id, export_format, out_dir)
                print(f"  Exported {res.scope_id} -> {artifact}")
    return 0 if summary.failed_scopes == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tircloud", description="TIRcloud CLI utility")
    sub = parser.add_subparsers(dest="command", required=True)

    seed_cmd = sub.add_parser("seed-demo", help="Seed a sample assessment run into the database")
    seed_cmd.add_argument("--run-id", default="run-demo-2026")

    exp_cmd = sub.add_parser("export-run", help="Export a persisted run to json, xlsx, or pdf")
    exp_cmd.add_argument("--run-id", required=True)
    exp_cmd.add_argument("--format", choices=["json", "xlsx", "pdf"], default="json")
    exp_cmd.add_argument("--out-dir", default="exports")

    schema_cmd = sub.add_parser("export-openapi", help="Export OpenAPI spec and Pydantic JSON Schemas")
    schema_cmd.add_argument("--out-dir", default="docs/contracts")

    batch_cmd = sub.add_parser("batch-run", help="Execute multi-account assessment batch from a JSON manifest")
    batch_cmd.add_argument("--manifest", required=True)
    batch_cmd.add_argument("--export-format", choices=["json", "xlsx", "pdf"], default=None)
    batch_cmd.add_argument("--out-dir", default="exports")

    args = parser.parse_args(argv)

    if args.command == "seed-demo":
        created = seed_demo_run(run_id=args.run_id)
        print(f"Seeded assessment run: {created}")
        return 0

    if args.command == "export-run":
        written = export_run_artifact(
            run_id=args.run_id,
            fmt=args.format,
            out_dir=Path(args.out_dir),
        )
        print(f"Exported report: {written}")
        return 0

    if args.command == "export-openapi":
        files = export_openapi_and_schemas(Path(args.out_dir))
        print(f"Exported {len(files)} contract files to {args.out_dir}")
        return 0

    if args.command == "batch-run":
        return run_batch_from_manifest(
            manifest_path=Path(args.manifest),
            export_format=args.export_format,
            out_dir=Path(args.out_dir),
        )

    return 1


if __name__ == "__main__":
    sys.exit(main())
