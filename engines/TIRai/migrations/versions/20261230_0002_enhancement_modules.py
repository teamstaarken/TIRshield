"""Additive migration adding M22-M36 tables and backward-compatible columns.

Revision ID: 0002_enhancement_modules
Revises: 0001_initial_core
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_enhancement_modules"
down_revision: str | None = "0001_initial_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("targets") as batch_op:
        batch_op.add_column(sa.Column("capabilities_json", sa.JSON(), nullable=True))

    with op.batch_alter_table("findings") as batch_op:
        batch_op.add_column(sa.Column("finding_type", sa.String(length=40), nullable=True))
        batch_op.add_column(sa.Column("lineage_key", sa.String(length=64), nullable=True))
        batch_op.create_index(op.f("ix_findings_finding_type"), ["finding_type"], unique=False)
        batch_op.create_index(op.f("ix_findings_lineage_key"), ["lineage_key"], unique=False)

    with op.batch_alter_table("finding_detection_links") as batch_op:
        batch_op.add_column(sa.Column("rationale_json", sa.JSON(), nullable=True))

    op.create_table(
        "target_profiles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("architecture_type", sa.String(length=40), nullable=False),
        sa.Column("manual_override_type", sa.String(length=40), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("profile_json", sa.JSON(), nullable=False),
        sa.Column("profiled_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_target_profiles_target_id_targets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_target_profiles")),
    )
    op.create_index(
        op.f("ix_target_profiles_target_id"), "target_profiles", ["target_id"], unique=False
    )

    op.create_table(
        "client_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("rules_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_client_policies_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_client_policies")),
    )
    op.create_index(
        op.f("ix_client_policies_engagement_id"), "client_policies", ["engagement_id"], unique=False
    )

    op.create_table(
        "coverage_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("run_id", sa.String(length=36), nullable=True),
        sa.Column("domain", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=128), nullable=False),
        sa.Column("engine_id", sa.String(length=64), nullable=False),
        sa.Column("modality", sa.String(length=32), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_coverage_records_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["assessment_runs.id"],
            name=op.f("fk_coverage_records_run_id_assessment_runs"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_coverage_records")),
    )
    op.create_index(
        op.f("ix_coverage_records_domain"), "coverage_records", ["domain"], unique=False
    )
    op.create_index(
        op.f("ix_coverage_records_engagement_id"),
        "coverage_records",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_coverage_records_run_id"), "coverage_records", ["run_id"], unique=False
    )
    op.create_index(
        op.f("ix_coverage_records_state"), "coverage_records", ["state"], unique=False
    )

    op.create_table(
        "regression_comparisons",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("baseline_run_id", sa.String(length=36), nullable=False),
        sa.Column("retest_run_id", sa.String(length=36), nullable=False),
        sa.Column("summary_json", sa.JSON(), nullable=False),
        sa.Column("compared_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["baseline_run_id"],
            ["assessment_runs.id"],
            name=op.f("fk_regression_comparisons_baseline_run_id_assessment_runs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_regression_comparisons_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["retest_run_id"],
            ["assessment_runs.id"],
            name=op.f("fk_regression_comparisons_retest_run_id_assessment_runs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_regression_comparisons")),
    )
    op.create_index(
        op.f("ix_regression_comparisons_engagement_id"),
        "regression_comparisons",
        ["engagement_id"],
        unique=False,
    )

    op.create_table(
        "intel_bundles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("bundle_name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=256), nullable=False),
        sa.Column("bundle_sha256", sa.String(length=64), nullable=False),
        sa.Column("entries_json", sa.JSON(), nullable=False),
        sa.Column("loaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_intel_bundles")),
        sa.UniqueConstraint("bundle_sha256", name=op.f("uq_intel_bundles_bundle_sha256")),
    )

    op.create_table(
        "qa_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("run_id", sa.String(length=36), nullable=True),
        sa.Column("overall_status", sa.String(length=16), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("checks_json", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_qa_reports_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["assessment_runs.id"],
            name=op.f("fk_qa_reports_run_id_assessment_runs"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_qa_reports")),
    )
    op.create_index(
        op.f("ix_qa_reports_engagement_id"), "qa_reports", ["engagement_id"], unique=False
    )

    op.create_table(
        "benchmark_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("model_name", sa.String(length=256), nullable=False),
        sa.Column("ai_risk_index", sa.Float(), nullable=False),
        sa.Column("coverage_pct", sa.Float(), nullable=False),
        sa.Column("metrics_json", sa.JSON(), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_benchmark_snapshots_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_benchmark_snapshots_target_id_targets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_benchmark_snapshots")),
    )
    op.create_index(
        op.f("ix_benchmark_snapshots_engagement_id"),
        "benchmark_snapshots",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_benchmark_snapshots_model_name"),
        "benchmark_snapshots",
        ["model_name"],
        unique=False,
    )
    op.create_index(
        op.f("ix_benchmark_snapshots_target_id"),
        "benchmark_snapshots",
        ["target_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_benchmark_snapshots_target_id"), table_name="benchmark_snapshots")
    op.drop_index(op.f("ix_benchmark_snapshots_model_name"), table_name="benchmark_snapshots")
    op.drop_index(op.f("ix_benchmark_snapshots_engagement_id"), table_name="benchmark_snapshots")
    op.drop_table("benchmark_snapshots")
    op.drop_index(op.f("ix_qa_reports_engagement_id"), table_name="qa_reports")
    op.drop_table("qa_reports")
    op.drop_table("intel_bundles")
    op.drop_index(
        op.f("ix_regression_comparisons_engagement_id"), table_name="regression_comparisons"
    )
    op.drop_table("regression_comparisons")
    op.drop_index(op.f("ix_coverage_records_state"), table_name="coverage_records")
    op.drop_index(op.f("ix_coverage_records_run_id"), table_name="coverage_records")
    op.drop_index(op.f("ix_coverage_records_engagement_id"), table_name="coverage_records")
    op.drop_index(op.f("ix_coverage_records_domain"), table_name="coverage_records")
    op.drop_table("coverage_records")
    op.drop_index(op.f("ix_client_policies_engagement_id"), table_name="client_policies")
    op.drop_table("client_policies")
    op.drop_index(op.f("ix_target_profiles_target_id"), table_name="target_profiles")
    op.drop_table("target_profiles")

    with op.batch_alter_table("finding_detection_links") as batch_op:
        batch_op.drop_column("rationale_json")

    with op.batch_alter_table("findings") as batch_op:
        batch_op.drop_index(op.f("ix_findings_lineage_key"))
        batch_op.drop_index(op.f("ix_findings_finding_type"))
        batch_op.drop_column("lineage_key")
        batch_op.drop_column("finding_type")

    with op.batch_alter_table("targets") as batch_op:
        batch_op.drop_column("capabilities_json")
