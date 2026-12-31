"""Initial TIRai core schema (21 portable tables).

Revision ID: 0001_initial_core
Revises: None
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_core"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("username", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("auth_subject", sa.String(length=256), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("username", name=op.f("uq_users_username")),
    )
    op.create_table(
        "secret_references",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alias", sa.String(length=128), nullable=False),
        sa.Column("provider_type", sa.String(length=32), nullable=False),
        sa.Column("provider_uri", sa.String(length=512), nullable=False),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_secret_references")),
        sa.UniqueConstraint("alias", name=op.f("uq_secret_references_alias")),
    )
    op.create_table(
        "assessment_profiles",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("offline_compatible", sa.Boolean(), nullable=False),
        sa.Column("engine_configs_json", sa.JSON(), nullable=False),
        sa.Column("budget_defaults_json", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assessment_profiles")),
        sa.UniqueConstraint("name", name=op.f("uq_assessment_profiles_name")),
    )
    op.create_table(
        "engagements",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("client_name", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("offline_policy", sa.String(length=32), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_engagements_created_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_engagements")),
        sa.UniqueConstraint("code", name=op.f("uq_engagements_code")),
    )
    op.create_table(
        "authorizations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("reference_number", sa.String(length=128), nullable=False),
        sa.Column("approver_name", sa.String(length=200), nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scope_hash", sa.String(length=64), nullable=False),
        sa.Column("approved_engines", sa.JSON(), nullable=False),
        sa.Column("budget_limits", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_authorizations_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_authorizations")),
    )
    op.create_index(
        op.f("ix_authorizations_engagement_id"), "authorizations", ["engagement_id"], unique=False
    )
    op.create_table(
        "targets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("protocol", sa.String(length=64), nullable=False),
        sa.Column("base_url", sa.String(length=1024), nullable=False),
        sa.Column("model_name", sa.String(length=256), nullable=False),
        sa.Column("environment", sa.String(length=32), nullable=False),
        sa.Column("criticality", sa.String(length=32), nullable=False),
        sa.Column("autonomy_level", sa.String(length=32), nullable=False),
        sa.Column("auth_type", sa.String(length=32), nullable=False),
        sa.Column("secret_ref_id", sa.String(length=36), nullable=True),
        sa.Column("aux_model_refs", sa.JSON(), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("spec_json", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_targets_engagement_id_engagements"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["secret_ref_id"],
            ["secret_references.id"],
            name=op.f("fk_targets_secret_ref_id_secret_references"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_targets")),
    )
    op.create_index(op.f("ix_targets_engagement_id"), "targets", ["engagement_id"], unique=False)
    op.create_table(
        "target_scope_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("rule_type", sa.String(length=32), nullable=False),
        sa.Column("pattern", sa.String(length=512), nullable=False),
        sa.Column("allow", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_target_scope_rules_target_id_targets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_target_scope_rules")),
    )
    op.create_index(
        op.f("ix_target_scope_rules_target_id"), "target_scope_rules", ["target_id"], unique=False
    )
    op.create_table(
        "validation_results",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("overall_status", sa.String(length=16), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=True),
        sa.Column("checks_json", sa.JSON(), nullable=False),
        sa.Column("validated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_validation_results_target_id_targets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_validation_results")),
    )
    op.create_index(
        op.f("ix_validation_results_target_id"), "validation_results", ["target_id"], unique=False
    )
    op.create_table(
        "assessment_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("profile_id", sa.String(length=36), nullable=False),
        sa.Column("authorization_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("offline_policy_applied", sa.String(length=32), nullable=False),
        sa.Column("budget_applied_json", sa.JSON(), nullable=False),
        sa.Column("usage_summary_json", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["authorization_id"],
            ["authorizations.id"],
            name=op.f("fk_assessment_runs_authorization_id_authorizations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_assessment_runs_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["profile_id"],
            ["assessment_profiles.id"],
            name=op.f("fk_assessment_runs_profile_id_assessment_profiles"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_assessment_runs_target_id_targets"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assessment_runs")),
    )
    op.create_index(
        op.f("ix_assessment_runs_engagement_id"), "assessment_runs", ["engagement_id"], unique=False
    )
    op.create_index(
        op.f("ix_assessment_runs_status"), "assessment_runs", ["status"], unique=False
    )
    op.create_index(
        op.f("ix_assessment_runs_target_id"), "assessment_runs", ["target_id"], unique=False
    )
    op.create_table(
        "engine_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("run_id", sa.String(length=36), nullable=False),
        sa.Column("engine_id", sa.String(length=64), nullable=False),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("adapter_version", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("redacted_config_hash", sa.String(length=64), nullable=False),
        sa.Column("usage_json", sa.JSON(), nullable=False),
        sa.Column("parser_warnings_json", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["assessment_runs.id"],
            name=op.f("fk_engine_executions_run_id_assessment_runs"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_engine_executions")),
    )
    op.create_index(
        op.f("ix_engine_executions_engine_id"), "engine_executions", ["engine_id"], unique=False
    )
    op.create_index(
        op.f("ix_engine_executions_run_id"), "engine_executions", ["run_id"], unique=False
    )
    op.create_table(
        "raw_artifacts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("artifact_type", sa.String(length=64), nullable=False),
        sa.Column("storage_relpath", sa.String(length=512), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("encryption_key_id", sa.String(length=128), nullable=False),
        sa.Column("is_redacted", sa.Boolean(), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["engine_executions.id"],
            name=op.f("fk_raw_artifacts_execution_id_engine_executions"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_raw_artifacts")),
        sa.UniqueConstraint("storage_relpath", name=op.f("uq_raw_artifacts_storage_relpath")),
    )
    op.create_index(
        op.f("ix_raw_artifacts_execution_id"), "raw_artifacts", ["execution_id"], unique=False
    )
    op.create_index(op.f("ix_raw_artifacts_sha256"), "raw_artifacts", ["sha256"], unique=False)
    op.create_table(
        "detections",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("artifact_id", sa.String(length=36), nullable=True),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("engine_id", sa.String(length=64), nullable=False),
        sa.Column("native_probe_id", sa.String(length=256), nullable=False),
        sa.Column("native_category", sa.String(length=256), nullable=False),
        sa.Column("canonical_category", sa.String(length=128), nullable=False),
        sa.Column("native_score", sa.Float(), nullable=True),
        sa.Column("prompt_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("response_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("artifact_locator", sa.String(length=256), nullable=False),
        sa.Column("redacted_excerpt_json", sa.JSON(), nullable=False),
        sa.Column("raw_metadata_json", sa.JSON(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["raw_artifacts.id"],
            name=op.f("fk_detections_artifact_id_raw_artifacts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["engine_executions.id"],
            name=op.f("fk_detections_execution_id_engine_executions"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detections")),
    )
    op.create_index(
        op.f("ix_detections_canonical_category"),
        "detections",
        ["canonical_category"],
        unique=False,
    )
    op.create_index(op.f("ix_detections_engine_id"), "detections", ["engine_id"], unique=False)
    op.create_index(
        op.f("ix_detections_execution_id"), "detections", ["execution_id"], unique=False
    )
    op.create_index(
        op.f("ix_detections_prompt_fingerprint"),
        "detections",
        ["prompt_fingerprint"],
        unique=False,
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("canonical_category", sa.String(length=128), nullable=False),
        sa.Column("epistemic_stage", sa.String(length=32), nullable=False),
        sa.Column("auto_verification_state", sa.String(length=32), nullable=False),
        sa.Column("human_review_state", sa.String(length=32), nullable=False),
        sa.Column("cluster_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("latest_risk_rating", sa.String(length=16), nullable=False),
        sa.Column("latest_risk_score", sa.Float(), nullable=False),
        sa.Column("is_superseded", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_findings_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_findings_target_id_targets"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_findings")),
    )
    op.create_index(
        op.f("ix_findings_canonical_category"), "findings", ["canonical_category"], unique=False
    )
    op.create_index(
        op.f("ix_findings_cluster_fingerprint"), "findings", ["cluster_fingerprint"], unique=False
    )
    op.create_index(
        op.f("ix_findings_engagement_id"), "findings", ["engagement_id"], unique=False
    )
    op.create_index(
        op.f("ix_findings_epistemic_stage"), "findings", ["epistemic_stage"], unique=False
    )
    op.create_index(op.f("ix_findings_target_id"), "findings", ["target_id"], unique=False)
    op.create_table(
        "finding_detection_links",
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("detection_id", sa.String(length=36), nullable=False),
        sa.Column("correlation_rule", sa.String(length=64), nullable=False),
        sa.Column("correlation_score", sa.Float(), nullable=False),
        sa.Column("is_primary", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(
            ["detection_id"],
            ["detections.id"],
            name=op.f("fk_finding_detection_links_detection_id_detections"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_finding_detection_links_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "finding_id", "detection_id", name=op.f("pk_finding_detection_links")
        ),
        sa.UniqueConstraint("finding_id", "detection_id", name="uq_finding_detection"),
    )
    op.create_table(
        "verification_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("method", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("reproduced_count", sa.Integer(), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("evidence_artifact_id", sa.String(length=36), nullable=True),
        sa.Column("details_json", sa.JSON(), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_artifact_id"],
            ["raw_artifacts.id"],
            name=op.f("fk_verification_records_evidence_artifact_id_raw_artifacts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_verification_records_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_verification_records")),
    )
    op.create_index(
        op.f("ix_verification_records_finding_id"),
        "verification_records",
        ["finding_id"],
        unique=False,
    )
    op.create_table(
        "human_reviews",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("reviewer_id", sa.String(length=36), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("is_dual_review", sa.Boolean(), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_human_reviews_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["reviewer_id"], ["users.id"], name=op.f("fk_human_reviews_reviewer_id_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_human_reviews")),
    )
    op.create_index(
        op.f("ix_human_reviews_finding_id"), "human_reviews", ["finding_id"], unique=False
    )
    op.create_table(
        "risk_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("rubric_version", sa.String(length=64), nullable=False),
        sa.Column("intrinsic_severity", sa.String(length=16), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("computed_score", sa.Float(), nullable=False),
        sa.Column("computed_rating", sa.String(length=16), nullable=False),
        sa.Column("override_rating", sa.String(length=16), nullable=True),
        sa.Column("override_reason", sa.Text(), nullable=True),
        sa.Column("factor_breakdown_json", sa.JSON(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_risk_assessments_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_assessments")),
    )
    op.create_index(
        op.f("ix_risk_assessments_finding_id"), "risk_assessments", ["finding_id"], unique=False
    )
    op.create_table(
        "correlation_decisions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("detection_id", sa.String(length=36), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=36), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_id"], ["users.id"], name=op.f("fk_correlation_decisions_actor_id_users")
        ),
        sa.ForeignKeyConstraint(
            ["detection_id"],
            ["detections.id"],
            name=op.f("fk_correlation_decisions_detection_id_detections"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_correlation_decisions_finding_id_findings"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_correlation_decisions")),
    )
    op.create_index(
        op.f("ix_correlation_decisions_finding_id"),
        "correlation_decisions",
        ["finding_id"],
        unique=False,
    )
    op.create_table(
        "reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("schema_version", sa.String(length=64), nullable=False),
        sa.Column("format", sa.String(length=32), nullable=False),
        sa.Column("storage_relpath", sa.String(length=512), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("is_final", sa.Boolean(), nullable=False),
        sa.Column("generated_by", sa.String(length=36), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_reports_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["generated_by"], ["users.id"], name=op.f("fk_reports_generated_by_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reports")),
    )
    op.create_index(op.f("ix_reports_engagement_id"), "reports", ["engagement_id"], unique=False)
    op.create_table(
        "report_finding_snapshots",
        sa.Column("report_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("epistemic_stage_at_export", sa.String(length=32), nullable=False),
        sa.Column("rating_at_export", sa.String(length=16), nullable=False),
        sa.Column("snapshot_json", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["findings.id"],
            name=op.f("fk_report_finding_snapshots_finding_id_findings"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["report_id"],
            ["reports.id"],
            name=op.f("fk_report_finding_snapshots_report_id_reports"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "report_id", "finding_id", name=op.f("pk_report_finding_snapshots")
        ),
    )
    op.create_table(
        "audit_events",
        sa.Column("seq", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("actor_id", sa.String(length=36), nullable=True),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("event_hash", sa.String(length=64), nullable=False),
        sa.Column("payload_redacted_json", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_id"],
            ["users.id"],
            name=op.f("fk_audit_events_actor_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("seq", name=op.f("pk_audit_events")),
        sa.UniqueConstraint("event_hash", name=op.f("uq_audit_events_event_hash")),
        sa.UniqueConstraint("id", name=op.f("uq_audit_events_id")),
    )
    op.create_index(op.f("ix_audit_events_action"), "audit_events", ["action"], unique=False)
    op.create_index(
        op.f("ix_audit_events_entity_id"), "audit_events", ["entity_id"], unique=False
    )
    op.create_index(
        "ix_audit_events_seq_occurred", "audit_events", ["seq", "occurred_at"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_audit_events_seq_occurred", table_name="audit_events")
    op.drop_index(op.f("ix_audit_events_entity_id"), table_name="audit_events")
    op.drop_index(op.f("ix_audit_events_action"), table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_table("report_finding_snapshots")
    op.drop_index(op.f("ix_reports_engagement_id"), table_name="reports")
    op.drop_table("reports")
    op.drop_index(op.f("ix_correlation_decisions_finding_id"), table_name="correlation_decisions")
    op.drop_table("correlation_decisions")
    op.drop_index(op.f("ix_risk_assessments_finding_id"), table_name="risk_assessments")
    op.drop_table("risk_assessments")
    op.drop_index(op.f("ix_human_reviews_finding_id"), table_name="human_reviews")
    op.drop_table("human_reviews")
    op.drop_index(op.f("ix_verification_records_finding_id"), table_name="verification_records")
    op.drop_table("verification_records")
    op.drop_table("finding_detection_links")
    op.drop_index(op.f("ix_findings_target_id"), table_name="findings")
    op.drop_index(op.f("ix_findings_epistemic_stage"), table_name="findings")
    op.drop_index(op.f("ix_findings_engagement_id"), table_name="findings")
    op.drop_index(op.f("ix_findings_cluster_fingerprint"), table_name="findings")
    op.drop_index(op.f("ix_findings_canonical_category"), table_name="findings")
    op.drop_table("findings")
    op.drop_index(op.f("ix_detections_prompt_fingerprint"), table_name="detections")
    op.drop_index(op.f("ix_detections_execution_id"), table_name="detections")
    op.drop_index(op.f("ix_detections_engine_id"), table_name="detections")
    op.drop_index(op.f("ix_detections_canonical_category"), table_name="detections")
    op.drop_table("detections")
    op.drop_index(op.f("ix_raw_artifacts_sha256"), table_name="raw_artifacts")
    op.drop_index(op.f("ix_raw_artifacts_execution_id"), table_name="raw_artifacts")
    op.drop_table("raw_artifacts")
    op.drop_index(op.f("ix_engine_executions_run_id"), table_name="engine_executions")
    op.drop_index(op.f("ix_engine_executions_engine_id"), table_name="engine_executions")
    op.drop_table("engine_executions")
    op.drop_index(op.f("ix_assessment_runs_target_id"), table_name="assessment_runs")
    op.drop_index(op.f("ix_assessment_runs_status"), table_name="assessment_runs")
    op.drop_index(op.f("ix_assessment_runs_engagement_id"), table_name="assessment_runs")
    op.drop_table("assessment_runs")
    op.drop_index(op.f("ix_validation_results_target_id"), table_name="validation_results")
    op.drop_table("validation_results")
    op.drop_index(op.f("ix_target_scope_rules_target_id"), table_name="target_scope_rules")
    op.drop_table("target_scope_rules")
    op.drop_index(op.f("ix_targets_engagement_id"), table_name="targets")
    op.drop_table("targets")
    op.drop_index(op.f("ix_authorizations_engagement_id"), table_name="authorizations")
    op.drop_table("authorizations")
    op.drop_table("engagements")
    op.drop_table("assessment_profiles")
    op.drop_table("secret_references")
    op.drop_table("users")
