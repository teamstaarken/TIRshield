"""Alembic migration round-trip and SQLite foreign-key enforcement tests."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from tirai.infrastructure.db.base import Base
from tirai.infrastructure.db.session import create_db_engine

EXPECTED_TABLES = {
    "users",
    "engagements",
    "authorizations",
    "secret_references",
    "targets",
    "target_scope_rules",
    "validation_results",
    "assessment_profiles",
    "assessment_runs",
    "engine_executions",
    "raw_artifacts",
    "detections",
    "findings",
    "finding_detection_links",
    "verification_records",
    "human_reviews",
    "risk_assessments",
    "correlation_decisions",
    "reports",
    "report_finding_snapshots",
    "audit_events",
    "target_profiles",
    "client_policies",
    "coverage_records",
    "regression_comparisons",
    "intel_bundles",
    "qa_reports",
    "benchmark_snapshots",
}


def test_alembic_upgrade_downgrade_roundtrip_matches_orm_tables(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'migrations.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0001_initial_core")
    engine = create_db_engine(db_url)
    assert len(set(inspect(engine).get_table_names()) - {"alembic_version"}) == 21

    command.upgrade(cfg, "head")
    tables = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert len(tables) == 28
    assert tables == EXPECTED_TABLES
    assert tables == set(Base.metadata.tables.keys())

    # Verify SQLite FK enforcement is enabled on connections.
    with engine.begin() as conn, pytest.raises(IntegrityError):
        conn.execute(
            text(
                "INSERT INTO engagements (id, code, title, client_name, status, offline_policy, "
                "created_by, created_at) VALUES ('e1', 'C1', 'T', 'Client', 'active', "
                "'offline_strict', 'missing-user-id', '2026-12-30T00:00:00+00:00')"
            )
        )

    command.downgrade(cfg, "0001_initial_core")
    assert len(set(inspect(engine).get_table_names()) - {"alembic_version"}) == 21

    command.downgrade(cfg, "base")
    tables_after_down = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert tables_after_down == set()

    command.upgrade(cfg, "head")
    tables_after_reup = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert tables_after_reup == EXPECTED_TABLES
