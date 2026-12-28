"""Versioned SQLite schema migration runner."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from tirllm.core.errors import DatabaseError

MigrationFn = Callable[[sqlite3.Connection], None]


def _m001_initial_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS engagements (
            engagement_id TEXT PRIMARY KEY,
            client_name TEXT NOT NULL,
            title TEXT NOT NULL,
            mode TEXT NOT NULL,
            profile TEXT NOT NULL,
            approved INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS assessment_runs (
            run_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            mode TEXT NOT NULL,
            profile TEXT NOT NULL,
            status TEXT NOT NULL,
            engine_version TEXT NOT NULL,
            catalogue_version TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            started_at TEXT NOT NULL,
            completed_at TEXT,
            FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id)
        );

        CREATE TABLE IF NOT EXISTS evidence_records (
            evidence_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL,
            test_id TEXT NOT NULL,
            module_id TEXT NOT NULL,
            sha256_hash TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES assessment_runs(run_id)
        );

        CREATE TABLE IF NOT EXISTS findings (
            finding_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            test_id TEXT NOT NULL,
            module_id TEXT NOT NULL,
            root_cause_key TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            validation_stage TEXT NOT NULL,
            retest_status TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id),
            FOREIGN KEY (run_id) REFERENCES assessment_runs(run_id)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            audit_id TEXT PRIMARY KEY,
            engagement_id TEXT,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details_json TEXT NOT NULL,
            timestamp TEXT NOT NULL
        );
        """
    )


def _m002_chains_retests_and_results(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS test_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id TEXT NOT NULL,
            test_id TEXT NOT NULL,
            module_id TEXT NOT NULL,
            outcome TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES assessment_runs(run_id)
        );

        CREATE TABLE IF NOT EXISTS attack_chains (
            chain_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            compound_severity TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES assessment_runs(run_id)
        );

        CREATE TABLE IF NOT EXISTS retest_comparisons (
            retest_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            baseline_run_id TEXT NOT NULL,
            retest_run_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            compared_at TEXT NOT NULL
        );
        """
    )


def _m003_indexes_and_baselines(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
        CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence_records(run_id);
        CREATE INDEX IF NOT EXISTS idx_results_run ON test_results(run_id);
        CREATE INDEX IF NOT EXISTS idx_audit_engagement ON audit_log(engagement_id);

        CREATE TABLE IF NOT EXISTS model_baselines (
            baseline_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            run_id TEXT NOT NULL,
            summary_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )


def _m004_custom_tests_and_notes(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS custom_tests (
            test_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS finding_notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id TEXT NOT NULL,
            actor TEXT NOT NULL,
            status TEXT,
            note TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (finding_id) REFERENCES findings(finding_id)
        );

        CREATE INDEX IF NOT EXISTS idx_finding_notes_fid ON finding_notes(finding_id);
        """
    )


def _m005_benchmarks_schedules_and_rbac(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS benchmark_runs (
            benchmark_id TEXT PRIMARY KEY,
            suite_name TEXT NOT NULL,
            provider TEXT NOT NULL,
            model TEXT NOT NULL,
            run_id TEXT NOT NULL,
            overall_score REAL NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS monitoring_schedules (
            schedule_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            name TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS auth_sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            username TEXT NOT NULL,
            role TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        );

        CREATE TABLE IF NOT EXISTS engagement_plans (
            plan_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            run_id TEXT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )


def _m006_architecture_posture_workspaces(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS projects (
            project_id TEXT PRIMARY KEY,
            client_name TEXT NOT NULL,
            name TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS architecture_maps (
            map_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS endpoint_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id TEXT NOT NULL,
            endpoints_json TEXT NOT NULL,
            captured_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS posture_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            engagement_id TEXT NOT NULL,
            run_id TEXT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS test_packs (
            pack_id TEXT PRIMARY KEY,
            version TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            payload_json TEXT NOT NULL,
            imported_at TEXT NOT NULL
        );
        """
    )


MIGRATIONS: list[tuple[int, str, MigrationFn]] = [
    (1, "initial_schema", _m001_initial_schema),
    (2, "chains_retests_and_results", _m002_chains_retests_and_results),
    (3, "indexes_and_baselines", _m003_indexes_and_baselines),
    (4, "custom_tests_and_notes", _m004_custom_tests_and_notes),
    (5, "benchmarks_schedules_and_rbac", _m005_benchmarks_schedules_and_rbac),
    (6, "architecture_posture_workspaces", _m006_architecture_posture_workspaces),
]


def connect_sqlite(db_path: str | Path) -> sqlite3.Connection:
    """Open SQLite connection with foreign keys and WAL mode where file-backed."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    if path_str != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def apply_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply pending schema migrations atomically and return applied versions."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )
    rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    applied = {int(r["version"]) for r in rows}
    newly_applied: list[int] = []
    try:
        for version, name, fn in MIGRATIONS:
            if version in applied:
                continue
            with conn:
                fn(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (version, name, datetime.now(UTC).isoformat()),
                )
            newly_applied.append(version)
    except sqlite3.Error as exc:
        raise DatabaseError(f"Database migration failed: {exc}") from exc
    return newly_applied


def current_schema_version(conn: sqlite3.Connection) -> int:
    """Return latest applied migration version, or 0 if uninitialized."""
    exists = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
    ).fetchone()
    if not exists:
        return 0
    row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
    return int(row["v"]) if row and row["v"] is not None else 0
