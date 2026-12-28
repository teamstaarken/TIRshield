"""Versioned SQLite persistence layer for engagements, inventory, findings, evidence, CVE intel, and retests."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .models import (
    DiscoveryAsset,
    EngagementRecord,
    EvidenceItem,
    Finding,
    RetestStatus,
    TargetAsset,
    utc_now_iso,
)
from .secrets import SecretRedactor, _restrict_file_permissions

DB_SCHEMA_VERSION = 2
DEFAULT_DB_PATH = Path.home() / ".tirdb" / "tirdb.db"


class TIRdbStorage:
    """Thread-safe, versioned local SQLite database using strictly parameterized SQL."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or os.environ.get("TIRDB_DB_PATH", DEFAULT_DB_PATH))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        _restrict_file_permissions(self.db_path)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS engagements (
                    engagement_id TEXT PRIMARY KEY,
                    client_name TEXT NOT NULL,
                    project_name TEXT NOT NULL,
                    tester_name TEXT NOT NULL,
                    start_date TEXT NOT NULL,
                    end_date TEXT NOT NULL,
                    authorized_targets_json TEXT NOT NULL,
                    approved_database_types_json TEXT NOT NULL,
                    assessment_type TEXT NOT NULL,
                    testing_restrictions_json TEXT NOT NULL,
                    evidence_directory TEXT NOT NULL,
                    assessment_status TEXT NOT NULL,
                    report_version TEXT NOT NULL,
                    authorization_confirmed INTEGER NOT NULL DEFAULT 0,
                    environment TEXT NOT NULL DEFAULT 'staging',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS targets (
                    target_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER,
                    database_type TEXT NOT NULL,
                    database_name TEXT NOT NULL,
                    instance_name TEXT NOT NULL,
                    secret_ref TEXT NOT NULL,
                    username TEXT NOT NULL,
                    auth_profile TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS discovered_databases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    target_host TEXT NOT NULL,
                    database_type TEXT NOT NULL,
                    version TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    service_status TEXT NOT NULL,
                    exposure TEXT NOT NULL,
                    authentication TEXT NOT NULL,
                    risk TEXT NOT NULL,
                    instance_name TEXT NOT NULL,
                    banner TEXT NOT NULL,
                    tls_supported INTEGER NOT NULL,
                    tls_required INTEGER NOT NULL,
                    metadata_json TEXT NOT NULL,
                    discovered_at TEXT NOT NULL,
                    UNIQUE(engagement_id, target_host, port, database_type),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS execution_history (
                    run_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    modules_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    tests_passed INTEGER NOT NULL DEFAULT 0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    tests_skipped INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0,
                    checkpoint_json TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT NOT NULL,
                    engagement_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    cwe TEXT NOT NULL,
                    database_type TEXT NOT NULL,
                    database_version TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    database_name TEXT NOT NULL,
                    affected_component TEXT NOT NULL,
                    retest_status TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (engagement_id, finding_id),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS evidence_metadata (
                    evidence_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    tester_name TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS cve_intelligence (
                    cve_id TEXT PRIMARY KEY,
                    engine TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    title TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS eol_policies (
                    engine TEXT NOT NULL,
                    branch TEXT NOT NULL,
                    eol_date TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (engine, branch)
                );

                CREATE TABLE IF NOT EXISTS intel_update_history (
                    update_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    bundle_version TEXT NOT NULL,
                    records_added INTEGER NOT NULL DEFAULT 0,
                    signature_verified INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS remediation_updates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS retest_history (
                    retest_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    verification_summary TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    tester_name TEXT NOT NULL,
                    executed_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS report_history (
                    report_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    report_type TEXT NOT NULL,
                    report_format TEXT NOT NULL,
                    output_path TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    generated_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS manual_checks (
                    check_id TEXT NOT NULL,
                    engagement_id TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    steps_json TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    tester_name TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (engagement_id, check_id),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );
                """
            )
            cur = conn.execute("SELECT version FROM schema_migrations WHERE version = ?", (DB_SCHEMA_VERSION,))
            if cur.fetchone() is None:
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (DB_SCHEMA_VERSION, utc_now_iso()),
                )

    def get_schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            return int(row["v"]) if row and row["v"] is not None else 0

    # --- Engagements ---

    def save_engagement(self, engagement: EngagementRecord) -> EngagementRecord:
        engagement.updated_at = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO engagements (
                    engagement_id, client_name, project_name, tester_name, start_date, end_date,
                    authorized_targets_json, approved_database_types_json, assessment_type,
                    testing_restrictions_json, evidence_directory, assessment_status, report_version,
                    authorization_confirmed, environment, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    client_name=excluded.client_name,
                    project_name=excluded.project_name,
                    tester_name=excluded.tester_name,
                    start_date=excluded.start_date,
                    end_date=excluded.end_date,
                    authorized_targets_json=excluded.authorized_targets_json,
                    approved_database_types_json=excluded.approved_database_types_json,
                    assessment_type=excluded.assessment_type,
                    testing_restrictions_json=excluded.testing_restrictions_json,
                    evidence_directory=excluded.evidence_directory,
                    assessment_status=excluded.assessment_status,
                    report_version=excluded.report_version,
                    authorization_confirmed=excluded.authorization_confirmed,
                    environment=excluded.environment,
                    updated_at=excluded.updated_at
                """,
                (
                    engagement.engagement_id,
                    engagement.client_name,
                    engagement.project_name,
                    engagement.tester_name,
                    engagement.start_date,
                    engagement.end_date,
                    json.dumps(engagement.authorized_targets),
                    json.dumps(engagement.approved_database_types),
                    engagement.assessment_type.value,
                    json.dumps(engagement.testing_restrictions),
                    engagement.evidence_directory,
                    engagement.assessment_status,
                    engagement.report_version,
                    1 if engagement.authorization_confirmed else 0,
                    engagement.environment,
                    engagement.created_at,
                    engagement.updated_at,
                ),
            )
        return engagement

    def get_engagement(self, engagement_id: str) -> EngagementRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM engagements WHERE engagement_id = ?", (engagement_id,)
            ).fetchone()
            if row is None:
                return None
            return self._row_to_engagement(row)

    def list_engagements(self) -> list[EngagementRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM engagements ORDER BY created_at DESC").fetchall()
            return [self._row_to_engagement(r) for r in rows]

    @staticmethod
    def _row_to_engagement(row: sqlite3.Row) -> EngagementRecord:
        return EngagementRecord(
            engagement_id=row["engagement_id"],
            client_name=row["client_name"],
            project_name=row["project_name"],
            tester_name=row["tester_name"],
            start_date=row["start_date"],
            end_date=row["end_date"],
            authorized_targets=json.loads(row["authorized_targets_json"]),
            approved_database_types=json.loads(row["approved_database_types_json"]),
            assessment_type=row["assessment_type"],
            testing_restrictions=json.loads(row["testing_restrictions_json"]),
            evidence_directory=row["evidence_directory"],
            assessment_status=row["assessment_status"],
            report_version=row["report_version"],
            authorization_confirmed=bool(row["authorization_confirmed"]),
            environment=row["environment"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    # --- Targets ---

    def save_target(self, target: TargetAsset) -> TargetAsset:
        sanitized = target.model_copy(deep=True)
        sanitized.notes = SecretRedactor.redact_text(sanitized.notes)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO targets (
                    target_id, engagement_id, host, port, database_type, database_name,
                    instance_name, secret_ref, username, auth_profile, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_id) DO UPDATE SET
                    port=excluded.port,
                    database_type=excluded.database_type,
                    database_name=excluded.database_name,
                    instance_name=excluded.instance_name,
                    secret_ref=excluded.secret_ref,
                    username=excluded.username,
                    auth_profile=excluded.auth_profile,
                    payload_json=excluded.payload_json
                """,
                (
                    sanitized.target_id,
                    sanitized.engagement_id,
                    sanitized.host,
                    sanitized.port,
                    sanitized.database_type,
                    sanitized.database_name,
                    sanitized.instance_name,
                    sanitized.secret_ref,
                    sanitized.username,
                    sanitized.auth_profile.value,
                    sanitized.model_dump_json(),
                    utc_now_iso(),
                ),
            )
        return sanitized

    def list_targets(self, engagement_id: str) -> list[TargetAsset]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM targets WHERE engagement_id = ? ORDER BY created_at ASC",
                (engagement_id,),
            ).fetchall()
            return [TargetAsset.model_validate_json(r["payload_json"]) for r in rows]

    # --- Discovered Databases ---

    def save_discovered_databases(self, engagement_id: str, assets: list[DiscoveryAsset]) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            for asset in assets:
                conn.execute(
                    """
                    INSERT INTO discovered_databases (
                        engagement_id, target_host, database_type, version, port, service_status,
                        exposure, authentication, risk, instance_name, banner, tls_supported,
                        tls_required, metadata_json, discovered_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, target_host, port, database_type) DO UPDATE SET
                        version=excluded.version,
                        service_status=excluded.service_status,
                        exposure=excluded.exposure,
                        authentication=excluded.authentication,
                        risk=excluded.risk,
                        instance_name=excluded.instance_name,
                        banner=excluded.banner,
                        tls_supported=excluded.tls_supported,
                        tls_required=excluded.tls_required,
                        metadata_json=excluded.metadata_json,
                        discovered_at=excluded.discovered_at
                    """,
                    (
                        engagement_id,
                        asset.target_host,
                        asset.database_type,
                        asset.version,
                        asset.port,
                        asset.service_status.value,
                        asset.exposure.value,
                        asset.authentication.value,
                        asset.risk,
                        asset.instance_name,
                        SecretRedactor.redact_text(asset.banner),
                        1 if asset.tls_supported else 0,
                        1 if asset.tls_required else 0,
                        json.dumps(SecretRedactor.redact_mapping(asset.metadata)),
                        now,
                    ),
                )

    def list_discovered_databases(self, engagement_id: str) -> list[DiscoveryAsset]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM discovered_databases WHERE engagement_id = ? ORDER BY target_host, port",
                (engagement_id,),
            ).fetchall()
            return [
                DiscoveryAsset(
                    target_host=r["target_host"],
                    database_type=r["database_type"],
                    version=r["version"],
                    port=int(r["port"]),
                    service_status=r["service_status"],
                    exposure=r["exposure"],
                    authentication=r["authentication"],
                    risk=r["risk"],
                    instance_name=r["instance_name"],
                    banner=r["banner"],
                    tls_supported=bool(r["tls_supported"]),
                    tls_required=bool(r["tls_required"]),
                    metadata=json.loads(r["metadata_json"]),
                )
                for r in rows
            ]

    # --- Execution History & Checkpoints ---

    def save_execution_run(
        self,
        *,
        run_id: str,
        engagement_id: str,
        target: str,
        modules: list[str],
        status: str,
        tests_passed: int,
        findings_count: int,
        tests_skipped: int,
        errors_count: int,
        checkpoint: dict[str, Any],
        started_at: str,
        finished_at: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO execution_history (
                    run_id, engagement_id, target, modules_json, status, tests_passed,
                    findings_count, tests_skipped, errors_count, checkpoint_json, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    tests_passed=excluded.tests_passed,
                    findings_count=excluded.findings_count,
                    tests_skipped=excluded.tests_skipped,
                    errors_count=excluded.errors_count,
                    checkpoint_json=excluded.checkpoint_json,
                    finished_at=excluded.finished_at
                """,
                (
                    run_id,
                    engagement_id,
                    target,
                    json.dumps(modules),
                    status,
                    tests_passed,
                    findings_count,
                    tests_skipped,
                    errors_count,
                    json.dumps(checkpoint),
                    started_at,
                    finished_at,
                ),
            )

    def get_latest_execution(self, engagement_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM execution_history WHERE engagement_id = ? ORDER BY started_at DESC LIMIT 1",
                (engagement_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "run_id": row["run_id"],
                "engagement_id": row["engagement_id"],
                "target": row["target"],
                "modules": json.loads(row["modules_json"]),
                "status": row["status"],
                "tests_passed": row["tests_passed"],
                "findings_count": row["findings_count"],
                "tests_skipped": row["tests_skipped"],
                "errors_count": row["errors_count"],
                "checkpoint": json.loads(row["checkpoint_json"]),
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
            }

    def list_execution_history(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM execution_history WHERE engagement_id = ? ORDER BY started_at DESC",
                (engagement_id,),
            ).fetchall()
            return [
                {
                    "run_id": r["run_id"],
                    "target": r["target"],
                    "modules": json.loads(r["modules_json"]),
                    "status": r["status"],
                    "tests_passed": r["tests_passed"],
                    "findings_count": r["findings_count"],
                    "tests_skipped": r["tests_skipped"],
                    "errors_count": r["errors_count"],
                    "started_at": r["started_at"],
                    "finished_at": r["finished_at"],
                }
                for r in rows
            ]

    # --- Findings & Remediation ---

    def next_finding_number(self, engagement_id: str) -> int:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT finding_id FROM findings WHERE engagement_id = ?", (engagement_id,)
            ).fetchall()
            max_num = 0
            for r in rows:
                fid = str(r["finding_id"])
                if fid.startswith("TIRDB-"):
                    tail = fid.split("-")[-1]
                    if tail.isdigit():
                        max_num = max(max_num, int(tail))
            return max_num + 1

    def save_findings(self, engagement_id: str, findings: list[Finding], known_secrets: list[str] | None = None) -> None:
        with self._connect() as conn:
            for item in findings:
                clean = item.model_copy(deep=True)
                clean.engagement_id = engagement_id
                clean.evidence = SecretRedactor.redact_text(clean.evidence, known_secrets)
                clean.poc = SecretRedactor.redact_text(clean.poc, known_secrets)
                clean.description = SecretRedactor.redact_text(clean.description, known_secrets)
                clean.updated_at = utc_now_iso()
                conn.execute(
                    """
                    INSERT INTO findings (
                        finding_id, engagement_id, fingerprint, title, severity, cvss, cvss_score,
                        cwe, database_type, database_version, host, port, database_name,
                        affected_component, retest_status, validation_status, module_id,
                        payload_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, finding_id) DO UPDATE SET
                        title=excluded.title,
                        severity=excluded.severity,
                        cvss=excluded.cvss,
                        cvss_score=excluded.cvss_score,
                        cwe=excluded.cwe,
                        database_version=excluded.database_version,
                        retest_status=excluded.retest_status,
                        validation_status=excluded.validation_status,
                        payload_json=excluded.payload_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        clean.finding_id,
                        engagement_id,
                        clean.fingerprint,
                        clean.title,
                        clean.severity.value,
                        clean.cvss,
                        clean.cvss_score,
                        clean.cwe,
                        clean.database_type,
                        clean.database_version,
                        clean.host,
                        clean.port,
                        clean.database_name,
                        clean.affected_component,
                        clean.retest_status.value,
                        clean.validation_status.value,
                        clean.module_id,
                        clean.model_dump_json(),
                        clean.created_at,
                        clean.updated_at,
                    ),
                )

    def list_findings(self, engagement_id: str) -> list[Finding]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM findings WHERE engagement_id = ? ORDER BY cvss_score DESC, finding_id ASC",
                (engagement_id,),
            ).fetchall()
            return [Finding.model_validate_json(r["payload_json"]) for r in rows]

    def get_finding(self, engagement_id: str, finding_id: str) -> Finding | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM findings WHERE engagement_id = ? AND finding_id = ?",
                (engagement_id, finding_id),
            ).fetchone()
            return Finding.model_validate_json(row["payload_json"]) if row else None

    def update_finding_status(
        self,
        engagement_id: str,
        finding_id: str,
        new_status: RetestStatus,
        notes: str = "",
        updated_by: str = "Security Assessment Team",
    ) -> Finding:
        finding = self.get_finding(engagement_id, finding_id)
        if finding is None:
            raise KeyError(f"Finding '{finding_id}' not found in engagement '{engagement_id}'.")
        prev = finding.retest_status
        finding.retest_status = new_status
        finding.updated_at = utc_now_iso()
        self.save_findings(engagement_id, [finding])
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO remediation_updates (
                    engagement_id, finding_id, previous_status, new_status, notes, updated_by, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    engagement_id,
                    finding_id,
                    prev.value,
                    new_status.value,
                    SecretRedactor.redact_text(notes),
                    updated_by,
                    utc_now_iso(),
                ),
            )
        return finding

    def list_remediation_updates(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM remediation_updates WHERE engagement_id = ? ORDER BY updated_at DESC",
                (engagement_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Evidence ---

    def save_evidence(self, evidence: EvidenceItem) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_metadata (
                    evidence_id, engagement_id, finding_id, module_id, evidence_type, title,
                    file_path, sha256_hash, summary, tester_name, metadata_json, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(evidence_id) DO UPDATE SET
                    finding_id=excluded.finding_id,
                    file_path=excluded.file_path,
                    sha256_hash=excluded.sha256_hash,
                    summary=excluded.summary,
                    metadata_json=excluded.metadata_json
                """,
                (
                    evidence.evidence_id,
                    evidence.engagement_id,
                    evidence.finding_id,
                    evidence.module_id,
                    evidence.evidence_type,
                    evidence.title,
                    evidence.file_path,
                    evidence.sha256_hash,
                    SecretRedactor.redact_text(evidence.summary),
                    evidence.tester_name,
                    json.dumps(SecretRedactor.redact_mapping(evidence.metadata)),
                    evidence.captured_at,
                ),
            )

    def list_evidence(self, engagement_id: str) -> list[EvidenceItem]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_metadata WHERE engagement_id = ? ORDER BY captured_at ASC",
                (engagement_id,),
            ).fetchall()
            return [
                EvidenceItem(
                    evidence_id=r["evidence_id"],
                    engagement_id=r["engagement_id"],
                    finding_id=r["finding_id"],
                    module_id=r["module_id"],
                    evidence_type=r["evidence_type"],
                    title=r["title"],
                    file_path=r["file_path"],
                    sha256_hash=r["sha256_hash"],
                    summary=r["summary"],
                    tester_name=r["tester_name"],
                    metadata=json.loads(r["metadata_json"]),
                    captured_at=r["captured_at"],
                )
                for r in rows
            ]

    # --- Retest & Reports ---

    def record_retest(
        self,
        *,
        retest_id: str,
        engagement_id: str,
        finding_id: str,
        previous_status: RetestStatus,
        new_status: RetestStatus,
        verification_summary: str,
        evidence_id: str = "",
        tester_name: str = "Security Assessment Team",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO retest_history (
                    retest_id, engagement_id, finding_id, previous_status, new_status,
                    verification_summary, evidence_id, tester_name, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    retest_id,
                    engagement_id,
                    finding_id,
                    previous_status.value,
                    new_status.value,
                    SecretRedactor.redact_text(verification_summary),
                    evidence_id,
                    tester_name,
                    utc_now_iso(),
                ),
            )

    def list_retests(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM retest_history WHERE engagement_id = ? ORDER BY executed_at DESC",
                (engagement_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_report(
        self,
        *,
        report_id: str,
        engagement_id: str,
        report_type: str,
        report_format: str,
        output_path: str,
        sha256_hash: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO report_history (
                    report_id, engagement_id, report_type, report_format, output_path, sha256_hash, generated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (report_id, engagement_id, report_type, report_format, output_path, sha256_hash, utc_now_iso()),
            )

    def list_reports(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM report_history WHERE engagement_id = ? ORDER BY generated_at DESC",
                (engagement_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Manual checks ---

    def save_manual_check(
        self,
        *,
        engagement_id: str,
        check_id: str,
        module_id: str,
        title: str,
        steps: list[str],
        verdict: str,
        tester_name: str,
        notes: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO manual_checks (
                    check_id, engagement_id, module_id, title, steps_json, verdict, tester_name, notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, check_id) DO UPDATE SET
                    verdict=excluded.verdict,
                    tester_name=excluded.tester_name,
                    notes=excluded.notes,
                    updated_at=excluded.updated_at
                """,
                (
                    check_id,
                    engagement_id,
                    module_id,
                    title,
                    json.dumps(steps),
                    verdict,
                    tester_name,
                    SecretRedactor.redact_text(notes),
                    utc_now_iso(),
                ),
            )

    def list_manual_checks(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM manual_checks WHERE engagement_id = ? ORDER BY check_id",
                (engagement_id,),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["steps"] = json.loads(d.pop("steps_json"))
                out.append(d)
            return out

    # --- CVE Intelligence DB ---

    def upsert_cve_records(self, cves: list[dict[str, Any]], eol_policies: dict[str, list[dict[str, Any]]]) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            for item in cves:
                conn.execute(
                    """
                    INSERT INTO cve_intelligence (
                        cve_id, engine, severity, cvss_score, title, payload_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        engine=excluded.engine,
                        severity=excluded.severity,
                        cvss_score=excluded.cvss_score,
                        title=excluded.title,
                        payload_json=excluded.payload_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        item["cve_id"],
                        str(item.get("engine", "")).lower(),
                        str(item.get("severity", "Medium")),
                        float(item.get("cvss_score", 0.0)),
                        str(item.get("title", item["cve_id"])),
                        json.dumps(item),
                        now,
                    ),
                )
            for engine, branches in eol_policies.items():
                for branch in branches:
                    conn.execute(
                        """
                        INSERT INTO eol_policies (engine, branch, eol_date, status, payload_json)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(engine, branch) DO UPDATE SET
                            eol_date=excluded.eol_date,
                            status=excluded.status,
                            payload_json=excluded.payload_json
                        """,
                        (
                            engine.lower(),
                            str(branch["branch"]),
                            str(branch.get("eol_date", "")),
                            str(branch.get("status", "Unknown")),
                            json.dumps(branch),
                        ),
                    )

    def get_cve_records(self, engine: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if engine:
                rows = conn.execute(
                    "SELECT payload_json FROM cve_intelligence WHERE engine = ? ORDER BY cvss_score DESC",
                    (engine.lower(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT payload_json FROM cve_intelligence ORDER BY engine, cvss_score DESC"
                ).fetchall()
            return [json.loads(r["payload_json"]) for r in rows]

    def get_eol_policies(self, engine: str | None = None) -> dict[str, list[dict[str, Any]]]:
        with self._connect() as conn:
            if engine:
                rows = conn.execute(
                    "SELECT engine, payload_json FROM eol_policies WHERE engine = ?",
                    (engine.lower(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT engine, payload_json FROM eol_policies").fetchall()
            grouped: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                grouped.setdefault(r["engine"], []).append(json.loads(r["payload_json"]))
            return grouped

    def record_intel_update(
        self,
        *,
        update_id: str,
        source: str,
        bundle_version: str,
        records_added: int,
        signature_verified: bool,
        notes: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO intel_update_history (
                    update_id, source, bundle_version, records_added, signature_verified, notes, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    update_id,
                    source,
                    bundle_version,
                    records_added,
                    1 if signature_verified else 0,
                    notes,
                    utc_now_iso(),
                ),
            )

    def list_intel_updates(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM intel_update_history ORDER BY updated_at DESC LIMIT 100"
            ).fetchall()
            return [dict(r) for r in rows]
