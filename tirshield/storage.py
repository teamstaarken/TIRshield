"""SQLite persistence layer and hash-chained append-only audit log for TIRshield."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from tirshield.models import (
    ArtifactRecord,
    EngagementRecord,
    FindingStatus,
    JobRecord,
    JobStatus,
    RunRecord,
    RunStatus,
    SEVERITY_RANK,
    UnifiedFinding,
    utc_now_iso,
)
from tirshield.security import redact_secrets, sha256_text

SCHEMA_VERSION = 1

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    client TEXT NOT NULL,
    scope_summary TEXT NOT NULL DEFAULT '',
    authorized INTEGER NOT NULL DEFAULT 0,
    auth_reference TEXT NOT NULL DEFAULT '',
    offline_mode INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    original_name TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    extension TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    detected_kind TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    prompt TEXT NOT NULL,
    offline_mode INTEGER NOT NULL DEFAULT 1,
    authorized INTEGER NOT NULL DEFAULT 0,
    selected_engines_json TEXT NOT NULL,
    routing_plan_json TEXT NOT NULL,
    workflow_plan_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    ai_summary TEXT NOT NULL DEFAULT '',
    ai_provider TEXT NOT NULL DEFAULT '',
    total_findings INTEGER NOT NULL DEFAULT 0,
    severity_counts_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    engine_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    phase INTEGER NOT NULL DEFAULT 3,
    phase_label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    worker_node TEXT NOT NULL DEFAULT 'local',
    command_preview TEXT NOT NULL DEFAULT '',
    exit_code INTEGER,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0,
    stdout_tail TEXT NOT NULL DEFAULT '',
    stderr_tail TEXT NOT NULL DEFAULT '',
    report_paths_json TEXT NOT NULL DEFAULT '[]',
    error_message TEXT NOT NULL DEFAULT '',
    started_at TEXT,
    completed_at TEXT,
    FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    uid TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    engine_id TEXT NOT NULL,
    engine_finding_id TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss_score REAL,
    status TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    asset TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    compliance_refs_json TEXT NOT NULL DEFAULT '[]',
    correlated_engines_json TEXT NOT NULL DEFAULT '[]',
    evidence_hash TEXT NOT NULL DEFAULT '',
    raw_source_file TEXT NOT NULL DEFAULT '',
    analyst_note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, uid),
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_artifacts_eng ON artifacts(engagement_id);
CREATE INDEX IF NOT EXISTS idx_runs_eng ON runs(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_run ON jobs(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
"""


class TIRshieldStorage:
    """Thread-safe SQLite repository plus SHA-256 hash-chained audit trail."""

    def __init__(self, db_path: Path, audit_log_path: Path | None = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_log_path = Path(audit_log_path) if audit_log_path else self.db_path.parent / "audit.jsonl"
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._audit_lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Idempotent column migrations for existing DB files
            run_cols = {r["name"] for r in conn.execute("PRAGMA table_info(runs)").fetchall()}
            if "workflow_plan_json" not in run_cols:
                conn.execute("ALTER TABLE runs ADD COLUMN workflow_plan_json TEXT NOT NULL DEFAULT '{}'")
            job_cols = {r["name"] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
            if "phase" not in job_cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN phase INTEGER NOT NULL DEFAULT 3")
            if "phase_label" not in job_cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN phase_label TEXT NOT NULL DEFAULT ''")
            finding_cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
            for col_name, col_def in (
                ("occurrence_count", "INTEGER NOT NULL DEFAULT 1"),
                ("affected_locations_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("poc_preconditions", "TEXT NOT NULL DEFAULT ''"),
                ("poc_command", "TEXT NOT NULL DEFAULT ''"),
                ("poc_expected", "TEXT NOT NULL DEFAULT ''"),
                ("poc_observed", "TEXT NOT NULL DEFAULT ''"),
                ("reproduction_sequence_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("retest_procedure", "TEXT NOT NULL DEFAULT ''"),
                ("remediation_example", "TEXT NOT NULL DEFAULT ''"),
                ("confidence", "TEXT NOT NULL DEFAULT ''"),
                ("rule_version", "TEXT NOT NULL DEFAULT ''"),
                ("artifact_kind", "TEXT NOT NULL DEFAULT ''"),
                ("cvss_vector", "TEXT NOT NULL DEFAULT ''"),
                ("fingerprint", "TEXT NOT NULL DEFAULT ''"),
                ("severity_rationale", "TEXT NOT NULL DEFAULT ''"),
                ("source_to_sink", "TEXT NOT NULL DEFAULT ''"),
                ("security_controls_observed", "TEXT NOT NULL DEFAULT ''"),
                ("lifecycle_status", "TEXT NOT NULL DEFAULT ''"),
                ("owner", "TEXT NOT NULL DEFAULT ''"),
                ("target_date", "TEXT NOT NULL DEFAULT ''"),
                ("references_json", "TEXT NOT NULL DEFAULT '[]'"),
            ):
                if col_name not in finding_cols:
                    conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def}")
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )

    def schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
            return int(row["value"]) if row else 0

    # --- Hash-chained audit log ---
    def append_audit(self, event_type: str, payload: dict[str, Any]) -> str:
        safe_payload = json.loads(redact_secrets(json.dumps(payload, default=str)))
        with self._audit_lock:
            prev_hash = "0" * 64
            if self.audit_log_path.exists():
                lines = [ln for ln in self.audit_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                if lines:
                    try:
                        prev_hash = json.loads(lines[-1]).get("entry_hash", prev_hash)
                    except json.JSONDecodeError:
                        prev_hash = "0" * 64
            entry: dict[str, Any] = {
                "timestamp": utc_now_iso(),
                "event_type": event_type,
                "payload": safe_payload,
                "prev_hash": prev_hash,
            }
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            entry_hash = sha256_text(canonical)
            entry["entry_hash"] = entry_hash
            with self.audit_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
            return entry_hash

    def verify_audit_chain(self) -> tuple[bool, int]:
        if not self.audit_log_path.exists():
            return True, 0
        lines = [ln for ln in self.audit_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        expected_prev = "0" * 64
        for idx, line in enumerate(lines, start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, idx
            recorded_hash = entry.pop("entry_hash", "")
            if entry.get("prev_hash") != expected_prev:
                return False, idx
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            if sha256_text(canonical) != recorded_hash:
                return False, idx
            expected_prev = recorded_hash
        return True, len(lines)

    # --- Engagements ---
    def create_engagement(
        self,
        *,
        name: str,
        client: str = "Authorized Client",
        scope_summary: str = "",
        authorized: bool = False,
        auth_reference: str = "",
        offline_mode: bool = True,
        engagement_id: str | None = None,
    ) -> EngagementRecord:
        now = utc_now_iso()
        rec = EngagementRecord(
            id=engagement_id or f"ENG-{uuid.uuid4().hex[:8].upper()}",
            name=name.strip(),
            client=client.strip() or "Authorized Client",
            scope_summary=scope_summary.strip(),
            authorized=authorized,
            auth_reference=auth_reference.strip(),
            offline_mode=offline_mode,
            created_at=now,
            updated_at=now,
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO engagements(id, name, client, scope_summary, authorized, auth_reference, offline_mode, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.id,
                    rec.name,
                    rec.client,
                    rec.scope_summary,
                    int(rec.authorized),
                    rec.auth_reference,
                    int(rec.offline_mode),
                    rec.created_at,
                    rec.updated_at,
                ),
            )
        self.append_audit("engagement_created", {"engagement_id": rec.id, "client": rec.client, "offline_mode": rec.offline_mode})
        return rec

    def get_engagement(self, engagement_id: str) -> EngagementRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
            return self._row_to_engagement(row) if row else None

    def list_engagements(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT e.*,
                       (SELECT COUNT(*) FROM findings f WHERE f.engagement_id = e.id) AS finding_count,
                       (SELECT COUNT(*) FROM runs r WHERE r.engagement_id = e.id) AS run_count,
                       (SELECT COUNT(*) FROM artifacts a WHERE a.engagement_id = e.id) AS artifact_count
                FROM engagements e
                ORDER BY e.updated_at DESC
                """
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = self._row_to_engagement(r).model_dump()
                d["finding_count"] = r["finding_count"]
                d["run_count"] = r["run_count"]
                d["artifact_count"] = r["artifact_count"]
                out.append(d)
            return out

    def update_engagement(self, engagement_id: str, **updates: Any) -> EngagementRecord | None:
        current = self.get_engagement(engagement_id)
        if not current:
            return None
        allowed = {"name", "client", "scope_summary", "authorized", "auth_reference", "offline_mode"}
        data = current.model_dump()
        for k, v in updates.items():
            if k in allowed and v is not None:
                data[k] = v
        data["updated_at"] = utc_now_iso()
        updated = EngagementRecord(**data)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE engagements
                SET name=?, client=?, scope_summary=?, authorized=?, auth_reference=?, offline_mode=?, updated_at=?
                WHERE id=?
                """,
                (
                    updated.name,
                    updated.client,
                    updated.scope_summary,
                    int(updated.authorized),
                    updated.auth_reference,
                    int(updated.offline_mode),
                    updated.updated_at,
                    engagement_id,
                ),
            )
        return updated

    def delete_engagement(self, engagement_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM engagements WHERE id=?", (engagement_id,))
            deleted = cur.rowcount > 0
        if deleted:
            self.append_audit("engagement_deleted", {"engagement_id": engagement_id})
        return deleted

    def _row_to_engagement(self, row: sqlite3.Row) -> EngagementRecord:
        return EngagementRecord(
            id=row["id"],
            name=row["name"],
            client=row["client"],
            scope_summary=row["scope_summary"],
            authorized=bool(row["authorized"]),
            auth_reference=row["auth_reference"],
            offline_mode=bool(row["offline_mode"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    # --- Artifacts ---
    def add_artifact(self, artifact: ArtifactRecord) -> ArtifactRecord:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO artifacts(id, engagement_id, original_name, stored_path, extension, size_bytes, sha256, detected_kind, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact.id,
                    artifact.engagement_id,
                    artifact.original_name,
                    artifact.stored_path,
                    artifact.extension,
                    artifact.size_bytes,
                    artifact.sha256,
                    artifact.detected_kind,
                    artifact.created_at,
                ),
            )
            conn.execute("UPDATE engagements SET updated_at=? WHERE id=?", (utc_now_iso(), artifact.engagement_id))
        self.append_audit(
            "artifact_uploaded",
            {
                "engagement_id": artifact.engagement_id,
                "artifact_id": artifact.id,
                "name": artifact.original_name,
                "sha256": artifact.sha256,
                "kind": artifact.detected_kind,
            },
        )
        return artifact

    def list_artifacts(self, engagement_id: str) -> list[ArtifactRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM artifacts WHERE engagement_id=? ORDER BY created_at DESC",
                (engagement_id,),
            ).fetchall()
            return [ArtifactRecord(**dict(r)) for r in rows]

    def get_artifacts_by_ids(self, engagement_id: str, artifact_ids: list[str]) -> list[ArtifactRecord]:
        if not artifact_ids:
            return []
        placeholders = ",".join("?" for _ in artifact_ids)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM artifacts WHERE engagement_id=? AND id IN ({placeholders})",
                [engagement_id, *artifact_ids],
            ).fetchall()
            return [ArtifactRecord(**dict(r)) for r in rows]

    # --- Runs & Jobs ---
    def create_run(self, run: RunRecord) -> RunRecord:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs(id, engagement_id, prompt, offline_mode, authorized, selected_engines_json, routing_plan_json, workflow_plan_json, status, ai_summary, ai_provider, total_findings, severity_counts_json, created_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.id,
                    run.engagement_id,
                    redact_secrets(run.prompt),
                    int(run.offline_mode),
                    int(run.authorized),
                    json.dumps(run.selected_engines),
                    json.dumps(run.routing_plan),
                    json.dumps(run.workflow_plan),
                    run.status.value,
                    run.ai_summary,
                    run.ai_provider,
                    run.total_findings,
                    json.dumps(run.severity_counts),
                    run.created_at,
                    run.completed_at,
                ),
            )
            conn.execute("UPDATE engagements SET updated_at=? WHERE id=?", (utc_now_iso(), run.engagement_id))
        self.append_audit(
            "run_created",
            {
                "run_id": run.id,
                "engagement_id": run.engagement_id,
                "engines": run.selected_engines,
                "offline_mode": run.offline_mode,
            },
        )
        return run

    def update_run(
        self,
        run_id: str,
        *,
        status: RunStatus | None = None,
        ai_summary: str | None = None,
        ai_provider: str | None = None,
        total_findings: int | None = None,
        severity_counts: dict[str, int] | None = None,
        completed_at: str | None = None,
    ) -> None:
        sets: list[str] = []
        params: list[Any] = []
        if status is not None:
            sets.append("status=?")
            params.append(status.value)
        if ai_summary is not None:
            sets.append("ai_summary=?")
            params.append(ai_summary)
        if ai_provider is not None:
            sets.append("ai_provider=?")
            params.append(ai_provider)
        if total_findings is not None:
            sets.append("total_findings=?")
            params.append(total_findings)
        if severity_counts is not None:
            sets.append("severity_counts_json=?")
            params.append(json.dumps(severity_counts))
        if completed_at is not None:
            sets.append("completed_at=?")
            params.append(completed_at)
        if not sets:
            return
        params.append(run_id)
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE runs SET {', '.join(sets)} WHERE id=?", params)

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            return self._row_to_run(row) if row else None

    def list_runs(self, engagement_id: str) -> list[RunRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs WHERE engagement_id=? ORDER BY created_at DESC",
                (engagement_id,),
            ).fetchall()
            return [self._row_to_run(r) for r in rows]

    def _row_to_run(self, row: sqlite3.Row) -> RunRecord:
        return RunRecord(
            id=row["id"],
            engagement_id=row["engagement_id"],
            prompt=row["prompt"],
            offline_mode=bool(row["offline_mode"]),
            authorized=bool(row["authorized"]),
            selected_engines=json.loads(row["selected_engines_json"]),
            routing_plan=json.loads(row["routing_plan_json"]),
            workflow_plan=json.loads(row["workflow_plan_json"]) if "workflow_plan_json" in row.keys() and row["workflow_plan_json"] else {},
            status=RunStatus(row["status"]),
            ai_summary=row["ai_summary"],
            ai_provider=row["ai_provider"],
            total_findings=row["total_findings"],
            severity_counts=json.loads(row["severity_counts_json"]),
            created_at=row["created_at"],
            completed_at=row["completed_at"],
        )

    def create_job(self, job: JobRecord) -> JobRecord:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs(id, run_id, engagement_id, engine_id, display_name, phase, phase_label, status, worker_node, command_preview, exit_code, duration_ms, finding_count, stdout_tail, stderr_tail, report_paths_json, error_message, started_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job.id,
                    job.run_id,
                    job.engagement_id,
                    job.engine_id,
                    job.display_name,
                    job.phase,
                    job.phase_label,
                    job.status.value,
                    job.worker_node,
                    job.command_preview,
                    job.exit_code,
                    job.duration_ms,
                    job.finding_count,
                    job.stdout_tail,
                    job.stderr_tail,
                    json.dumps(job.report_paths),
                    job.error_message,
                    job.started_at,
                    job.completed_at,
                ),
            )
        return job

    def update_job(self, job: JobRecord) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status=?, worker_node=?, command_preview=?, exit_code=?, duration_ms=?, finding_count=?, stdout_tail=?, stderr_tail=?, report_paths_json=?, error_message=?, started_at=?, completed_at=?
                WHERE id=?
                """,
                (
                    job.status.value,
                    job.worker_node,
                    job.command_preview,
                    job.exit_code,
                    job.duration_ms,
                    job.finding_count,
                    job.stdout_tail,
                    job.stderr_tail,
                    json.dumps(job.report_paths),
                    job.error_message,
                    job.started_at,
                    job.completed_at,
                    job.id,
                ),
            )

    def list_jobs(self, run_id: str) -> list[JobRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM jobs WHERE run_id=? ORDER BY phase, engine_id", (run_id,)).fetchall()
            return [
                JobRecord(
                    id=r["id"],
                    run_id=r["run_id"],
                    engagement_id=r["engagement_id"],
                    engine_id=r["engine_id"],
                    display_name=r["display_name"],
                    phase=int(r["phase"]) if "phase" in r.keys() and r["phase"] is not None else 3,
                    phase_label=str(r["phase_label"]) if "phase_label" in r.keys() and r["phase_label"] else "",
                    status=JobStatus(r["status"]),
                    worker_node=r["worker_node"],
                    command_preview=r["command_preview"],
                    exit_code=r["exit_code"],
                    duration_ms=r["duration_ms"],
                    finding_count=r["finding_count"],
                    stdout_tail=r["stdout_tail"],
                    stderr_tail=r["stderr_tail"],
                    report_paths=json.loads(r["report_paths_json"]),
                    error_message=r["error_message"],
                    started_at=r["started_at"],
                    completed_at=r["completed_at"],
                )
                for r in rows
            ]

    # --- Findings ---
    def upsert_findings(self, findings: list[UnifiedFinding]) -> int:
        if not findings:
            return 0
        with self._lock, self._connect() as conn:
            for f in findings:
                existing = conn.execute(
                    "SELECT status, analyst_note, correlated_engines_json FROM findings WHERE engagement_id=? AND uid=?",
                    (f.engagement_id, f.uid),
                ).fetchone()
                if existing:
                    merged_engines = sorted(set(json.loads(existing["correlated_engines_json"])) | set(f.correlated_engines) | {f.engine_id})
                    conn.execute(
                        """
                        UPDATE findings
                        SET correlated_engines_json=?, evidence=?, description=?,
                            occurrence_count=?, affected_locations_json=?,
                            poc_preconditions=?, poc_command=?, poc_expected=?, poc_observed=?,
                            reproduction_sequence_json=?, retest_procedure=?, remediation_example=?,
                            confidence=?, rule_version=?, artifact_kind=?, cvss_vector=?, fingerprint=?, severity_rationale=?,
                            source_to_sink=?, security_controls_observed=?, lifecycle_status=?,
                            owner=?, target_date=?, references_json=?
                        WHERE engagement_id=? AND uid=?
                        """,
                        (
                            json.dumps(merged_engines), f.evidence, f.description,
                            f.occurrence_count, json.dumps(f.affected_locations),
                            f.poc_preconditions, f.poc_command, f.poc_expected, f.poc_observed,
                            json.dumps(f.reproduction_sequence), f.retest_procedure, f.remediation_example,
                            f.confidence, f.rule_version, f.artifact_kind, f.cvss_vector, f.fingerprint, f.severity_rationale,
                            f.source_to_sink, f.security_controls_observed, f.lifecycle_status,
                            f.owner, f.target_date, json.dumps(f.references),
                            f.engagement_id, f.uid,
                        ),
                    )
                else:
                    engines = sorted(set(f.correlated_engines) | {f.engine_id})
                    conn.execute(
                        """
                        INSERT INTO findings(
                            uid, engagement_id, run_id, job_id, engine_id, engine_finding_id, title, severity,
                            cvss_score, status, category, asset, location, description, evidence, remediation,
                            cwe_ids_json, compliance_refs_json, correlated_engines_json,
                            occurrence_count, affected_locations_json,
                            poc_preconditions, poc_command, poc_expected, poc_observed,
                            reproduction_sequence_json, retest_procedure, remediation_example,
                            confidence, rule_version, artifact_kind, cvss_vector, fingerprint, severity_rationale,
                            source_to_sink, security_controls_observed, lifecycle_status, owner, target_date, references_json,
                            evidence_hash, raw_source_file, analyst_note, created_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f.uid, f.engagement_id, f.run_id, f.job_id, f.engine_id, f.engine_finding_id,
                            f.title, f.severity.value, f.cvss_score, f.status.value, f.category, f.asset,
                            f.location, f.description, f.evidence, f.remediation,
                            json.dumps(f.cwe_ids), json.dumps(f.compliance_refs), json.dumps(engines),
                            f.occurrence_count, json.dumps(f.affected_locations),
                            f.poc_preconditions, f.poc_command, f.poc_expected, f.poc_observed,
                            json.dumps(f.reproduction_sequence), f.retest_procedure, f.remediation_example,
                            f.confidence, f.rule_version, f.artifact_kind, f.cvss_vector, f.fingerprint, f.severity_rationale,
                            f.source_to_sink, f.security_controls_observed, f.lifecycle_status, f.owner, f.target_date, json.dumps(f.references),
                            f.evidence_hash, f.raw_source_file, f.analyst_note, f.created_at,
                        ),
                    )
        return len(findings)

    def list_findings(
        self,
        engagement_id: str,
        *,
        run_id: str | None = None,
        severity: str | None = None,
        engine_id: str | None = None,
        status: str | None = None,
    ) -> list[UnifiedFinding]:
        clauses = ["engagement_id=?"]
        params: list[Any] = [engagement_id]
        if run_id:
            clauses.append("run_id=?")
            params.append(run_id)
        if severity:
            clauses.append("severity=?")
            params.append(severity)
        if engine_id:
            clauses.append("engine_id=?")
            params.append(engine_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        sql = f"SELECT * FROM findings WHERE {' AND '.join(clauses)}"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        findings = [self._row_to_finding(r) for r in rows]
        findings.sort(key=lambda x: (-SEVERITY_RANK.get(x.severity.value, 0), x.engine_id, x.title))
        return findings

    def update_finding_status(
        self,
        engagement_id: str,
        uid: str,
        status: FindingStatus,
        analyst_note: str | None = None,
    ) -> UnifiedFinding | None:
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM findings WHERE engagement_id=? AND uid=?",
                (engagement_id, uid),
            ).fetchone()
            if not existing:
                return None
            note = redact_secrets(analyst_note) if analyst_note is not None else existing["analyst_note"]
            conn.execute(
                "UPDATE findings SET status=?, analyst_note=? WHERE engagement_id=? AND uid=?",
                (status.value, note, engagement_id, uid),
            )
            updated = conn.execute(
                "SELECT * FROM findings WHERE engagement_id=? AND uid=?",
                (engagement_id, uid),
            ).fetchone()
        self.append_audit(
            "finding_triaged",
            {"engagement_id": engagement_id, "uid": uid, "status": status.value},
        )
        return self._row_to_finding(updated) if updated else None

    def _row_to_finding(self, row: sqlite3.Row) -> UnifiedFinding:
        keys = set(row.keys())
        return UnifiedFinding(
            uid=row["uid"],
            engagement_id=row["engagement_id"],
            run_id=row["run_id"],
            job_id=row["job_id"],
            engine_id=row["engine_id"],
            engine_finding_id=row["engine_finding_id"],
            title=row["title"],
            severity=row["severity"],
            cvss_score=row["cvss_score"],
            status=row["status"],
            category=row["category"],
            asset=row["asset"],
            location=row["location"],
            description=row["description"],
            evidence=row["evidence"],
            remediation=row["remediation"],
            cwe_ids=json.loads(row["cwe_ids_json"]),
            compliance_refs=json.loads(row["compliance_refs_json"]),
            correlated_engines=json.loads(row["correlated_engines_json"]),
            occurrence_count=int(row["occurrence_count"]) if "occurrence_count" in keys and row["occurrence_count"] else 1,
            affected_locations=json.loads(row["affected_locations_json"]) if "affected_locations_json" in keys and row["affected_locations_json"] else [],
            poc_preconditions=str(row["poc_preconditions"]) if "poc_preconditions" in keys and row["poc_preconditions"] else "",
            poc_command=str(row["poc_command"]) if "poc_command" in keys and row["poc_command"] else "",
            poc_expected=str(row["poc_expected"]) if "poc_expected" in keys and row["poc_expected"] else "",
            poc_observed=str(row["poc_observed"]) if "poc_observed" in keys and row["poc_observed"] else "",
            reproduction_sequence=json.loads(row["reproduction_sequence_json"]) if "reproduction_sequence_json" in keys and row["reproduction_sequence_json"] else [],
            retest_procedure=str(row["retest_procedure"]) if "retest_procedure" in keys and row["retest_procedure"] else "",
            remediation_example=str(row["remediation_example"]) if "remediation_example" in keys and row["remediation_example"] else "",
            confidence=str(row["confidence"]) if "confidence" in keys and row["confidence"] else "",
            rule_version=str(row["rule_version"]) if "rule_version" in keys and row["rule_version"] else "",
            artifact_kind=str(row["artifact_kind"]) if "artifact_kind" in keys and row["artifact_kind"] else "",
            cvss_vector=str(row["cvss_vector"]) if "cvss_vector" in keys and row["cvss_vector"] else "",
            fingerprint=str(row["fingerprint"]) if "fingerprint" in keys and row["fingerprint"] else "",
            severity_rationale=str(row["severity_rationale"]) if "severity_rationale" in keys and row["severity_rationale"] else "",
            source_to_sink=str(row["source_to_sink"]) if "source_to_sink" in keys and row["source_to_sink"] else "",
            security_controls_observed=str(row["security_controls_observed"]) if "security_controls_observed" in keys and row["security_controls_observed"] else "",
            lifecycle_status=str(row["lifecycle_status"]) if "lifecycle_status" in keys and row["lifecycle_status"] else "",
            owner=str(row["owner"]) if "owner" in keys and row["owner"] else "",
            target_date=str(row["target_date"]) if "target_date" in keys and row["target_date"] else "",
            references=json.loads(row["references_json"]) if "references_json" in keys and row["references_json"] else [],
            evidence_hash=row["evidence_hash"],
            raw_source_file=row["raw_source_file"],
            analyst_note=row["analyst_note"],
            created_at=row["created_at"],
        )

    def severity_breakdown(self, findings: list[UnifiedFinding]) -> dict[str, int]:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts
