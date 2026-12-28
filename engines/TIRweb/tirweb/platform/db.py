"""SQLite persistence layer for assessments, findings, triage, API assets, schedules, and RBAC users."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from .triage import compute_finding_fingerprint, deduplicate_findings

DEFAULT_DB_PATH = Path.home() / ".tirweb" / "tirweb.db"

TriageStatus = Literal[
    "OPEN",
    "CONFIRMED",
    "FALSE_POSITIVE",
    "RISK_ACCEPTED",
    "FIXED",
    "REOPENED",
]
RBACRole = Literal["admin", "analyst", "viewer"]


def hash_api_token(raw_token: str, salt: str | None = None) -> str:
    """Hash an API token using PBKDF2-HMAC-SHA256 for secure database storage."""
    actual_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", raw_token.encode("utf-8"), actual_salt.encode("utf-8"), 100_000)
    return f"{actual_salt}${digest.hex()}"


def verify_api_token(raw_token: str, stored_hash: str) -> bool:
    """Constant-time verification of a raw API token against a stored PBKDF2 hash."""
    if "$" not in stored_hash:
        return False
    salt, _ = stored_hash.split("$", 1)
    candidate = hash_api_token(raw_token, salt=salt)
    return hmac.compare_digest(candidate, stored_hash)


class TIRwebDatabase:
    """Persistent SQLite storage backend for TIRweb assessments, ASM inventory, triage, and schedules."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    environment TEXT NOT NULL DEFAULT 'staging',
                    profile TEXT NOT NULL DEFAULT 'core',
                    assessment_mode TEXT NOT NULL DEFAULT 'safe_active',
                    operator TEXT NOT NULL DEFAULT 'Security Assessment Team',
                    created_at TEXT NOT NULL,
                    conclusive_count INTEGER NOT NULL DEFAULT 0,
                    total_checks INTEGER NOT NULL DEFAULT 0,
                    summary_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_uid TEXT NOT NULL UNIQUE,
                    assessment_id INTEGER NOT NULL,
                    target TEXT NOT NULL,
                    environment TEXT NOT NULL DEFAULT 'staging',
                    check_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    finding_type TEXT NOT NULL DEFAULT 'VULNERABILITY',
                    endpoint TEXT,
                    method TEXT,
                    role TEXT,
                    cwe TEXT,
                    owasp_api TEXT,
                    evidence TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    request_evidence TEXT,
                    response_evidence TEXT,
                    reproduction TEXT,
                    triage_status TEXT NOT NULL DEFAULT 'OPEN',
                    justification TEXT DEFAULT '',
                    triaged_by TEXT DEFAULT '',
                    triaged_at TEXT DEFAULT '',
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    FOREIGN KEY (assessment_id) REFERENCES assessments(id)
                );

                CREATE TABLE IF NOT EXISTS api_assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    application TEXT NOT NULL,
                    api_name TEXT NOT NULL,
                    environment TEXT NOT NULL DEFAULT 'staging',
                    dev_team TEXT DEFAULT '',
                    api_owner TEXT DEFAULT '',
                    business_owner TEXT DEFAULT '',
                    criticality TEXT DEFAULT 'Medium',
                    data_classification TEXT DEFAULT 'Internal',
                    auth_method TEXT DEFAULT '',
                    exposure_level TEXT DEFAULT 'internal',
                    base_url TEXT DEFAULT '',
                    versions_json TEXT NOT NULL DEFAULT '[]',
                    inventory_json TEXT NOT NULL DEFAULT '{}',
                    updated_at TEXT NOT NULL,
                    UNIQUE(application, api_name, environment)
                );

                CREATE TABLE IF NOT EXISTS schedules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    target TEXT NOT NULL,
                    checklist TEXT NOT NULL,
                    profile TEXT NOT NULL DEFAULT 'core',
                    environment TEXT NOT NULL DEFAULT 'staging',
                    assessment_mode TEXT NOT NULL DEFAULT 'safe_active',
                    interval_minutes INTEGER NOT NULL DEFAULT 1440,
                    window_start TEXT DEFAULT '00:00',
                    window_end TEXT DEFAULT '23:59',
                    confirm_authorized INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    notify_webhook TEXT DEFAULT '',
                    last_run_at TEXT DEFAULT '',
                    last_status TEXT DEFAULT 'PENDING',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS schedule_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    schedule_id INTEGER NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    assessment_id INTEGER,
                    notes TEXT DEFAULT '',
                    FOREIGN KEY (schedule_id) REFERENCES schedules(id)
                );

                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL DEFAULT 'analyst',
                    token_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    # --- Assessment & Finding Persistence with Deduplication ---

    def save_assessment(
        self,
        payload: dict[str, Any],
        *,
        client_name: str = "Client",
        environment: str = "staging",
        operator: str = "Security Assessment Team",
        engagement_id: str = "LOCAL-ENGAGEMENT",
    ) -> dict[str, Any]:
        """Persist an assessment run, deduplicate findings, and track fixed/reopened/suppressed states."""
        now = datetime.now(UTC).isoformat()
        target = str(payload.get("target", ""))
        profile = str(payload.get("profile", "core"))
        mode = str(payload.get("assessment_mode", "safe_active"))
        summary = dict(payload.get("summary", {}))
        results = list(payload.get("results", []))

        deduped = deduplicate_findings(results, target=target)
        active_uids = {f["finding_uid"] for f in deduped}

        with self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO assessments (
                    engagement_id, client_name, target, environment, profile,
                    assessment_mode, operator, created_at, conclusive_count,
                    total_checks, summary_json, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    engagement_id,
                    client_name,
                    target,
                    environment,
                    profile,
                    mode,
                    operator,
                    now,
                    int(summary.get("conclusively_assessed", 0)),
                    int(summary.get("total", len(results))),
                    json.dumps(summary),
                    json.dumps(payload),
                ),
            )
            assessment_id = int(cur.lastrowid or 0)

            new_count = 0
            reopened_count = 0
            fixed_count = 0

            # Mark previously OPEN/CONFIRMED/REOPENED findings on same target+env not seen in this run as FIXED
            prev_rows = self._conn.execute(
                "SELECT finding_uid, triage_status FROM findings WHERE target = ? AND environment = ?",
                (target, environment),
            ).fetchall()
            for prow in prev_rows:
                uid = str(prow["finding_uid"])
                st = str(prow["triage_status"])
                if uid not in active_uids and st in {"OPEN", "CONFIRMED", "REOPENED"}:
                    self._conn.execute(
                        "UPDATE findings SET triage_status = 'FIXED', last_seen_at = ? WHERE finding_uid = ?",
                        (now, uid),
                    )
                    fixed_count += 1

            for item in deduped:
                uid = compute_finding_fingerprint(
                    target=target,
                    endpoint=item.get("endpoint") or target,
                    method=item.get("method") or "GET",
                    rule_id=item["rule_id"],
                    cwe=item.get("cwe"),
                )
                existing = self._conn.execute(
                    "SELECT triage_status FROM findings WHERE finding_uid = ?",
                    (uid,),
                ).fetchone()

                if existing is None:
                    new_count += 1
                    self._conn.execute(
                        """
                        INSERT INTO findings (
                            finding_uid, assessment_id, target, environment, check_id, rule_id,
                            title, severity, confidence, finding_type, endpoint, method, role,
                            cwe, owasp_api, evidence, remediation, request_evidence,
                            response_evidence, reproduction, triage_status, first_seen_at, last_seen_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
                        """,
                        (
                            uid,
                            assessment_id,
                            target,
                            environment,
                            item["check_id"],
                            item["rule_id"],
                            item["title"],
                            item["severity"],
                            item.get("confidence", "CONFIRMED"),
                            item.get("finding_type", "VULNERABILITY"),
                            item.get("endpoint"),
                            item.get("method"),
                            item.get("role"),
                            item.get("cwe"),
                            item.get("owasp_api"),
                            item["evidence"],
                            item["remediation"],
                            item.get("request_evidence"),
                            item.get("response_evidence"),
                            item.get("reproduction"),
                            now,
                            now,
                        ),
                    )
                else:
                    prev_status = str(existing["triage_status"])
                    # Preserve FALSE_POSITIVE / RISK_ACCEPTED suppressions; reopen FIXED if seen again
                    next_status = "REOPENED" if prev_status == "FIXED" else prev_status
                    if next_status == "REOPENED":
                        reopened_count += 1
                    self._conn.execute(
                        """
                        UPDATE findings SET
                            assessment_id = ?, severity = ?, confidence = ?, evidence = ?,
                            request_evidence = ?, response_evidence = ?, triage_status = ?,
                            last_seen_at = ?
                        WHERE finding_uid = ?
                        """,
                        (
                            assessment_id,
                            item["severity"],
                            item.get("confidence", "CONFIRMED"),
                            item["evidence"],
                            item.get("request_evidence"),
                            item.get("response_evidence"),
                            next_status,
                            now,
                            uid,
                        ),
                    )

        return {
            "assessment_id": assessment_id,
            "deduplicated_findings": len(deduped),
            "new_findings": new_count,
            "reopened_findings": reopened_count,
            "fixed_findings": fixed_count,
        }

    def list_assessments(self, *, environment: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        query = "SELECT id, engagement_id, client_name, target, environment, profile, assessment_mode, operator, created_at, conclusive_count, total_checks, summary_json FROM assessments"
        params: list[Any] = []
        if environment:
            query += " WHERE environment = ?"
            params.append(environment)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        rows = self._conn.execute(query, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["summary"] = json.loads(d.pop("summary_json"))
            out.append(d)
        return out

    def get_assessment_payload(self, assessment_id: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT payload_json FROM assessments WHERE id = ?", (assessment_id,)
        ).fetchone()
        if not row:
            return None
        loaded: dict[str, Any] = json.loads(row["payload_json"])
        return loaded

    def list_findings(
        self,
        *,
        severity: str | None = None,
        triage_status: str | None = None,
        environment: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if triage_status:
            clauses.append("triage_status = ?")
            params.append(triage_status)
        if environment:
            clauses.append("environment = ?")
            params.append(environment)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM findings{where} ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def update_finding_triage(
        self,
        finding_uid: str,
        *,
        status: TriageStatus,
        analyst: str,
        justification: str = "",
    ) -> dict[str, Any]:
        """Update analyst validation / suppression / risk-acceptance state for a finding."""
        if status in {"FALSE_POSITIVE", "RISK_ACCEPTED"} and not justification.strip():
            raise ValueError(f"Justification is required when marking a finding as {status}.")
        now = datetime.now(UTC).isoformat()
        with self._conn:
            cur = self._conn.execute(
                """
                UPDATE findings
                SET triage_status = ?, justification = ?, triaged_by = ?, triaged_at = ?
                WHERE finding_uid = ?
                """,
                (status, justification.strip(), analyst, now, finding_uid),
            )
            if cur.rowcount == 0:
                raise LookupError(f"Finding '{finding_uid}' not found.")
        row = self._conn.execute("SELECT * FROM findings WHERE finding_uid = ?", (finding_uid,)).fetchone()
        return dict(row) if row else {}

    # --- API Asset & Ownership Inventory ---

    def upsert_api_asset(
        self,
        *,
        application: str,
        api_name: str,
        environment: str = "staging",
        dev_team: str = "",
        api_owner: str = "",
        business_owner: str = "",
        criticality: str = "Medium",
        data_classification: str = "Internal",
        auth_method: str = "",
        exposure_level: str = "internal",
        base_url: str = "",
        versions: list[str] | None = None,
        inventory: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO api_assets (
                    application, api_name, environment, dev_team, api_owner, business_owner,
                    criticality, data_classification, auth_method, exposure_level, base_url,
                    versions_json, inventory_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(application, api_name, environment) DO UPDATE SET
                    dev_team = excluded.dev_team,
                    api_owner = excluded.api_owner,
                    business_owner = excluded.business_owner,
                    criticality = excluded.criticality,
                    data_classification = excluded.data_classification,
                    auth_method = excluded.auth_method,
                    exposure_level = excluded.exposure_level,
                    base_url = excluded.base_url,
                    versions_json = excluded.versions_json,
                    inventory_json = excluded.inventory_json,
                    updated_at = excluded.updated_at
                """,
                (
                    application,
                    api_name,
                    environment,
                    dev_team,
                    api_owner,
                    business_owner,
                    criticality,
                    data_classification,
                    auth_method,
                    exposure_level,
                    base_url,
                    json.dumps(versions or []),
                    json.dumps(inventory or {}),
                    now,
                ),
            )
        row = self._conn.execute(
            "SELECT * FROM api_assets WHERE application = ? AND api_name = ? AND environment = ?",
            (application, api_name, environment),
        ).fetchone()
        return self._decode_asset_row(row)

    def list_api_assets(self, *, environment: str | None = None) -> list[dict[str, Any]]:
        if environment:
            rows = self._conn.execute(
                "SELECT * FROM api_assets WHERE environment = ? ORDER BY application, api_name",
                (environment,),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM api_assets ORDER BY application, api_name").fetchall()
        return [self._decode_asset_row(r) for r in rows]

    @staticmethod
    def _decode_asset_row(row: sqlite3.Row | None) -> dict[str, Any]:
        if row is None:
            return {}
        d = dict(row)
        d["versions"] = json.loads(d.pop("versions_json"))
        d["inventory"] = json.loads(d.pop("inventory_json"))
        return d

    # --- Schedules & Execution History ---

    def upsert_schedule(
        self,
        *,
        name: str,
        target: str,
        checklist: str,
        profile: str = "core",
        environment: str = "staging",
        assessment_mode: str = "safe_active",
        interval_minutes: int = 1440,
        window_start: str = "00:00",
        window_end: str = "23:59",
        confirm_authorized: bool = False,
        enabled: bool = True,
        notify_webhook: str = "",
    ) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO schedules (
                    name, target, checklist, profile, environment, assessment_mode,
                    interval_minutes, window_start, window_end, confirm_authorized,
                    enabled, notify_webhook, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    target = excluded.target,
                    checklist = excluded.checklist,
                    profile = excluded.profile,
                    environment = excluded.environment,
                    assessment_mode = excluded.assessment_mode,
                    interval_minutes = excluded.interval_minutes,
                    window_start = excluded.window_start,
                    window_end = excluded.window_end,
                    confirm_authorized = excluded.confirm_authorized,
                    enabled = excluded.enabled,
                    notify_webhook = excluded.notify_webhook
                """,
                (
                    name,
                    target,
                    checklist,
                    profile,
                    environment,
                    assessment_mode,
                    interval_minutes,
                    window_start,
                    window_end,
                    int(confirm_authorized),
                    int(enabled),
                    notify_webhook,
                    now,
                ),
            )
        row = self._conn.execute("SELECT * FROM schedules WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else {}

    def list_schedules(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()]

    def record_schedule_run(
        self,
        schedule_id: int,
        *,
        started_at: str,
        finished_at: str,
        status: str,
        assessment_id: int | None = None,
        notes: str = "",
    ) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO schedule_runs (schedule_id, started_at, finished_at, status, assessment_id, notes)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (schedule_id, started_at, finished_at, status, assessment_id, notes),
            )
            self._conn.execute(
                "UPDATE schedules SET last_run_at = ?, last_status = ? WHERE id = ?",
                (finished_at, status, schedule_id),
            )

    def list_schedule_runs(self, schedule_id: int | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if schedule_id is not None:
            rows = self._conn.execute(
                "SELECT * FROM schedule_runs WHERE schedule_id = ? ORDER BY id DESC LIMIT ?",
                (schedule_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM schedule_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- RBAC Users ---

    def upsert_user(self, *, username: str, role: RBACRole, raw_token: str) -> dict[str, Any]:
        now = datetime.now(UTC).isoformat()
        tok_hash = hash_api_token(raw_token)
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO users (username, role, token_hash, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET role = excluded.role, token_hash = excluded.token_hash
                """,
                (username, role, tok_hash, now),
            )
        return {"username": username, "role": role, "created_at": now}

    def authenticate_token(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        rows = self._conn.execute("SELECT username, role, token_hash FROM users").fetchall()
        for r in rows:
            if verify_api_token(raw_token, str(r["token_hash"])):
                return {"username": str(r["username"]), "role": str(r["role"])}
        return None

    def list_users(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY username"
        ).fetchall()
        return [dict(r) for r in rows]

    def backup_to(self, dest_path: Path) -> Path:
        """Create a consistent online SQLite backup and verify database integrity."""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(dest_path)) as dest_conn:
            self._conn.backup(dest_conn)
            chk = dest_conn.execute("PRAGMA integrity_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise RuntimeError(f"Backup integrity verification failed: {chk}")
        return dest_path

    def restore_from(self, backup_path: Path) -> None:
        """Verify integrity of a backup file and restore it into the active database."""
        if not backup_path.exists():
            raise FileNotFoundError(f"Backup file not found: {backup_path}")
        with sqlite3.connect(str(backup_path)) as src_conn:
            chk = src_conn.execute("PRAGMA integrity_check").fetchone()
            if not chk or str(chk[0]).lower() != "ok":
                raise RuntimeError(f"Backup file integrity check failed: {chk}")
            src_conn.backup(self._conn)

    def get_stats(self) -> dict[str, int]:
        """Return record counts across core platform tables."""
        tables = ("assessments", "findings", "api_assets", "schedules", "schedule_runs", "users")
        stats: dict[str, int] = {}
        for tbl in tables:
            row = self._conn.execute(f"SELECT COUNT(*) AS cnt FROM {tbl}").fetchone()
            stats[tbl] = int(row["cnt"]) if row else 0
        return stats
