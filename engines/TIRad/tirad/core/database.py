from __future__ import annotations

"""
TIRad v1.0.0 Standalone SQLite Engagement Store (WAL mode + versioned migrations).

Stores engagements, asset inventory (with zone/Tier-0 metadata), 13-field
findings (including `observed`/`inferred`/`validated` evidence state),
attack-path graph results, hashed evidence index, and immutable audit events.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Finding

MIGRATIONS: List[Tuple[int, str, str]] = [
    (
        1,
        "initial_tirad_standalone_schema",
        """
        CREATE TABLE IF NOT EXISTS engagements (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            scope_summary TEXT NOT NULL,
            assessment_mode TEXT NOT NULL,
            tool_version TEXT NOT NULL,
            total_findings INTEGER NOT NULL DEFAULT 0,
            fail_count INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            tier0_path_count INTEGER NOT NULL DEFAULT 0,
            max_risk_10 REAL NOT NULL DEFAULT 0.0,
            report_sha256 TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS assets (
            asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            ip TEXT,
            hostname TEXT,
            os_guess TEXT,
            role TEXT,
            zone TEXT,
            criticality TEXT,
            open_ports_json TEXT NOT NULL DEFAULT '[]',
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS findings (
            row_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            finding_id TEXT NOT NULL,
            module TEXT NOT NULL,
            title TEXT NOT NULL,
            asset TEXT NOT NULL,
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            status TEXT NOT NULL,
            evidence_state TEXT NOT NULL,
            impact TEXT NOT NULL,
            attack_path_ref TEXT NOT NULL,
            mitre_attack_json TEXT NOT NULL,
            remediation TEXT NOT NULL,
            validation_steps_json TEXT NOT NULL,
            evidence_json TEXT NOT NULL,
            evidence_hash TEXT NOT NULL,
            risk_score_10 REAL NOT NULL DEFAULT 0.0,
            risk_band TEXT NOT NULL DEFAULT 'Info',
            zone TEXT NOT NULL DEFAULT '',
            fingerprint TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS attack_paths (
            row_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            path_id TEXT NOT NULL,
            entry_principal TEXT NOT NULL,
            tier0_target TEXT NOT NULL,
            hop_count INTEGER NOT NULL,
            evidence_state TEXT NOT NULL,
            risk_weight REAL NOT NULL DEFAULT 0.0,
            hops_json TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS evidence_items (
            evidence_id TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            media_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            collected_utc TEXT NOT NULL,
            provenance_json TEXT NOT NULL,
            storage_relpath TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS finding_evidence_map (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            finding_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            evidence_id TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            linked_utc TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER,
            timestamp_utc TEXT NOT NULL,
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT 'tirad',
            detail TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
        CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);
        CREATE INDEX IF NOT EXISTS idx_paths_run ON attack_paths(run_id);
        CREATE INDEX IF NOT EXISTS idx_evmap_run ON finding_evidence_map(run_id);
        """,
    ),
    (
        2,
        "m21_m30_coverage_drift_perf_indexes",
        """
        CREATE TABLE IF NOT EXISTS coverage_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            coverage_score_pct REAL NOT NULL,
            domains_assessed_count INTEGER NOT NULL,
            blind_spots_json TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS drift_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            domain TEXT NOT NULL,
            newly_privileged_count INTEGER NOT NULL DEFAULT 0,
            drift_json TEXT NOT NULL,
            FOREIGN KEY (run_id) REFERENCES engagements(run_id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS job_checkpoints (
            job_key TEXT PRIMARY KEY,
            updated_utc TEXT NOT NULL,
            state_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_findings_module ON findings(module);
        CREATE INDEX IF NOT EXISTS idx_findings_zone ON findings(zone);
        CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(ip);
        CREATE INDEX IF NOT EXISTS idx_assets_zone ON assets(zone);
        """,
    ),
]


def connect_db(db_path: Path) -> sqlite3.Connection:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(db_path: Path) -> int:
    """Initialize SQLite store and apply all pending migrations; returns current schema version."""
    conn = connect_db(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_utc TEXT NOT NULL
            )
            """
        )
        applied = {int(r["version"]) for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        latest = max(applied, default=0)
        for ver, name, ddl in MIGRATIONS:
            if ver not in applied:
                conn.executescript(ddl)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_utc) VALUES (?, ?, ?)",
                    (ver, name, datetime.now(timezone.utc).isoformat()),
                )
                latest = max(latest, ver)
        conn.commit()
        return latest
    finally:
        conn.close()


def record_audit_event(
    db_path: Path,
    event_type: str,
    detail: str,
    *,
    run_id: Optional[int] = None,
    actor: str = "tirad",
) -> None:
    init_db(db_path)
    conn = connect_db(db_path)
    try:
        conn.execute(
            "INSERT INTO audit_events (run_id, timestamp_utc, event_type, actor, detail) VALUES (?, ?, ?, ?, ?)",
            (run_id, datetime.now(timezone.utc).isoformat(), event_type, actor, detail),
        )
        conn.commit()
    finally:
        conn.close()


def record_run(
    db_path: Path,
    *,
    engagement_id: str,
    scope_summary: str,
    assessment_mode: str,
    tool_version: str,
    findings: List[Finding],
    assets: Optional[List[Dict[str, Any]]] = None,
    attack_paths: Optional[Dict[str, Any]] = None,
    report_sha256: str = "",
) -> int:
    init_db(db_path)
    conn = connect_db(db_path)
    try:
        now = datetime.now(timezone.utc).isoformat()
        fail_findings = [f for f in findings if f.status.value == "Fail"]
        crit_cnt = sum(1 for f in fail_findings if f.severity.value == "Critical")
        high_cnt = sum(1 for f in fail_findings if f.severity.value == "High")
        max_risk = max((float(f.risk_score_10) for f in fail_findings), default=0.0)
        paths_list = list((attack_paths or {}).get("paths") or [])

        cur = conn.execute(
            """
            INSERT INTO engagements (
                engagement_id, timestamp_utc, scope_summary, assessment_mode, tool_version,
                total_findings, fail_count, critical_count, high_count,
                tier0_path_count, max_risk_10, report_sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                engagement_id, now, scope_summary, assessment_mode, tool_version,
                len(findings), len(fail_findings), crit_cnt, high_cnt,
                len(paths_list), max_risk, report_sha256,
            ),
        )
        run_id = int(cur.lastrowid)

        for a in assets or []:
            conn.execute(
                """
                INSERT INTO assets (run_id, ip, hostname, os_guess, role, zone, criticality, open_ports_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(a.get("ip") or ""),
                    str(a.get("hostname") or ""),
                    str(a.get("os_guess") or ""),
                    str(a.get("role") or ""),
                    str(a.get("zone") or ""),
                    str(a.get("criticality") or ""),
                    json.dumps(a.get("open_ports") or []),
                ),
            )

        for f in findings:
            d = f.to_dict()
            conn.execute(
                """
                INSERT INTO findings (
                    run_id, finding_id, module, title, asset, severity, confidence,
                    status, evidence_state, impact, attack_path_ref, mitre_attack_json,
                    remediation, validation_steps_json, evidence_json, evidence_hash,
                    risk_score_10, risk_band, zone, fingerprint, timestamp_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id, d["finding_id"], d["module"], d["title"], d["asset"],
                    d["severity"], d["confidence"], d["status"], d["evidence_state"],
                    d["impact"], d["attack_path_ref"], json.dumps(d["mitre_attack"]),
                    d["remediation"], json.dumps(d["validation_steps"]),
                    json.dumps(d["evidence"], sort_keys=True, default=str),
                    d["evidence_hash"], float(d["risk_score_10"]), d["risk_band"],
                    d["zone"], d["fingerprint"], d["timestamp_utc"],
                ),
            )

        for p in paths_list:
            conn.execute(
                """
                INSERT INTO attack_paths (
                    run_id, path_id, entry_principal, tier0_target,
                    hop_count, evidence_state, risk_weight, hops_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(p.get("path_id") or ""),
                    str(p.get("entry_principal") or ""),
                    str(p.get("tier0_target") or ""),
                    int(p.get("hop_count") or 0),
                    str(p.get("evidence_state") or "inferred"),
                    float(p.get("risk_weight") or 0.0),
                    json.dumps(p.get("hops") or []),
                ),
            )

        conn.execute(
            "INSERT INTO audit_events (run_id, timestamp_utc, event_type, actor, detail) VALUES (?, ?, ?, ?, ?)",
            (run_id, now, "run_recorded", "tirad", f"Recorded {len(findings)} findings and {len(paths_list)} attack paths for {engagement_id}"),
        )
        conn.commit()
        return run_id
    finally:
        conn.close()


def db_stats(db_path: Path) -> Dict[str, Any]:
    init_db(db_path)
    conn = connect_db(db_path)
    try:
        tables = (
            "schema_migrations", "engagements", "assets", "findings",
            "attack_paths", "evidence_items", "finding_evidence_map", "audit_events",
        )
        counts = {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) for t in tables}
        return {"db_path": str(db_path), "counts": counts}
    finally:
        conn.close()


def verify_and_recover_db(db_path: Path) -> Dict[str, Any]:
    """Verify SQLite integrity and recover corrupt DB via E35 quarantine + re-init."""
    from tirad.core.recovery import recover_corrupt_sqlite
    return recover_corrupt_sqlite(db_path, init_db)


def backup_db(src_db: Path, dst_db: Path) -> Dict[str, Any]:
    """Create an online SQLite backup verified with PRAGMA integrity_check (E35)."""
    from tirad.core.recovery import sqlite_safe_backup
    return sqlite_safe_backup(src_db, dst_db)
