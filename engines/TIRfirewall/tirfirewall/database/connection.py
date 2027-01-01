"""SQLite connection manager, versioned schema migrations, backup/restore & integrity recovery."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

CURRENT_SCHEMA_VERSION = 4

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    project_name TEXT NOT NULL,
    authorized INTEGER NOT NULL DEFAULT 0,
    authorization_ref TEXT,
    approval_start TEXT,
    approval_end TEXT,
    permitted_activities_json TEXT NOT NULL DEFAULT '["offline_config_audit"]',
    scope_json TEXT NOT NULL DEFAULT '[]',
    asset_scope_json TEXT NOT NULL DEFAULT '[]',
    config_scope_json TEXT NOT NULL DEFAULT '[]',
    lead_analyst TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    vendor TEXT NOT NULL,
    platform TEXT NOT NULL,
    model TEXT,
    management_ip TEXT,
    firmware_version TEXT,
    environment TEXT DEFAULT 'production',
    criticality TEXT DEFAULT 'high',
    assessment_profile TEXT DEFAULT 'network_firewall',
    vault_path TEXT,
    raw_sha256 TEXT,
    redacted_sha256 TEXT,
    vault_encrypted INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS assessments (
    assessment_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    assessed_at TEXT NOT NULL,
    run_state TEXT NOT NULL DEFAULT 'completed',
    collection_method TEXT NOT NULL,
    adapter_tier TEXT NOT NULL,
    overall_risk_rating TEXT NOT NULL,
    overall_risk_score REAL NOT NULL,
    cis_compliance_percent REAL,
    total_findings INTEGER NOT NULL,
    critical_count INTEGER NOT NULL,
    high_count INTEGER NOT NULL,
    medium_count INTEGER NOT NULL,
    low_count INTEGER NOT NULL,
    info_count INTEGER NOT NULL,
    raw_sha256 TEXT,
    normalized_json TEXT NOT NULL,
    result_json TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    retest_status TEXT NOT NULL,
    owner TEXT,
    target_date TEXT,
    accepted_risk_approver TEXT,
    accepted_risk_expiry TEXT,
    comments_json TEXT NOT NULL DEFAULT '[]',
    finding_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (assessment_id, fingerprint),
    FOREIGN KEY (assessment_id) REFERENCES assessments(assessment_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT,
    finding_fingerprint TEXT,
    evidence_type TEXT NOT NULL,
    title TEXT NOT NULL,
    source TEXT NOT NULL,
    file_path TEXT,
    sha256 TEXT NOT NULL,
    redacted_excerpt TEXT,
    collected_at TEXT NOT NULL,
    collected_by TEXT DEFAULT 'system',
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS manual_results (
    manual_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    notes TEXT,
    evidence_id TEXT,
    analyst TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS retest_runs (
    retest_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    baseline_assessment_id TEXT NOT NULL,
    retest_assessment_id TEXT NOT NULL,
    resolved_count INTEGER NOT NULL,
    partially_resolved_count INTEGER NOT NULL,
    still_open_count INTEGER NOT NULL,
    reopened_count INTEGER NOT NULL,
    new_findings_count INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    engagement_id TEXT,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    last_entry_hash TEXT NOT NULL,
    signature_hmac TEXT NOT NULL,
    created_at TEXT NOT NULL,
    exported_path TEXT
);

CREATE TABLE IF NOT EXISTS policy_revisions (
    revision_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    vendor TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    rule_count INTEGER NOT NULL,
    nat_count INTEGER NOT NULL,
    captured_at TEXT NOT NULL,
    source_assessment_id TEXT,
    normalized_json TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS normalized_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    revision_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    vendor TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    rule_order INTEGER NOT NULL,
    source_zones_json TEXT NOT NULL,
    destination_zones_json TEXT NOT NULL,
    source_addresses_json TEXT NOT NULL,
    destination_addresses_json TEXT NOT NULL,
    services_json TEXT NOT NULL,
    applications_json TEXT NOT NULL,
    action TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    logging_enabled INTEGER,
    hit_count INTEGER,
    comment TEXT,
    is_latest INTEGER NOT NULL DEFAULT 1,
    UNIQUE (revision_id, rule_id),
    FOREIGN KEY (revision_id) REFERENCES policy_revisions(revision_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS change_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    prev_revision_id TEXT,
    new_revision_id TEXT NOT NULL,
    total_changes INTEGER NOT NULL,
    degrading_count INTEGER NOT NULL,
    improving_count INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_ownership (
    asset_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    owner TEXT,
    business_app TEXT,
    department TEXT,
    cost_center TEXT,
    ticket_ref TEXT,
    data_sensitivity TEXT DEFAULT 'internal',
    justification TEXT,
    expires_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (asset_id, rule_id)
);

CREATE TABLE IF NOT EXISTS recertification_records (
    recert_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    reviewer TEXT,
    justification TEXT,
    due_date TEXT,
    next_review_date TEXT,
    decided_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS change_requests (
    change_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    requester TEXT NOT NULL,
    operation TEXT NOT NULL,
    target_rule_id TEXT,
    change_spec_json TEXT NOT NULL,
    risk_verdict TEXT NOT NULL,
    risk_score_delta REAL NOT NULL,
    analysis_json TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'PENDING',
    approver TEXT,
    approval_comment TEXT,
    created_at TEXT NOT NULL,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS access_requests (
    request_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    requester TEXT NOT NULL,
    business_app TEXT,
    justification TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    src_zone TEXT,
    dst_zone TEXT,
    expires_at TEXT,
    status TEXT NOT NULL DEFAULT 'SUBMITTED',
    risk_verdict TEXT,
    path_json TEXT,
    design_json TEXT,
    verify_json TEXT,
    approver TEXT,
    decision_comment TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assurance_runs (
    run_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    overall_status TEXT NOT NULL,
    score_percent REAL NOT NULL,
    failed_checks INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    executed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id);
CREATE INDEX IF NOT EXISTS idx_assessments_asset ON assessments(asset_id);
CREATE INDEX IF NOT EXISTS idx_assessments_hash ON assessments(engagement_id, raw_sha256);
CREATE INDEX IF NOT EXISTS idx_norm_rules_latest ON normalized_rules(is_latest, engagement_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_revisions_asset ON policy_revisions(asset_id, captured_at);
"""


def _migrate_v2(conn: sqlite3.Connection) -> None:
    """Safely upgrade existing v1 databases to v2 schema without losing data."""
    eng_cols = {r[1] for r in conn.execute("PRAGMA table_info(engagements)").fetchall()}
    for col, ddl in (
        ("approval_start", "TEXT"),
        ("approval_end", "TEXT"),
        ("permitted_activities_json", "TEXT NOT NULL DEFAULT '[\"offline_config_audit\"]'"),
        ("asset_scope_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("config_scope_json", "TEXT NOT NULL DEFAULT '[]'"),
    ):
        if col not in eng_cols:
            conn.execute(f"ALTER TABLE engagements ADD COLUMN {col} {ddl}")
    asm_cols = {r[1] for r in conn.execute("PRAGMA table_info(assessments)").fetchall()}
    if "run_state" not in asm_cols:
        conn.execute("ALTER TABLE assessments ADD COLUMN run_state TEXT NOT NULL DEFAULT 'completed'")
    conn.execute(
        "INSERT OR REPLACE INTO schema_version (version, applied_at, notes) VALUES (?, ?, ?)",
        (CURRENT_SCHEMA_VERSION, datetime.now(UTC).isoformat(), "v4 M46-M55 access requests and continuous assurance runs"),
    )


def connect_db(db_path: Path) -> sqlite3.Connection:
    """Open SQLite connection with WAL mode, foreign keys, busy timeout, and migrations."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=15000;")
    conn.executescript(SCHEMA_SQL)
    _migrate_v2(conn)
    conn.commit()
    return conn


def check_db_integrity(conn: sqlite3.Connection) -> tuple[bool, str]:
    """Detect SQLite corruption via PRAGMA integrity_check."""
    rows = conn.execute("PRAGMA integrity_check;").fetchall()
    msgs = [str(r[0]) for r in rows]
    ok = len(msgs) == 1 and msgs[0].lower() == "ok"
    return ok, "; ".join(msgs)


def backup_db(src_path: Path, dst_path: Path) -> Path:
    """Consistent online SQLite backup using sqlite3 backup API."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(src_path)) as src, sqlite3.connect(str(dst_path)) as dst:
        src.backup(dst)
    return dst_path


def find_interrupted_assessments(conn: sqlite3.Connection) -> list[dict]:
    """Surface interrupted/in-progress assessments so none are silently marked completed."""
    rows = conn.execute(
        "SELECT assessment_id, engagement_id, asset_id, assessed_at, run_state "
        "FROM assessments WHERE run_state IN ('in_progress', 'interrupted', 'failed')"
    ).fetchall()
    return [dict(r) for r in rows]
