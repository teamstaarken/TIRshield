"""Unified SQLite WAL temporal database for TIRinfra (M15, M16, M18, M19, Audit).

Supports schema migrations, snapshot history, deterministic finding fingerprints,
retest tracking, exception expiry, checkpoints, API key RBAC, and verified backups.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from tirinfra.core.models import (
    AssetRecord,
    AttackPath,
    AuditEvent,
    CheckExecutionRecord,
    EngagementRecord,
    EvidenceItem,
    FindingRecord,
    ObservedFlow,
    SegmentationViolation,
    utc_iso,
)
from tirinfra.core.redaction import redact_object, redact_text
from tirinfra.core.security import sha256_file, sha256_text

SCHEMA_VERSION = 1

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    assessment_name TEXT NOT NULL,
    authorization_ref TEXT DEFAULT '',
    authorized_by TEXT DEFAULT '',
    start_date TEXT DEFAULT '',
    end_date TEXT DEFAULT '',
    profile TEXT DEFAULT 'passive',
    scope_digest TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    mac TEXT DEFAULT '',
    hostname TEXT DEFAULT '',
    vendor TEXT DEFAULT '',
    model TEXT DEFAULT '',
    device_category TEXT DEFAULT 'unknown',
    vlan TEXT DEFAULT '',
    zone TEXT DEFAULT 'unknown',
    criticality TEXT DEFAULT 'medium',
    ot_protected INTEGER DEFAULT 0,
    risk_score REAL DEFAULT 0.0,
    risk_rating TEXT DEFAULT 'info',
    data_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_assets_engagement ON assets(engagement_id);
CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(engagement_id, ip);

CREATE TABLE IF NOT EXISTS asset_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    asset_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    data_json TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_snapshots_eng ON asset_snapshots(engagement_id, created_at);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    fingerprint TEXT UNIQUE NOT NULL,
    engagement_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    risk_score REAL DEFAULT 0.0,
    rule_id TEXT DEFAULT '',
    cve_id TEXT DEFAULT '',
    owner TEXT DEFAULT '',
    target_date TEXT DEFAULT '',
    data_json TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_findings_eng ON findings(engagement_id);
CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(engagement_id, severity);

CREATE TABLE IF NOT EXISTS retest_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    old_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    comment TEXT DEFAULT '',
    evidence_sha256 TEXT DEFAULT '',
    timestamp_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retest_finding ON retest_history(finding_id);

CREATE TABLE IF NOT EXISTS exceptions (
    exception_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_flows_eng ON flows(engagement_id);

CREATE TABLE IF NOT EXISTS segmentation_violations (
    violation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_seg_eng ON segmentation_violations(engagement_id);

CREATE TABLE IF NOT EXISTS attack_paths (
    path_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ap_eng ON attack_paths(engagement_id);

CREATE TABLE IF NOT EXISTS check_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    check_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    skip_reason TEXT DEFAULT '',
    data_json TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exec_eng_run ON check_executions(engagement_id, run_id);

CREATE TABLE IF NOT EXISTS checkpoints (
    run_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    item_key TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (run_id, item_key)
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    engagement_id TEXT DEFAULT '',
    action TEXT NOT NULL,
    target TEXT DEFAULT '',
    decision TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intel_packages (
    package_id TEXT NOT NULL,
    version TEXT NOT NULL,
    installed_at TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    signature_alg TEXT NOT NULL,
    signer TEXT DEFAULT '',
    active INTEGER DEFAULT 0,
    bundle_path TEXT NOT NULL,
    PRIMARY KEY (package_id, version)
);

CREATE TABLE IF NOT EXISTS api_keys (
    key_id TEXT PRIMARY KEY,
    key_hash TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL,
    owner TEXT NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER DEFAULT 1
);
"""


def compute_finding_fingerprint(finding: FindingRecord) -> str:
    key = "|".join(
        [
            finding.engagement_id,
            finding.asset_id,
            finding.rule_id or finding.cve_id or finding.title,
            str(finding.port or ""),
            finding.protocol.lower(),
        ]
    )
    return sha256_text(key)


class Database:
    """Thread-safe-per-connection SQLite WAL store for TIRinfra."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(_SCHEMA_SQL)
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )

    def integrity_check(self) -> str:
        with self.connect() as conn:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
            return str(row[0]) if row else "unknown"

    def backup(self, destination: Path) -> dict[str, Any]:
        """Create a consistent SQLite backup using the online backup API with SHA-256."""
        destination.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self.path)) as src, sqlite3.connect(str(destination)) as dst:
            src.backup(dst)
        digest = sha256_file(destination)
        sha_path = destination.with_suffix(destination.suffix + ".sha256")
        sha_path.write_text(f"{digest}  {destination.name}\n", encoding="utf-8")
        return {
            "backup_path": str(destination),
            "sha256": digest,
            "size_bytes": destination.stat().st_size,
            "created_at": utc_iso(),
        }

    def restore(self, backup_file: Path, expected_sha256: str | None = None) -> None:
        """Verify SHA-256 (when provided or .sha256 sidecar exists) and restore DB."""
        if not backup_file.exists():
            raise FileNotFoundError(f"Backup not found: {backup_file}")
        actual = sha256_file(backup_file)
        sha_sidecar = backup_file.with_suffix(backup_file.suffix + ".sha256")
        if expected_sha256 is None and sha_sidecar.exists():
            expected_sha256 = sha_sidecar.read_text(encoding="utf-8").split()[0].strip()
        if expected_sha256 and actual.lower() != expected_sha256.lower():
            raise ValueError("Backup SHA-256 verification failed; refusing to restore.")
        with sqlite3.connect(str(backup_file)) as src, sqlite3.connect(str(self.path)) as dst:
            src.backup(dst)

    # --- Engagements ---
    def upsert_engagement(self, engagement: EngagementRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO engagements(
                    engagement_id, client_name, assessment_name, authorization_ref,
                    authorized_by, start_date, end_date, profile, scope_digest, notes, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    client_name=excluded.client_name,
                    assessment_name=excluded.assessment_name,
                    authorization_ref=excluded.authorization_ref,
                    authorized_by=excluded.authorized_by,
                    start_date=excluded.start_date,
                    end_date=excluded.end_date,
                    profile=excluded.profile,
                    scope_digest=excluded.scope_digest,
                    notes=excluded.notes
                """,
                (
                    engagement.engagement_id,
                    engagement.client_name,
                    engagement.assessment_name,
                    engagement.authorization_ref,
                    engagement.authorized_by,
                    engagement.start_date,
                    engagement.end_date,
                    engagement.profile.value,
                    engagement.scope_digest,
                    redact_text(engagement.notes),
                    engagement.created_at,
                ),
            )

    def get_engagement(self, engagement_id: str) -> EngagementRecord | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM engagements WHERE engagement_id=?", (engagement_id,)
            ).fetchone()
            return EngagementRecord(**dict(row)) if row else None

    def list_engagements(self) -> list[EngagementRecord]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM engagements ORDER BY created_at DESC").fetchall()
            return [EngagementRecord(**dict(r)) for r in rows]

    # --- Assets ---
    def upsert_asset(self, asset: AssetRecord) -> None:
        safe_dump = redact_object(asset.model_dump(mode="json"))
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO assets(
                    asset_id, engagement_id, ip, mac, hostname, vendor, model,
                    device_category, vlan, zone, criticality, ot_protected,
                    risk_score, risk_rating, data_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_id) DO UPDATE SET
                    ip=excluded.ip,
                    mac=excluded.mac,
                    hostname=excluded.hostname,
                    vendor=excluded.vendor,
                    model=excluded.model,
                    device_category=excluded.device_category,
                    vlan=excluded.vlan,
                    zone=excluded.zone,
                    criticality=excluded.criticality,
                    ot_protected=excluded.ot_protected,
                    risk_score=excluded.risk_score,
                    risk_rating=excluded.risk_rating,
                    data_json=excluded.data_json,
                    updated_at=excluded.updated_at
                """,
                (
                    asset.asset_id,
                    asset.engagement_id,
                    asset.ip,
                    asset.mac,
                    asset.hostname,
                    asset.vendor,
                    asset.model,
                    asset.device_category.value,
                    asset.vlan,
                    asset.zone.value,
                    asset.criticality.value,
                    int(asset.ot_protected),
                    asset.risk_score,
                    asset.risk_rating.value,
                    json.dumps(safe_dump),
                    utc_iso(),
                ),
            )

    def get_asset(self, asset_id: str) -> AssetRecord | None:
        with self.connect() as conn:
            row = conn.execute("SELECT data_json FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
            return AssetRecord.model_validate_json(row["data_json"]) if row else None

    def list_assets(
        self,
        engagement_id: str,
        *,
        device_category: str | None = None,
        vlan: str | None = None,
    ) -> list[AssetRecord]:
        query = "SELECT data_json FROM assets WHERE engagement_id=?"
        params: list[Any] = [engagement_id]
        if device_category:
            query += " AND device_category=?"
            params.append(device_category)
        if vlan:
            query += " AND vlan=?"
            params.append(vlan)
        query += " ORDER BY ip"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [AssetRecord.model_validate_json(r["data_json"]) for r in rows]

    # --- Findings ---
    def upsert_finding(self, finding: FindingRecord) -> tuple[FindingRecord, bool]:
        """Insert or update a finding by deterministic fingerprint.

        Returns (stored_finding, regressed_from_closed).
        """
        if not finding.fingerprint:
            finding.fingerprint = compute_finding_fingerprint(finding)
        regressed = False
        safe_evidence: list[EvidenceItem] = []
        for ev in finding.evidence:
            clean_content = redact_text(ev.content)
            digest = ev.sha256 or sha256_text(clean_content)
            safe_evidence.append(ev.model_copy(update={"content": clean_content, "sha256": digest}))
        finding = finding.model_copy(update={"evidence": safe_evidence})
        now = utc_iso()
        with self.connect() as conn:
            existing = conn.execute(
                "SELECT finding_id, status, first_seen, owner, target_date FROM findings WHERE fingerprint=?",
                (finding.fingerprint,),
            ).fetchone()
            if existing:
                old_status = str(existing["status"])
                finding.finding_id = str(existing["finding_id"])
                finding.first_seen = str(existing["first_seen"])
                finding.last_seen = now
                if not finding.owner and existing["owner"]:
                    finding.owner = str(existing["owner"])
                if not finding.target_date and existing["target_date"]:
                    finding.target_date = str(existing["target_date"])
                if old_status == "Closed":
                    # Previously fixed finding reappeared -> reopen automatically (M16/M18)
                    regressed = True
                    conn.execute(
                        """
                        INSERT INTO retest_history(
                            finding_id, engagement_id, old_status, new_status, actor, comment, timestamp_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            finding.finding_id,
                            finding.engagement_id,
                            old_status,
                            "Open",
                            "system:regression_detector",
                            "Previously closed finding reappeared in assessment.",
                            now,
                        ),
                    )
                elif old_status in ("Risk Accepted", "False Positive", "In Progress", "Remediated", "Retest Required"):
                    from tirinfra.core.enums import FindingStatus

                    finding.status = FindingStatus(old_status)
            safe_dump = redact_object(finding.model_dump(mode="json"))
            conn.execute(
                """
                INSERT INTO findings(
                    finding_id, fingerprint, engagement_id, asset_id, severity, status,
                    risk_score, rule_id, cve_id, owner, target_date, data_json, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    severity=excluded.severity,
                    status=excluded.status,
                    risk_score=excluded.risk_score,
                    owner=excluded.owner,
                    target_date=excluded.target_date,
                    data_json=excluded.data_json,
                    last_seen=excluded.last_seen
                """,
                (
                    finding.finding_id,
                    finding.fingerprint,
                    finding.engagement_id,
                    finding.asset_id,
                    finding.severity.value,
                    finding.status.value,
                    finding.risk_score,
                    finding.rule_id,
                    finding.cve_id,
                    finding.owner,
                    finding.target_date,
                    json.dumps(safe_dump),
                    finding.first_seen,
                    finding.last_seen,
                ),
            )
        return finding, regressed

    def get_finding(self, finding_id: str) -> FindingRecord | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT data_json FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
            return FindingRecord.model_validate_json(row["data_json"]) if row else None

    def list_findings(
        self,
        engagement_id: str,
        *,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[FindingRecord]:
        query = "SELECT data_json FROM findings WHERE engagement_id=?"
        params: list[Any] = [engagement_id]
        if severity:
            query += " AND LOWER(severity)=LOWER(?)"
            params.append(severity)
        if status:
            query += " AND LOWER(status)=LOWER(?)"
            params.append(status)
        query += " ORDER BY risk_score DESC, finding_id"
        with self.connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [FindingRecord.model_validate_json(r["data_json"]) for r in rows]

    def update_finding_json(self, finding: FindingRecord) -> None:
        safe_dump = redact_object(finding.model_dump(mode="json"))
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE findings SET
                    status=?, severity=?, risk_score=?, owner=?, target_date=?, data_json=?, last_seen=?
                WHERE finding_id=?
                """,
                (
                    finding.status.value,
                    finding.severity.value,
                    finding.risk_score,
                    finding.owner,
                    finding.target_date,
                    json.dumps(safe_dump),
                    utc_iso(),
                    finding.finding_id,
                ),
            )

    def add_retest_history(
        self,
        finding_id: str,
        engagement_id: str,
        old_status: str,
        new_status: str,
        actor: str,
        comment: str,
        evidence_sha256: str = "",
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO retest_history(
                    finding_id, engagement_id, old_status, new_status, actor, comment, evidence_sha256, timestamp_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    engagement_id,
                    old_status,
                    new_status,
                    actor,
                    redact_text(comment),
                    evidence_sha256,
                    utc_iso(),
                ),
            )

    def list_retest_history(self, finding_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM retest_history WHERE finding_id=? ORDER BY id DESC", (finding_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    def add_exception(
        self,
        exception_id: str,
        finding_id: str,
        engagement_id: str,
        reason: str,
        approved_by: str,
        expires_at: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO exceptions(
                    exception_id, finding_id, engagement_id, reason, approved_by, expires_at, created_at, active
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (exception_id, finding_id, engagement_id, redact_text(reason), approved_by, expires_at, utc_iso()),
            )

    def list_exceptions(self, engagement_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM exceptions WHERE engagement_id=? ORDER BY created_at DESC",
                (engagement_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # --- Snapshots (M16) ---
    def save_snapshot(
        self,
        snapshot_id: str,
        engagement_id: str,
        label: str,
        assets: list[AssetRecord],
        findings: list[FindingRecord],
    ) -> None:
        payload = {
            "assets": [redact_object(a.model_dump(mode="json")) for a in assets],
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "fingerprint": f.fingerprint,
                    "asset_id": f.asset_id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "status": f.status.value,
                    "risk_score": f.risk_score,
                }
                for f in findings
            ],
        }
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO asset_snapshots(
                    snapshot_id, engagement_id, label, created_at, asset_count, finding_count, data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    engagement_id,
                    label,
                    utc_iso(),
                    len(assets),
                    len(findings),
                    json.dumps(payload),
                ),
            )

    def list_snapshots(self, engagement_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT snapshot_id, engagement_id, label, created_at, asset_count, finding_count
                FROM asset_snapshots WHERE engagement_id=? ORDER BY created_at DESC
                """,
                (engagement_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_snapshot(self, snapshot_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM asset_snapshots WHERE snapshot_id=?", (snapshot_id,)
            ).fetchone()
            if not row:
                return None
            result = dict(row)
            result["data"] = json.loads(result.pop("data_json"))
            return result

    # --- Flows, Segmentation, Attack Paths ---
    def replace_flows(self, engagement_id: str, flows: list[ObservedFlow]) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM flows WHERE engagement_id=?", (engagement_id,))
            conn.executemany(
                "INSERT INTO flows(engagement_id, src_ip, dst_ip, dst_port, protocol, data_json) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (engagement_id, f.src_ip, f.dst_ip, f.dst_port, f.protocol, f.model_dump_json())
                    for f in flows
                ],
            )

    def list_flows(self, engagement_id: str) -> list[ObservedFlow]:
        with self.connect() as conn:
            rows = conn.execute("SELECT data_json FROM flows WHERE engagement_id=?", (engagement_id,)).fetchall()
            return [ObservedFlow.model_validate_json(r["data_json"]) for r in rows]

    def replace_segmentation_violations(
        self, engagement_id: str, violations: list[SegmentationViolation]
    ) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM segmentation_violations WHERE engagement_id=?", (engagement_id,))
            conn.executemany(
                "INSERT INTO segmentation_violations(violation_id, engagement_id, severity, data_json) VALUES (?, ?, ?, ?)",
                [(v.violation_id, engagement_id, v.severity.value, v.model_dump_json()) for v in violations],
            )

    def list_segmentation_violations(self, engagement_id: str) -> list[SegmentationViolation]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT data_json FROM segmentation_violations WHERE engagement_id=?", (engagement_id,)
            ).fetchall()
            return [SegmentationViolation.model_validate_json(r["data_json"]) for r in rows]

    def replace_attack_paths(self, engagement_id: str, paths: list[AttackPath]) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM attack_paths WHERE engagement_id=?", (engagement_id,))
            conn.executemany(
                "INSERT INTO attack_paths(path_id, engagement_id, status, severity, data_json) VALUES (?, ?, ?, ?, ?)",
                [(p.path_id, engagement_id, p.status.value, p.severity.value, p.model_dump_json()) for p in paths],
            )

    def list_attack_paths(self, engagement_id: str) -> list[AttackPath]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT data_json FROM attack_paths WHERE engagement_id=?", (engagement_id,)
            ).fetchall()
            return [AttackPath.model_validate_json(r["data_json"]) for r in rows]

    # --- Check Executions & Checkpoints ---
    def log_check_execution(self, record: CheckExecutionRecord) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO check_executions(
                    engagement_id, run_id, asset_id, check_id, outcome, skip_reason, data_json, timestamp_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.engagement_id,
                    record.run_id,
                    record.asset_id,
                    record.check_id,
                    record.outcome,
                    record.skip_reason.value if record.skip_reason else "",
                    record.model_dump_json(),
                    record.timestamp_utc,
                ),
            )

    def list_check_executions(self, engagement_id: str, limit: int = 1000) -> list[CheckExecutionRecord]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT data_json FROM check_executions WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
                (engagement_id, limit),
            ).fetchall()
            return [CheckExecutionRecord.model_validate_json(r["data_json"]) for r in rows]

    def set_checkpoint(
        self, run_id: str, engagement_id: str, item_key: str, status: str, detail: str = ""
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO checkpoints(run_id, engagement_id, item_key, status, detail, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, item_key) DO UPDATE SET
                    status=excluded.status, detail=excluded.detail, updated_at=excluded.updated_at
                """,
                (run_id, engagement_id, item_key, status, detail, utc_iso()),
            )

    def get_completed_checkpoints(self, run_id: str) -> set[str]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT item_key FROM checkpoints WHERE run_id=? AND status IN ('completed', 'skipped')",
                (run_id,),
            ).fetchall()
            return {str(r["item_key"]) for r in rows}

    # --- Audit ---
    def get_last_audit_hash(self) -> str:
        with self.connect() as conn:
            row = conn.execute("SELECT event_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
            return str(row["event_hash"]) if row else ""

    def insert_audit_event(self, event: AuditEvent) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_log(
                    timestamp_utc, actor, engagement_id, action, target, decision,
                    details_json, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp_utc,
                    event.actor,
                    event.engagement_id,
                    event.action,
                    event.target,
                    event.decision,
                    json.dumps(event.details),
                    event.prev_hash,
                    event.event_hash,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_audit_events(self, limit: int = 200, ascending: bool = False) -> list[AuditEvent]:
        order = "ASC" if ascending else "DESC"
        with self.connect() as conn:
            rows = conn.execute(f"SELECT * FROM audit_log ORDER BY seq {order} LIMIT ?", (limit,)).fetchall()
            return [
                AuditEvent(
                    seq=int(r["seq"]),
                    timestamp_utc=str(r["timestamp_utc"]),
                    actor=str(r["actor"]),
                    engagement_id=str(r["engagement_id"]),
                    action=str(r["action"]),
                    target=str(r["target"]),
                    decision=str(r["decision"]),
                    details=json.loads(r["details_json"]),
                    prev_hash=str(r["prev_hash"]),
                    event_hash=str(r["event_hash"]),
                )
                for r in rows
            ]

    # --- Intel Packages (M19) ---
    def register_intel_package(
        self,
        package_id: str,
        version: str,
        manifest_sha256: str,
        signature_alg: str,
        signer: str,
        bundle_path: str,
        activate: bool = True,
    ) -> None:
        with self.connect() as conn:
            if activate:
                conn.execute("UPDATE intel_packages SET active=0 WHERE package_id=?", (package_id,))
            conn.execute(
                """
                INSERT OR REPLACE INTO intel_packages(
                    package_id, version, installed_at, manifest_sha256, signature_alg, signer, active, bundle_path
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (package_id, version, utc_iso(), manifest_sha256, signature_alg, signer, int(activate), bundle_path),
            )

    def list_intel_packages(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM intel_packages ORDER BY package_id, installed_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def set_active_intel_version(self, package_id: str, version: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM intel_packages WHERE package_id=? AND version=?",
                (package_id, version),
            ).fetchone()
            if not row:
                return False
            conn.execute("UPDATE intel_packages SET active=0 WHERE package_id=?", (package_id,))
            conn.execute(
                "UPDATE intel_packages SET active=1 WHERE package_id=? AND version=?",
                (package_id, version),
            )
            return True

    # --- API Keys (RBAC) ---
    def create_api_key(self, key_id: str, key_hash: str, role: str, owner: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO api_keys(key_id, key_hash, role, owner, created_at, active)
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (key_id, key_hash, role, owner, utc_iso()),
            )

    def lookup_api_key(self, key_hash: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT key_id, role, owner FROM api_keys WHERE key_hash=? AND active=1", (key_hash,)
            ).fetchone()
            return dict(row) if row else None
