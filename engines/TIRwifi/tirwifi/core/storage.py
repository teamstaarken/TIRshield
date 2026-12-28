"""Versioned SQLite persistence layer implementing all 12 SOW tables with strict engagement isolation."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .models import (
    AccessPointRecord,
    AlertRecord,
    AuditLogEntry,
    BluetoothDeviceRecord,
    EngagementRecord,
    EvidenceItem,
    Finding,
    ModuleExecutionResult,
    NetworkProfileRecord,
    NetworkServiceRecord,
    RBACOperator,
    RemediationRecord,
    RetestStatus,
    ReviewerDecision,
    RFSpectrumObservation,
    SensorRecord,
    SignedEvidenceManifest,
    ValidationStatus,
    WirelessClientRecord,
    WirelessNetworkSummary,
    utc_now_iso,
)
from .secrets import SecretRedactor, restrict_file_permissions

DB_SCHEMA_VERSION = 2
DEFAULT_DB_PATH = Path.home() / ".tirwifi" / "tirwifi.db"


class TIRwifiStorage:
    """Thread-safe, parameterized SQLite storage isolating data strictly per engagement_id."""

    REQUIRED_TABLES = (
        "engagements",
        "wireless_networks",
        "access_points",
        "wireless_clients",
        "bluetooth_devices",
        "vulnerabilities",
        "assessment_results",
        "evidence",
        "cve_records",
        "alerts",
        "remediation",
        "audit_logs",
    )

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or os.environ.get("TIRWIFI_DB_PATH") or DEFAULT_DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        restrict_file_permissions(self.db_path)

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
                    assessor_name TEXT NOT NULL,
                    location TEXT NOT NULL,
                    status TEXT NOT NULL,
                    authorization_confirmed INTEGER NOT NULL DEFAULT 0,
                    stop_requested INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS wireless_networks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    ssid TEXT NOT NULL,
                    network_role TEXT NOT NULL,
                    bssid_count INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(engagement_id, ssid),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS access_points (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    bssid TEXT NOT NULL,
                    ssid TEXT NOT NULL,
                    band TEXT NOT NULL,
                    channel INTEGER NOT NULL,
                    security_mode TEXT NOT NULL,
                    rogue_classification TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(engagement_id, bssid, ssid),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS wireless_clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    client_mac TEXT NOT NULL,
                    mac_randomized INTEGER NOT NULL DEFAULT 0,
                    oui_vendor TEXT NOT NULL,
                    associated_bssid TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    UNIQUE(engagement_id, client_mac),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS bluetooth_devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    address TEXT NOT NULL,
                    address_type TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    protocol_type TEXT NOT NULL,
                    manufacturer TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(engagement_id, address),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    finding_id TEXT NOT NULL,
                    engagement_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    affected_asset TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    retest_status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (engagement_id, finding_id),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS assessment_results (
                    run_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    module_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL,
                    executed_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS evidence (
                    evidence_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    captured_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS cve_records (
                    cve_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    product TEXT NOT NULL,
                    min_version TEXT NOT NULL,
                    max_version TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    affected_asset TEXT NOT NULL,
                    mac_bssid TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS remediation (
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    assigned_to TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    retested_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (engagement_id, finding_id),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    operator_role TEXT NOT NULL DEFAULT 'assessor',
                    action TEXT NOT NULL,
                    module_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    entry_hash TEXT NOT NULL DEFAULT '',
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sensors (
                    sensor_id TEXT PRIMARY KEY,
                    site_id TEXT NOT NULL,
                    site_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    last_heartbeat TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS signed_manifests (
                    manifest_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    signer TEXT NOT NULL,
                    canonical_payload_sha256 TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS rf_telemetry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    band TEXT NOT NULL,
                    channel INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS network_services (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    device_category TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    UNIQUE(engagement_id, host, port, protocol),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS reviewer_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS rbac_operators (
                    username TEXT PRIMARY KEY,
                    role TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS config_baselines (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id TEXT NOT NULL,
                    baseline_label TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS asset_fingerprints (
                    engagement_id TEXT NOT NULL,
                    fingerprint_id TEXT NOT NULL,
                    observed_mac TEXT NOT NULL,
                    device_category TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    PRIMARY KEY (engagement_id, fingerprint_id),
                    FOREIGN KEY (engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS network_profiles (
                    profile_id TEXT PRIMARY KEY,
                    profile_name TEXT NOT NULL,
                    engagement_id TEXT NOT NULL DEFAULT '',
                    ssid TEXT NOT NULL DEFAULT '',
                    network_signature TEXT NOT NULL DEFAULT '',
                    authorization_verified INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._ensure_additive_columns(conn)
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            cur_ver = int(row["v"]) if row and row["v"] is not None else 0
            if cur_ver < 1:
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (1, utc_now_iso()),
                )
            if cur_ver < 2:
                self._migrate_v1_to_v2(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (2, utc_now_iso()),
                )

    @staticmethod
    def _ensure_additive_columns(conn: sqlite3.Connection) -> None:
        rem_cols = {r["name"] for r in conn.execute("PRAGMA table_info(remediation)").fetchall()}
        if rem_cols and "retest_id" not in rem_cols:
            conn.execute("ALTER TABLE remediation ADD COLUMN retest_id TEXT NOT NULL DEFAULT ''")

    @staticmethod
    def _migrate_v1_to_v2(conn: sqlite3.Connection) -> None:
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(audit_logs)").fetchall()}
        if "operator_role" not in cols:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN operator_role TEXT NOT NULL DEFAULT 'assessor'")
        if "prev_hash" not in cols:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''")
        if "entry_hash" not in cols:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''")

    def list_tables(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        return [str(r["name"]) for r in rows]

    def get_schema_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        return int(row["v"]) if row and row["v"] is not None else 0

    # --- Engagements ---
    def save_engagement(self, eng: EngagementRecord) -> None:
        eng.updated_at = utc_now_iso()
        clean_json = json.dumps(SecretRedactor.redact_mapping(eng.model_dump(mode="json")))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO engagements (
                    engagement_id, client_name, project_name, assessor_name, location, status,
                    authorization_confirmed, stop_requested, payload_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    client_name=excluded.client_name,
                    project_name=excluded.project_name,
                    assessor_name=excluded.assessor_name,
                    location=excluded.location,
                    status=excluded.status,
                    authorization_confirmed=excluded.authorization_confirmed,
                    stop_requested=excluded.stop_requested,
                    payload_json=excluded.payload_json,
                    updated_at=excluded.updated_at
                """,
                (
                    eng.engagement_id,
                    eng.client_name,
                    eng.project_name,
                    eng.assessor_name,
                    eng.location,
                    eng.status,
                    int(eng.authorization_confirmed),
                    int(eng.stop_requested),
                    clean_json,
                    eng.created_at,
                    eng.updated_at,
                ),
            )

    def get_engagement(self, engagement_id: str) -> EngagementRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
        if not row:
            return None
        return EngagementRecord.model_validate_json(row["payload_json"])

    def list_engagements(self) -> list[EngagementRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload_json FROM engagements ORDER BY updated_at DESC").fetchall()
        return [EngagementRecord.model_validate_json(r["payload_json"]) for r in rows]

    # --- Wireless Networks & Access Points ---
    def save_wireless_networks(self, engagement_id: str, networks: list[WirelessNetworkSummary]) -> None:
        with self._connect() as conn:
            for net in networks:
                net.engagement_id = engagement_id
                conn.execute(
                    """
                    INSERT INTO wireless_networks (engagement_id, ssid, network_role, bssid_count, payload_json, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, ssid) DO UPDATE SET
                        network_role=excluded.network_role,
                        bssid_count=excluded.bssid_count,
                        payload_json=excluded.payload_json,
                        last_seen=excluded.last_seen
                    """,
                    (
                        engagement_id,
                        net.ssid,
                        net.network_role,
                        net.bssid_count,
                        net.model_dump_json(),
                        net.last_seen,
                    ),
                )

    def list_wireless_networks(self, engagement_id: str) -> list[WirelessNetworkSummary]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM wireless_networks WHERE engagement_id = ? ORDER BY ssid",
                (engagement_id,),
            ).fetchall()
        return [WirelessNetworkSummary.model_validate_json(r["payload_json"]) for r in rows]

    def save_access_points(self, engagement_id: str, aps: list[AccessPointRecord]) -> None:
        with self._connect() as conn:
            for ap in aps:
                ap.engagement_id = engagement_id
                clean = SecretRedactor.redact_mapping(ap.model_dump(mode="json"))
                conn.execute(
                    """
                    INSERT INTO access_points (
                        engagement_id, bssid, ssid, band, channel, security_mode,
                        rogue_classification, payload_json, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, bssid, ssid) DO UPDATE SET
                        band=excluded.band,
                        channel=excluded.channel,
                        security_mode=excluded.security_mode,
                        rogue_classification=excluded.rogue_classification,
                        payload_json=excluded.payload_json,
                        last_seen=excluded.last_seen
                    """,
                    (
                        engagement_id,
                        ap.bssid,
                        ap.ssid,
                        ap.band.value,
                        ap.channel,
                        ap.security_mode,
                        ap.rogue_classification.value,
                        json.dumps(clean),
                        ap.first_seen,
                        ap.last_seen,
                    ),
                )

    def list_access_points(self, engagement_id: str) -> list[AccessPointRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM access_points WHERE engagement_id = ? ORDER BY ssid, bssid",
                (engagement_id,),
            ).fetchall()
        return [AccessPointRecord.model_validate_json(r["payload_json"]) for r in rows]

    # --- Wireless Clients ---
    def save_wireless_clients(self, engagement_id: str, clients: list[WirelessClientRecord]) -> None:
        with self._connect() as conn:
            for cl in clients:
                cl.engagement_id = engagement_id
                clean = SecretRedactor.redact_mapping(cl.model_dump(mode="json"))
                conn.execute(
                    """
                    INSERT INTO wireless_clients (
                        engagement_id, client_mac, mac_randomized, oui_vendor,
                        associated_bssid, payload_json, observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, client_mac) DO UPDATE SET
                        mac_randomized=excluded.mac_randomized,
                        oui_vendor=excluded.oui_vendor,
                        associated_bssid=excluded.associated_bssid,
                        payload_json=excluded.payload_json,
                        observed_at=excluded.observed_at
                    """,
                    (
                        engagement_id,
                        cl.client_mac,
                        int(cl.mac_randomized),
                        cl.oui_vendor,
                        cl.associated_bssid,
                        json.dumps(clean),
                        cl.observed_at,
                    ),
                )

    def list_wireless_clients(self, engagement_id: str) -> list[WirelessClientRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM wireless_clients WHERE engagement_id = ? ORDER BY client_mac",
                (engagement_id,),
            ).fetchall()
        return [WirelessClientRecord.model_validate_json(r["payload_json"]) for r in rows]

    # --- Bluetooth Devices ---
    def save_bluetooth_devices(self, engagement_id: str, devices: list[BluetoothDeviceRecord]) -> None:
        with self._connect() as conn:
            for dev in devices:
                dev.engagement_id = engagement_id
                clean = SecretRedactor.redact_mapping(dev.model_dump(mode="json"))
                conn.execute(
                    """
                    INSERT INTO bluetooth_devices (
                        engagement_id, address, address_type, device_name,
                        protocol_type, manufacturer, payload_json, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, address) DO UPDATE SET
                        address_type=excluded.address_type,
                        device_name=excluded.device_name,
                        protocol_type=excluded.protocol_type,
                        manufacturer=excluded.manufacturer,
                        payload_json=excluded.payload_json,
                        last_seen=excluded.last_seen
                    """,
                    (
                        engagement_id,
                        dev.address,
                        dev.address_type,
                        dev.device_name,
                        dev.protocol_type,
                        dev.manufacturer,
                        json.dumps(clean),
                        dev.first_seen,
                        dev.last_seen,
                    ),
                )

    def list_bluetooth_devices(self, engagement_id: str) -> list[BluetoothDeviceRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM bluetooth_devices WHERE engagement_id = ? ORDER BY address",
                (engagement_id,),
            ).fetchall()
        return [BluetoothDeviceRecord.model_validate_json(r["payload_json"]) for r in rows]

    # --- Findings / Vulnerabilities & Remediation ---
    @staticmethod
    def _migrate_and_prune_duplicate_finding_ids(
        conn: sqlite3.Connection,
        engagement_id: str,
        keep_id: str,
        stale_ids: list[str],
        updated_at: str,
    ) -> None:
        for stale_id in stale_ids:
            rem_row = conn.execute(
                "SELECT status, assigned_to, notes, retested_by FROM remediation WHERE engagement_id = ? AND finding_id = ?",
                (engagement_id, stale_id),
            ).fetchone()
            if rem_row and (
                rem_row["assigned_to"]
                or rem_row["notes"]
                or rem_row["retested_by"]
                or rem_row["status"] != RetestStatus.OPEN.value
            ):
                existing_rem = conn.execute(
                    "SELECT 1 FROM remediation WHERE engagement_id = ? AND finding_id = ?",
                    (engagement_id, keep_id),
                ).fetchone()
                if not existing_rem:
                    conn.execute(
                        """
                        INSERT INTO remediation (engagement_id, finding_id, status, assigned_to, notes, retested_by, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            engagement_id,
                            keep_id,
                            rem_row["status"],
                            rem_row["assigned_to"],
                            rem_row["notes"],
                            rem_row["retested_by"],
                            updated_at,
                        ),
                    )
            conn.execute(
                "DELETE FROM remediation WHERE engagement_id = ? AND finding_id = ?",
                (engagement_id, stale_id),
            )
            conn.execute(
                "DELETE FROM vulnerabilities WHERE engagement_id = ? AND finding_id = ?",
                (engagement_id, stale_id),
            )

    def save_findings(self, engagement_id: str, findings: list[Finding]) -> None:
        with self._connect() as conn:
            for f in findings:
                f.engagement_id = engagement_id
                f.evidence = SecretRedactor.redact_text(f.evidence)
                f.poc = SecretRedactor.redact_text(f.poc)
                f.description = SecretRedactor.redact_text(f.description)
                f.updated_at = utc_now_iso()

                existing_rows = (
                    conn.execute(
                        "SELECT finding_id FROM vulnerabilities WHERE engagement_id = ? AND fingerprint = ? ORDER BY finding_id",
                        (engagement_id, f.fingerprint),
                    ).fetchall()
                    if f.fingerprint
                    else []
                )
                existing_ids = [str(r["finding_id"]) for r in existing_rows]

                if f.finding_id.startswith("TEMP-"):
                    canonical = next((eid for eid in existing_ids if not eid.startswith("TEMP-")), None)
                    if canonical is not None:
                        f.finding_id = canonical
                    elif existing_ids:
                        f.finding_id = existing_ids[0]
                stale_ids = [eid for eid in existing_ids if eid != f.finding_id]
                if stale_ids:
                    self._migrate_and_prune_duplicate_finding_ids(
                        conn, engagement_id, f.finding_id, stale_ids, f.updated_at
                    )

                clean = SecretRedactor.redact_mapping(f.model_dump(mode="json"))
                conn.execute(
                    """
                    INSERT INTO vulnerabilities (
                        finding_id, engagement_id, fingerprint, module_id, title, severity,
                        affected_asset, validation_status, retest_status, payload_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, finding_id) DO UPDATE SET
                        fingerprint=excluded.fingerprint,
                        module_id=excluded.module_id,
                        title=excluded.title,
                        severity=excluded.severity,
                        affected_asset=excluded.affected_asset,
                        validation_status=excluded.validation_status,
                        retest_status=excluded.retest_status,
                        payload_json=excluded.payload_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        f.finding_id,
                        engagement_id,
                        f.fingerprint,
                        f.module_id,
                        f.title,
                        f.severity.value,
                        f.affected_asset,
                        f.validation_status.value,
                        f.retest_status.value,
                        json.dumps(clean),
                        f.created_at,
                        f.updated_at,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO remediation (engagement_id, finding_id, status, assigned_to, notes, retested_by, updated_at)
                    VALUES (?, ?, ?, '', '', '', ?)
                    ON CONFLICT(engagement_id, finding_id) DO UPDATE SET
                        status=excluded.status,
                        updated_at=excluded.updated_at
                    """,
                    (engagement_id, f.finding_id, f.retest_status.value, f.updated_at),
                )

    def reconcile_canonical_findings(
        self,
        engagement_id: str,
        canonical_findings: list[Finding],
        *,
        executed_modules: set[str] | None = None,
    ) -> None:
        """Persist canonical M13 findings and remove stale TEMP-* or superseded module rows."""
        if canonical_findings:
            self.save_findings(engagement_id, canonical_findings)
        keep_ids = {f.finding_id for f in canonical_findings}
        keep_fps = {f.fingerprint for f in canonical_findings if f.fingerprint}
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT finding_id, fingerprint, module_id FROM vulnerabilities WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchall()
            to_remove: list[str] = []
            for row in rows:
                fid = str(row["finding_id"])
                fp = str(row["fingerprint"] or "")
                mod = str(row["module_id"] or "")
                if fid in keep_ids:
                    continue
                if fid.startswith("TEMP-"):
                    to_remove.append(fid)
                elif executed_modules and mod in executed_modules and fp not in keep_fps:
                    to_remove.append(fid)
            for fid in to_remove:
                conn.execute(
                    "DELETE FROM remediation WHERE engagement_id = ? AND finding_id = ?",
                    (engagement_id, fid),
                )
                conn.execute(
                    "DELETE FROM vulnerabilities WHERE engagement_id = ? AND finding_id = ?",
                    (engagement_id, fid),
                )

    def list_findings(self, engagement_id: str) -> list[Finding]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM vulnerabilities WHERE engagement_id = ? ORDER BY finding_id",
                (engagement_id,),
            ).fetchall()
        return [Finding.model_validate_json(r["payload_json"]) for r in rows]

    def update_remediation(
        self,
        engagement_id: str,
        finding_id: str,
        status: RetestStatus,
        *,
        assigned_to: str = "",
        notes: str = "",
        retested_by: str = "",
    ) -> RemediationRecord:
        findings = self.list_findings(engagement_id)
        target = next((f for f in findings if f.finding_id == finding_id), None)
        if target is None:
            raise KeyError(f"Finding '{finding_id}' not found in engagement '{engagement_id}'.")
        target.retest_status = status
        self.save_findings(engagement_id, [target])
        rec = RemediationRecord(
            retest_id=target.retest_id or f"RET-{finding_id}",
            engagement_id=engagement_id,
            finding_id=finding_id,
            status=status,
            assigned_to=assigned_to,
            notes=SecretRedactor.redact_text(notes),
            retested_by=retested_by,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO remediation (engagement_id, finding_id, retest_id, status, assigned_to, notes, retested_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, finding_id) DO UPDATE SET
                    retest_id=excluded.retest_id,
                    status=excluded.status,
                    assigned_to=excluded.assigned_to,
                    notes=excluded.notes,
                    retested_by=excluded.retested_by,
                    updated_at=excluded.updated_at
                """,
                (
                    rec.engagement_id,
                    rec.finding_id,
                    rec.retest_id,
                    rec.status.value,
                    rec.assigned_to,
                    rec.notes,
                    rec.retested_by,
                    rec.updated_at,
                ),
            )
        return rec

    def list_remediations(self, engagement_id: str) -> list[RemediationRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM remediation WHERE engagement_id = ? ORDER BY finding_id",
                (engagement_id,),
            ).fetchall()
        return [
            RemediationRecord(
                retest_id=str(r["retest_id"]) if "retest_id" in r.keys() and r["retest_id"] else f"RET-{r['finding_id']}",
                engagement_id=r["engagement_id"],
                finding_id=r["finding_id"],
                status=RetestStatus(r["status"]),
                assigned_to=r["assigned_to"],
                notes=r["notes"],
                retested_by=r["retested_by"],
                updated_at=r["updated_at"],
            )
            for r in rows
        ]

    # --- M29 Config Baselines & M32 Asset Fingerprints ---
    def save_config_baseline(self, engagement_id: str, label: str, snapshot: dict[str, Any]) -> None:
        clean = SecretRedactor.redact_mapping(snapshot)
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO config_baselines (engagement_id, baseline_label, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (engagement_id, label, json.dumps(clean), utc_now_iso()),
            )

    def get_latest_config_baseline(self, engagement_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT baseline_label, payload_json, created_at FROM config_baselines WHERE engagement_id = ? ORDER BY id DESC LIMIT 1",
                (engagement_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "baseline_label": str(row["baseline_label"]),
            "snapshot": json.loads(row["payload_json"]),
            "created_at": str(row["created_at"]),
        }

    def save_asset_fingerprints(self, engagement_id: str, records: list[dict[str, Any]]) -> None:
        with self._connect() as conn:
            for r in records:
                clean = SecretRedactor.redact_mapping(r)
                conn.execute(
                    """
                    INSERT INTO asset_fingerprints (engagement_id, fingerprint_id, observed_mac, device_category, payload_json, observed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, fingerprint_id) DO UPDATE SET
                        observed_mac=excluded.observed_mac,
                        device_category=excluded.device_category,
                        payload_json=excluded.payload_json,
                        observed_at=excluded.observed_at
                    """,
                    (
                        engagement_id,
                        str(r.get("fingerprint_id", "")),
                        str(r.get("observed_mac", "")),
                        str(r.get("device_category", "unknown")),
                        json.dumps(clean),
                        str(r.get("observed_at") or utc_now_iso()),
                    ),
                )

    def list_asset_fingerprints(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM asset_fingerprints WHERE engagement_id = ? ORDER BY observed_at DESC",
                (engagement_id,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    # --- Assessment Results ---
    def save_assessment_result(self, run_id: str, result: ModuleExecutionResult) -> None:
        status_str = result.status.value if hasattr(result.status, "value") else str(result.status)
        clean = SecretRedactor.redact_mapping(
            {
                "module_id": result.module_id,
                "module_name": result.module_name,
                "status": status_str,
                "detection_tiers_used": [t.value for t in result.detection_tiers_used],
                "unsupported_capabilities": result.unsupported_capabilities,
                "assets_in_scope": result.assets_in_scope,
                "assets_tested": result.assets_tested,
                "coverage_pct": result.coverage_pct,
                "execution_reason": result.execution_reason,
                "findings_count": len(result.findings),
                "ap_count": len(result.access_points),
                "client_count": len(result.wireless_clients),
                "bt_count": len(result.bluetooth_devices),
                "summary": result.summary,
                "artifacts": result.artifacts,
                "duration_ms": result.duration_ms,
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO assessment_results (
                    run_id, engagement_id, module_id, module_name, status, findings_count, payload_json, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    result.engagement_id,
                    result.module_id,
                    result.module_name,
                    status_str,
                    len(result.findings),
                    json.dumps(clean),
                    utc_now_iso(),
                ),
            )

    def list_assessment_results(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT run_id, module_id, module_name, status, findings_count, payload_json, executed_at "
                "FROM assessment_results WHERE engagement_id = ? ORDER BY executed_at DESC",
                (engagement_id,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = json.loads(r["payload_json"])
            item["run_id"] = r["run_id"]
            item["executed_at"] = r["executed_at"]
            out.append(item)
        return out

    # --- Evidence ---
    def save_evidence(self, engagement_id: str, items: list[EvidenceItem]) -> None:
        with self._connect() as conn:
            for ev in items:
                ev.engagement_id = engagement_id
                ev.summary = SecretRedactor.redact_text(ev.summary)
                clean = SecretRedactor.redact_mapping(ev.model_dump(mode="json"))
                conn.execute(
                    """
                    INSERT INTO evidence (
                        evidence_id, engagement_id, finding_id, module_id, evidence_type,
                        title, file_path, sha256_hash, payload_json, captured_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(evidence_id) DO UPDATE SET
                        finding_id=excluded.finding_id,
                        sha256_hash=excluded.sha256_hash,
                        payload_json=excluded.payload_json
                    """,
                    (
                        ev.evidence_id,
                        engagement_id,
                        ev.finding_id,
                        ev.module_id,
                        ev.evidence_type,
                        ev.title,
                        ev.file_path,
                        ev.sha256_hash,
                        json.dumps(clean),
                        ev.captured_at,
                    ),
                )

    def list_evidence(self, engagement_id: str) -> list[EvidenceItem]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM evidence WHERE engagement_id = ? ORDER BY captured_at DESC",
                (engagement_id,),
            ).fetchall()
        return [EvidenceItem.model_validate_json(r["payload_json"]) for r in rows]

    # --- CVE Records ---
    def upsert_cve_records(self, cves: list[dict[str, Any]]) -> None:
        now = utc_now_iso()
        with self._connect() as conn:
            for cve in cves:
                conn.execute(
                    """
                    INSERT INTO cve_records (
                        cve_id, category, vendor, product, min_version, max_version, cvss_score, payload_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        category=excluded.category,
                        vendor=excluded.vendor,
                        product=excluded.product,
                        min_version=excluded.min_version,
                        max_version=excluded.max_version,
                        cvss_score=excluded.cvss_score,
                        payload_json=excluded.payload_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        str(cve["cve_id"]),
                        str(cve.get("category", "firmware")),
                        str(cve.get("vendor", "")),
                        str(cve.get("product", "")),
                        str(cve.get("min_version", "0.0.0")),
                        str(cve.get("max_version", "0.0.0")),
                        float(cve.get("cvss_score", 0.0)),
                        json.dumps(cve),
                        now,
                    ),
                )

    def list_cve_records(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload_json FROM cve_records ORDER BY cvss_score DESC").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    # --- Alerts ---
    def save_alerts(self, engagement_id: str, alerts: list[AlertRecord]) -> None:
        with self._connect() as conn:
            for al in alerts:
                al.engagement_id = engagement_id
                clean = SecretRedactor.redact_mapping(al.model_dump(mode="json"))
                conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, engagement_id, alert_type, severity, classification,
                        affected_asset, mac_bssid, payload_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(alert_id) DO NOTHING
                    """,
                    (
                        al.alert_id,
                        engagement_id,
                        al.alert_type,
                        al.severity.value,
                        al.classification,
                        al.affected_asset,
                        al.mac_bssid,
                        json.dumps(clean),
                        al.created_at,
                    ),
                )

    def list_alerts(self, engagement_id: str) -> list[AlertRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM alerts WHERE engagement_id = ? ORDER BY created_at DESC",
                (engagement_id,),
            ).fetchall()
        return [AlertRecord.model_validate_json(r["payload_json"]) for r in rows]

    # --- Audit Logs (Tamper-Evident SHA-256 Hash Chain) ---
    @staticmethod
    def _compute_audit_hash(
        prev_hash: str,
        engagement_id: str,
        actor: str,
        operator_role: str,
        action: str,
        module_id: str,
        target: str,
        status: str,
        details: str,
        timestamp: str,
    ) -> str:
        raw = "|".join([prev_hash, engagement_id, actor, operator_role, action, module_id, target, status, details, timestamp])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        clean_details = SecretRedactor.redact_text(entry.details)
        with self._connect() as conn:
            last = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = str(last["entry_hash"]) if last and last["entry_hash"] else ("0" * 64)
            entry_hash = self._compute_audit_hash(
                prev_hash,
                entry.engagement_id,
                entry.actor,
                entry.operator_role,
                entry.action,
                entry.module_id,
                entry.target,
                entry.status,
                clean_details,
                entry.timestamp,
            )
            entry.prev_hash = prev_hash
            entry.entry_hash = entry_hash
            conn.execute(
                """
                INSERT INTO audit_logs (
                    engagement_id, actor, operator_role, action, module_id, target, status,
                    details, evidence_refs_json, prev_hash, entry_hash, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.engagement_id,
                    entry.actor,
                    entry.operator_role,
                    entry.action,
                    entry.module_id,
                    entry.target,
                    entry.status,
                    clean_details,
                    json.dumps(entry.evidence_refs),
                    prev_hash,
                    entry_hash,
                    entry.timestamp,
                ),
            )

    def list_audit_logs(self, engagement_id: str | None = None) -> list[AuditLogEntry]:
        with self._connect() as conn:
            if engagement_id is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_logs WHERE engagement_id = ? ORDER BY id DESC",
                    (engagement_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC").fetchall()
        return [
            AuditLogEntry(
                engagement_id=r["engagement_id"],
                actor=r["actor"],
                operator_role=r["operator_role"] if "operator_role" in r.keys() else "assessor",
                action=r["action"],
                module_id=r["module_id"],
                target=r["target"],
                status=r["status"],
                details=r["details"],
                evidence_refs=json.loads(r["evidence_refs_json"]),
                prev_hash=r["prev_hash"] if "prev_hash" in r.keys() else "",
                entry_hash=r["entry_hash"] if "entry_hash" in r.keys() else "",
                timestamp=r["timestamp"],
            )
            for r in rows
        ]

    def verify_audit_chain(self) -> tuple[bool, str]:
        """Verify tamper-evident SHA-256 hash chain across all audit log entries."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
        expected_prev = "0" * 64
        for r in rows:
            eh = r["entry_hash"] if "entry_hash" in r.keys() else ""
            if not eh:
                continue
            if r["prev_hash"] != expected_prev:
                return False, f"Audit log chain break at id={r['id']}: prev_hash mismatch."
            recomputed = self._compute_audit_hash(
                r["prev_hash"],
                r["engagement_id"],
                r["actor"],
                r["operator_role"],
                r["action"],
                r["module_id"],
                r["target"],
                r["status"],
                r["details"],
                r["timestamp"],
            )
            if recomputed != eh:
                return False, f"Audit log entry tampered at id={r['id']}."
            expected_prev = eh
        return True, f"Verified {len(rows)} audit log entry/entries intact."

    # --- Sensors, Signed Manifests, RF Telemetry, Network Services, Reviewer Decisions, RBAC ---
    def save_sensor(self, sensor: SensorRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sensors (sensor_id, site_id, site_name, status, payload_json, last_heartbeat)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(sensor_id) DO UPDATE SET
                    site_id=excluded.site_id,
                    site_name=excluded.site_name,
                    status=excluded.status,
                    payload_json=excluded.payload_json,
                    last_heartbeat=excluded.last_heartbeat
                """,
                (
                    sensor.sensor_id,
                    sensor.site_id,
                    sensor.site_name,
                    sensor.status,
                    sensor.model_dump_json(),
                    sensor.last_heartbeat,
                ),
            )

    def get_sensor(self, sensor_id: str) -> SensorRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM sensors WHERE sensor_id = ?", (sensor_id,)).fetchone()
        return SensorRecord.model_validate_json(row["payload_json"]) if row else None

    def list_sensors(self) -> list[SensorRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload_json FROM sensors ORDER BY site_id, sensor_id").fetchall()
        return [SensorRecord.model_validate_json(r["payload_json"]) for r in rows]

    def save_signed_manifest(self, manifest: SignedEvidenceManifest) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO signed_manifests (
                    manifest_id, engagement_id, signer, canonical_payload_sha256, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    manifest.manifest_id,
                    manifest.engagement_id,
                    manifest.signer,
                    manifest.canonical_payload_sha256,
                    manifest.model_dump_json(),
                    manifest.created_at,
                ),
            )

    def get_latest_manifest(self, engagement_id: str) -> SignedEvidenceManifest | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM signed_manifests WHERE engagement_id = ? ORDER BY created_at DESC LIMIT 1",
                (engagement_id,),
            ).fetchone()
        return SignedEvidenceManifest.model_validate_json(row["payload_json"]) if row else None

    def save_rf_observations(self, engagement_id: str, observations: list[RFSpectrumObservation]) -> None:
        with self._connect() as conn:
            for obs in observations:
                obs.engagement_id = engagement_id
                conn.execute(
                    "INSERT INTO rf_telemetry (engagement_id, band, channel, payload_json, observed_at) VALUES (?, ?, ?, ?, ?)",
                    (engagement_id, obs.band.value, obs.channel, obs.model_dump_json(), obs.observed_at),
                )

    def list_rf_observations(self, engagement_id: str) -> list[RFSpectrumObservation]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM rf_telemetry WHERE engagement_id = ? ORDER BY id DESC",
                (engagement_id,),
            ).fetchall()
        return [RFSpectrumObservation.model_validate_json(r["payload_json"]) for r in rows]

    def save_network_services(self, engagement_id: str, services: list[NetworkServiceRecord]) -> None:
        with self._connect() as conn:
            for svc in services:
                svc.engagement_id = engagement_id
                conn.execute(
                    """
                    INSERT INTO network_services (
                        engagement_id, host, port, protocol, service_name, device_category, payload_json, observed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(engagement_id, host, port, protocol) DO UPDATE SET
                        service_name=excluded.service_name,
                        device_category=excluded.device_category,
                        payload_json=excluded.payload_json,
                        observed_at=excluded.observed_at
                    """,
                    (
                        engagement_id,
                        svc.host,
                        svc.port,
                        svc.protocol,
                        svc.service_name,
                        svc.device_category,
                        svc.model_dump_json(),
                        svc.observed_at,
                    ),
                )

    def list_network_services(self, engagement_id: str) -> list[NetworkServiceRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM network_services WHERE engagement_id = ? ORDER BY host, port",
                (engagement_id,),
            ).fetchall()
        return [NetworkServiceRecord.model_validate_json(r["payload_json"]) for r in rows]

    def apply_reviewer_decision(self, decision: ReviewerDecision) -> Finding:
        findings = self.list_findings(decision.engagement_id)
        target = next((f for f in findings if f.finding_id == decision.finding_id), None)
        if target is None:
            raise KeyError(f"Finding '{decision.finding_id}' not found in '{decision.engagement_id}'.")
        if decision.decision == "false_positive":
            target.validation_status = ValidationStatus.FALSE_POSITIVE
            target.risk_score = 0.0
        elif decision.decision == "confirm":
            target.validation_status = ValidationStatus.CONFIRMED
        elif decision.decision == "severity_override" and decision.new_severity is not None:
            target.severity = decision.new_severity
        elif decision.decision == "risk_accepted":
            target.retest_status = RetestStatus.RISK_ACCEPTED
        target.reviewer_override_by = decision.reviewer
        target.reviewer_override_reason = decision.reason
        self.save_findings(decision.engagement_id, [target])
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviewer_decisions (
                    engagement_id, finding_id, reviewer, decision, reason, payload_json, approved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.engagement_id,
                    decision.finding_id,
                    decision.reviewer,
                    decision.decision,
                    decision.reason,
                    decision.model_dump_json(),
                    decision.approved_at,
                ),
            )
        return target

    def save_rbac_operator(self, op: RBACOperator) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO rbac_operators (username, role, display_name, active, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    role=excluded.role,
                    display_name=excluded.display_name,
                    active=excluded.active,
                    payload_json=excluded.payload_json
                """,
                (op.username, op.role.value, op.display_name, int(op.active), op.model_dump_json(), op.created_at),
            )

    def get_rbac_operator(self, username: str) -> RBACOperator | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM rbac_operators WHERE username = ?", (username,)).fetchone()
        return RBACOperator.model_validate_json(row["payload_json"]) if row else None

    def list_rbac_operators(self) -> list[RBACOperator]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload_json FROM rbac_operators ORDER BY username").fetchall()
        return [RBACOperator.model_validate_json(r["payload_json"]) for r in rows]

    # --- Database Integrity, Backup, Restore & Retention Sanitization ---
    def verify_integrity(self) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
            sqlite_ok = str(row[0]).lower() == "ok" if row else False
        chain_ok, chain_msg = self.verify_audit_chain()
        return {
            "sqlite_integrity_ok": sqlite_ok,
            "audit_chain_ok": chain_ok,
            "audit_chain_message": chain_msg,
            "schema_version": self.get_schema_version(),
        }

    def backup_database(self, dest_path: Path) -> tuple[Path, str]:
        dest = Path(dest_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self.db_path)) as src_conn:
            with sqlite3.connect(str(dest)) as dst_conn:
                src_conn.backup(dst_conn)
        restrict_file_permissions(dest)
        digest = hashlib.sha256(dest.read_bytes()).hexdigest()
        return dest, digest

    def restore_database(self, src_path: Path) -> None:
        src = Path(src_path)
        if not src.exists():
            raise FileNotFoundError(f"Backup file not found: {src}")
        with sqlite3.connect(str(src)) as chk:
            res = chk.execute("PRAGMA integrity_check;").fetchone()
            if not res or str(res[0]).lower() != "ok":
                raise ValueError("Backup database failed SQLite integrity check; aborting restore.")
        with sqlite3.connect(str(src)) as src_conn:
            with sqlite3.connect(str(self.db_path)) as dst_conn:
                src_conn.backup(dst_conn)
        self._init_schema()

    def sanitize_engagement_data(self, engagement_id: str) -> dict[str, int]:
        """Sanitize/purge sensitive raw telemetry & evidence for an engagement while preserving audit log."""
        with self._connect() as conn:
            c1 = conn.execute("DELETE FROM wireless_clients WHERE engagement_id = ?", (engagement_id,)).rowcount
            c2 = conn.execute("DELETE FROM evidence WHERE engagement_id = ?", (engagement_id,)).rowcount
            c3 = conn.execute("DELETE FROM alerts WHERE engagement_id = ?", (engagement_id,)).rowcount
            c4 = conn.execute("DELETE FROM rf_telemetry WHERE engagement_id = ?", (engagement_id,)).rowcount
        self.append_audit_log(
            AuditLogEntry(
                engagement_id=engagement_id,
                action="data_sanitized",
                module_id="M15",
                target=engagement_id,
                details=f"Purged clients={c1}, evidence={c2}, alerts={c3}, rf={c4}.",
            )
        )
        return {"clients": c1, "evidence": c2, "alerts": c3, "rf_telemetry": c4}

    # --- Network Auto-Discovery Profiles (non-secret metadata only) ---
    def save_network_profile(self, profile: NetworkProfileRecord) -> None:
        profile.updated_at = utc_now_iso()
        clean = SecretRedactor.redact_mapping(profile.model_dump(mode="json"))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO network_profiles (
                    profile_id, profile_name, engagement_id, ssid, network_signature,
                    authorization_verified, payload_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(profile_id) DO UPDATE SET
                    profile_name=excluded.profile_name,
                    engagement_id=excluded.engagement_id,
                    ssid=excluded.ssid,
                    network_signature=excluded.network_signature,
                    authorization_verified=excluded.authorization_verified,
                    payload_json=excluded.payload_json,
                    updated_at=excluded.updated_at
                """,
                (
                    profile.profile_id,
                    profile.profile_name,
                    profile.engagement_id,
                    profile.ssid,
                    profile.network_signature,
                    int(profile.authorization_verified),
                    json.dumps(clean),
                    profile.updated_at,
                ),
            )

    def get_network_profile(self, profile_id: str) -> NetworkProfileRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM network_profiles WHERE profile_id = ?",
                (profile_id,),
            ).fetchone()
        return NetworkProfileRecord.model_validate_json(row["payload_json"]) if row else None

    def list_network_profiles(self) -> list[NetworkProfileRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM network_profiles ORDER BY authorization_verified DESC, updated_at DESC"
            ).fetchall()
        return [NetworkProfileRecord.model_validate_json(r["payload_json"]) for r in rows]

    def match_network_profile(
        self,
        *,
        ssid: str = "",
        bssid: str = "",
        gateways: list[str] | None = None,
        subnets: list[str] | None = None,
        dns_suffixes: list[str] | None = None,
        network_signature: str = "",
    ) -> NetworkProfileRecord | None:
        profiles = self.list_network_profiles()
        best: tuple[int, NetworkProfileRecord] | None = None
        gw_set = set(gateways or [])
        sub_set = set(subnets or [])
        sfx_set = {s.lower() for s in (dns_suffixes or [])}
        bssid_u = bssid.strip().upper()
        ssid_l = ssid.strip().lower()

        for p in profiles:
            score = 0
            if network_signature and p.network_signature == network_signature:
                score += 10
            if ssid_l and p.ssid.strip().lower() == ssid_l:
                score += 5
            if bssid_u and any(pat.upper() in bssid_u or bssid_u == pat.upper() for pat in p.bssid_patterns):
                score += 4
            if gw_set and gw_set & set(p.gateway_ips):
                score += 3
            if sub_set and sub_set & set(p.subnets_cidr):
                score += 3
            if sfx_set and sfx_set & {x.lower() for x in p.dns_suffixes}:
                score += 2
            if p.authorization_verified and score > 0:
                score += 2
            if score >= 5 and (best is None or score > best[0]):
                best = (score, p)
        return best[1] if best else None

    def enforce_retention(self, *, reference_now: datetime | None = None) -> list[str]:
        now = reference_now or datetime.now(UTC)
        purged: list[str] = []
        for eng in self.list_engagements():
            updated = datetime.fromisoformat(eng.updated_at.replace("Z", "+00:00"))
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=UTC)
            if eng.retention_days > 0 and now - updated > timedelta(days=eng.retention_days):
                self.sanitize_engagement_data(eng.engagement_id)
                purged.append(eng.engagement_id)
        return purged
