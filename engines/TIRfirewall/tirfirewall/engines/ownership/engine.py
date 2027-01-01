"""M41 — Persistent rule-level ownership & business application mapping.

Stored independently in `rule_ownership` so assignments survive firewall config
re-uploads and enrich M40 policy queries, M42 recertification, and M43 optimization.
"""

from __future__ import annotations

import csv
import io
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.safe_io import read_file_bytes_safe


class RuleOwnershipManager:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLogger) -> None:
        self.conn = conn
        self.audit = audit

    def set_owner(
        self,
        asset_id: str,
        rule_id: str,
        owner: str,
        business_app: str | None = None,
        department: str | None = None,
        cost_center: str | None = None,
        ticket_ref: str | None = None,
        data_sensitivity: str = "internal",
        justification: str | None = None,
        expires_at: str | None = None,
        actor: str = "analyst",
    ) -> dict[str, Any]:
        ts = datetime.now(UTC).isoformat()
        self.conn.execute(
            """
            INSERT INTO rule_ownership
            (asset_id, rule_id, owner, business_app, department, cost_center,
             ticket_ref, data_sensitivity, justification, expires_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset_id, rule_id) DO UPDATE SET
                owner=excluded.owner,
                business_app=excluded.business_app,
                department=excluded.department,
                cost_center=excluded.cost_center,
                ticket_ref=excluded.ticket_ref,
                data_sensitivity=excluded.data_sensitivity,
                justification=excluded.justification,
                expires_at=excluded.expires_at,
                updated_at=excluded.updated_at
            """,
            (asset_id, rule_id, owner, business_app, department, cost_center, ticket_ref, data_sensitivity, justification, expires_at, ts),
        )
        self.conn.commit()
        self.audit.log(
            action="ownership.assigned",
            actor=actor,
            target=f"{asset_id}:{rule_id}",
            details={"owner": owner, "business_app": business_app, "ticket_ref": ticket_ref},
        )
        return {"asset_id": asset_id, "rule_id": rule_id, "owner": owner, "business_app": business_app}

    def list_owners(self, asset_id: str | None = None) -> list[dict[str, Any]]:
        if asset_id:
            rows = self.conn.execute("SELECT * FROM rule_ownership WHERE asset_id = ? ORDER BY rule_id", (asset_id,)).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM rule_ownership ORDER BY asset_id, rule_id").fetchall()
        return [dict(r) for r in rows]

    def import_csv(self, csv_path: Path, actor: str = "analyst") -> int:
        raw = read_file_bytes_safe(csv_path).decode("utf-8-sig", errors="replace")
        cnt = 0
        for row in csv.DictReader(io.StringIO(raw)):
            aid = (row.get("asset_id") or "").strip()
            rid = (row.get("rule_id") or "").strip()
            owner = (row.get("owner") or "").strip()
            if aid and rid and owner:
                self.set_owner(
                    aid, rid, owner,
                    business_app=row.get("business_app"),
                    department=row.get("department"),
                    cost_center=row.get("cost_center"),
                    ticket_ref=row.get("ticket_ref"),
                    data_sensitivity=row.get("data_sensitivity") or "internal",
                    justification=row.get("justification"),
                    expires_at=row.get("expires_at"),
                    actor=actor,
                )
                cnt += 1
        return cnt
