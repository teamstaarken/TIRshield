"""M42 — Periodic Rule Recertification campaign manager (certify / decertify / modify)."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from tirfirewall.security.audit import AuditLogger

VALID_DECISIONS = frozenset({"CERTIFIED", "DECERTIFIED", "MODIFICATION_REQUESTED"})


class RecertificationManager:
    """Runs periodic rule-recertification campaigns with due dates & audit trail."""

    def __init__(self, conn: sqlite3.Connection, audit: AuditLogger) -> None:
        self.conn = conn
        self.audit = audit

    def start_campaign(
        self,
        engagement_id: str,
        due_days: int = 30,
        actor: str = "analyst",
    ) -> dict[str, Any]:
        campaign_id = f"RECERT-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(UTC)
        due_date = (now + timedelta(days=due_days)).date().isoformat()
        rows = self.conn.execute(
            "SELECT asset_id, rule_id FROM normalized_rules WHERE engagement_id = ? AND is_latest = 1 AND enabled = 1",
            (engagement_id,),
        ).fetchall()
        for r in rows:
            rec_id = f"RC-{uuid.uuid4().hex[:10].upper()}"
            self.conn.execute(
                """
                INSERT INTO recertification_records
                (recert_id, campaign_id, engagement_id, asset_id, rule_id, status, due_date, created_at)
                VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (rec_id, campaign_id, engagement_id, r["asset_id"], r["rule_id"], due_date, now.isoformat()),
            )
        self.conn.commit()
        self.audit.log(
            action="recertification.campaign_started",
            actor=actor,
            target=campaign_id,
            engagement_id=engagement_id,
            details={"rules_queued": len(rows), "due_date": due_date},
        )
        return {"campaign_id": campaign_id, "rules_queued": len(rows), "due_date": due_date}

    def decide(
        self,
        recert_id: str,
        decision: str,
        reviewer: str,
        justification: str,
        review_cycle_days: int = 180,
    ) -> dict[str, Any]:
        dec = decision.strip().upper()
        if dec not in VALID_DECISIONS:
            raise ValueError(f"Invalid decision '{decision}'; must be one of {sorted(VALID_DECISIONS)}.")
        if not justification.strip():
            raise ValueError("Recertification decision requires a written justification.")
        now = datetime.now(UTC)
        next_due = (now + timedelta(days=review_cycle_days)).date().isoformat() if dec == "CERTIFIED" else None
        cur = self.conn.execute(
            """
            UPDATE recertification_records
            SET status = ?, reviewer = ?, justification = ?, next_review_date = ?, decided_at = ?
            WHERE recert_id = ?
            """,
            (dec, reviewer, justification, next_due, now.isoformat(), recert_id),
        )
        if cur.rowcount == 0:
            raise KeyError(f"Recertification record '{recert_id}' not found.")
        self.conn.commit()
        self.audit.log(
            action="recertification.decided",
            actor=reviewer,
            target=recert_id,
            details={"decision": dec, "next_review_date": next_due},
        )
        return {"recert_id": recert_id, "status": dec, "reviewer": reviewer, "next_review_date": next_due}

    def status(self, engagement_id: str | None = None, campaign_id: str | None = None) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if campaign_id:
            clauses.append("campaign_id = ?")
            params.append(campaign_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM recertification_records {where} ORDER BY created_at DESC",  # noqa: S608
            tuple(params),
        ).fetchall()
        records = [dict(r) for r in rows]
        today = datetime.now(UTC).date().isoformat()
        overdue = [r for r in records if r["status"] == "PENDING" and r.get("due_date") and r["due_date"] < today]
        return {
            "total": len(records),
            "pending": sum(1 for r in records if r["status"] == "PENDING"),
            "certified": sum(1 for r in records if r["status"] == "CERTIFIED"),
            "decertified": sum(1 for r in records if r["status"] == "DECERTIFIED"),
            "modification_requested": sum(1 for r in records if r["status"] == "MODIFICATION_REQUESTED"),
            "overdue_count": len(overdue),
            "records": records,
        }
