"""M44 — Formal Pre-Change Risk Analysis & Reviewer Sign-Off Workflow (wraps what-if)."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.simulation.whatif import run_whatif_analysis
from tirfirewall.security.audit import AuditLogger

VALID_APPROVALS = frozenset({"APPROVED", "REJECTED", "NEEDS_REVISION"})


class PreChangeWorkflow:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLogger) -> None:
        self.conn = conn
        self.audit = audit

    def submit(
        self,
        engagement_id: str,
        norm: NormalizedFirewallConfig,
        change_spec: dict[str, Any],
        requester: str,
    ) -> dict[str, Any]:
        """Run in-memory what-if analysis and persist a formal `CHG-XXXX` change request."""
        analysis = run_whatif_analysis(norm, change_spec)
        chg_id = f"CHG-{uuid.uuid4().hex[:8].upper()}"
        ts = datetime.now(UTC).isoformat()
        self.conn.execute(
            """
            INSERT INTO change_requests
            (change_id, engagement_id, asset_id, requester, operation, target_rule_id,
             change_spec_json, risk_verdict, risk_score_delta, analysis_json,
             approval_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
            """,
            (
                chg_id, engagement_id, norm.asset.asset_id, requester,
                analysis["operation"], analysis["target_rule_id"],
                json.dumps(change_spec), analysis["verdict"], analysis["risk_score_delta"],
                json.dumps(analysis), ts,
            ),
        )
        self.conn.commit()
        self.audit.log(
            action="prechange.submitted",
            actor=requester,
            target=chg_id,
            engagement_id=engagement_id,
            details={"verdict": analysis["verdict"], "risk_delta": analysis["risk_score_delta"]},
        )
        return {"change_id": chg_id, "approval_status": "PENDING", **analysis}

    def decide(
        self,
        change_id: str,
        decision: str,
        approver: str,
        comment: str = "",
    ) -> dict[str, Any]:
        dec = decision.strip().upper()
        if dec not in VALID_APPROVALS:
            raise ValueError(f"Invalid approval decision '{decision}'; expected {sorted(VALID_APPROVALS)}.")
        ts = datetime.now(UTC).isoformat()
        cur = self.conn.execute(
            """
            UPDATE change_requests
            SET approval_status = ?, approver = ?, approval_comment = ?, decided_at = ?
            WHERE change_id = ?
            """,
            (dec, approver, comment, ts, change_id),
        )
        if cur.rowcount == 0:
            raise KeyError(f"Change request '{change_id}' not found.")
        self.conn.commit()
        self.audit.log(
            action="prechange.decided",
            actor=approver,
            target=change_id,
            details={"decision": dec, "comment": comment},
        )
        return {"change_id": change_id, "approval_status": dec, "approver": approver}

    def list_requests(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT change_id, engagement_id, asset_id, requester, operation, target_rule_id, "
                "risk_verdict, risk_score_delta, approval_status, approver, created_at, decided_at "
                "FROM change_requests WHERE engagement_id = ? ORDER BY created_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT change_id, engagement_id, asset_id, requester, operation, target_rule_id, "
                "risk_verdict, risk_score_delta, approval_status, approver, created_at, decided_at "
                "FROM change_requests ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]
