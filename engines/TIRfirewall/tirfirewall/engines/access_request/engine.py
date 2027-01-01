"""M51 — Network Access Request Management (submit → risk-assess → approve → design → verify)."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.topology.path_calc import calculate_end_to_end_path
from tirfirewall.security.audit import AuditLogger


class AccessRequestManager:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLogger, policy_repo: UnifiedPolicyRepository) -> None:
        self.conn = conn
        self.audit = audit
        self.policy_repo = policy_repo

    def submit(
        self,
        engagement_id: str,
        requester: str,
        src_ip: str,
        dst_ip: str,
        protocol: str,
        port: int,
        justification: str,
        business_app: str | None = None,
        src_zone: str | None = None,
        dst_zone: str | None = None,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        if not justification.strip():
            raise ValueError("Access request requires a business justification.")
        norms = self.policy_repo.list_latest_normalized_for_engagement(engagement_id)
        path_res = calculate_end_to_end_path(norms, src_ip, dst_ip, protocol, port)
        req_id = f"NAR-{uuid.uuid4().hex[:8].upper()}"
        verdict = "ALREADY_ALLOWED" if path_res["overall_verdict"] == "ALLOWED" else (
            "HIGH_RISK_PORT" if port in (22, 23, 3389, 445, 1433, 3306, 5432, 5985, 5986) else "STANDARD_REVIEW"
        )
        now = datetime.now(UTC).isoformat()
        self.conn.execute(
            """
            INSERT INTO access_requests
            (request_id, engagement_id, requester, business_app, justification,
             src_ip, dst_ip, protocol, port, src_zone, dst_zone, expires_at,
             status, risk_verdict, path_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'RISK_ASSESSED', ?, ?, ?, ?)
            """,
            (
                req_id, engagement_id, requester, business_app, justification,
                src_ip, dst_ip, protocol.lower(), port, src_zone, dst_zone, expires_at,
                verdict, json.dumps(path_res), now, now,
            ),
        )
        self.conn.commit()
        self.audit.log(
            action="access_request.submitted",
            actor=requester,
            target=req_id,
            engagement_id=engagement_id,
            details={"flow": f"{src_ip}->{dst_ip}:{protocol}/{port}", "verdict": verdict},
        )
        return self.get(req_id) or {}

    def decide(self, request_id: str, decision: str, approver: str, comment: str = "") -> dict[str, Any]:
        dec = decision.strip().upper()
        if dec not in ("APPROVED", "REJECTED", "CLOSED"):
            raise ValueError("Decision must be APPROVED, REJECTED, or CLOSED.")
        now = datetime.now(UTC).isoformat()
        cur = self.conn.execute(
            "UPDATE access_requests SET status = ?, approver = ?, decision_comment = ?, updated_at = ? WHERE request_id = ?",
            (dec, approver, comment, now, request_id),
        )
        if cur.rowcount == 0:
            raise KeyError(f"Access request '{request_id}' not found.")
        self.conn.commit()
        self.audit.log(action="access_request.decided", actor=approver, target=request_id, details={"decision": dec})
        return self.get(request_id) or {}

    def get(self, request_id: str) -> dict[str, Any] | None:
        row = self.conn.execute("SELECT * FROM access_requests WHERE request_id = ?", (request_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        for col in ("path_json", "design_json", "verify_json"):
            val = d.pop(col, None)
            d[col.replace("_json", "")] = json.loads(val) if val else None
        return d

    def list_requests(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute("SELECT request_id FROM access_requests WHERE engagement_id = ? ORDER BY created_at DESC", (engagement_id,)).fetchall()
        else:
            rows = self.conn.execute("SELECT request_id FROM access_requests ORDER BY created_at DESC").fetchall()
        return [x for r in rows if (x := self.get(r["request_id"])) is not None]
