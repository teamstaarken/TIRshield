"""M36 — Unified Policy Repository + automatic M38 Change Event detection.

Stores immutable revision snapshots of every normalized firewall configuration inside
the shared `tirfirewall.db` SQLite database and maintains a searchable `normalized_rules`
index across all vendors and assets. Whenever a new revision arrives for an existing
asset, it automatically invokes `compute_config_drift()` (M38) to record a classified
change event!
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

from tirfirewall.core.constants import DriftClassification
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.drift.engine import compute_config_drift
from tirfirewall.security.audit import AuditLogger


class UnifiedPolicyRepository:
    """Central multi-vendor policy revision repository backed by shared SQLite."""

    def __init__(self, conn: sqlite3.Connection, audit: AuditLogger) -> None:
        self.conn = conn
        self.audit = audit

    def commit_revision(
        self,
        engagement_id: str,
        norm: NormalizedFirewallConfig,
        source_assessment_id: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Store a new normalized revision, refresh latest rule index & emit M38 change event."""
        ts = datetime.now(UTC).isoformat()
        rev_id = f"REV-{uuid.uuid4().hex[:8].upper()}"

        prev_row = self.conn.execute(
            "SELECT revision_id, raw_sha256, normalized_json FROM policy_revisions "
            "WHERE asset_id = ? ORDER BY captured_at DESC LIMIT 1",
            (norm.asset.asset_id,),
        ).fetchone()

        # Mark prior latest rules stale
        self.conn.execute(
            "UPDATE normalized_rules SET is_latest = 0 WHERE asset_id = ? AND is_latest = 1",
            (norm.asset.asset_id,),
        )
        self.conn.execute(
            """
            INSERT INTO policy_revisions
            (revision_id, engagement_id, asset_id, hostname, vendor, raw_sha256,
             rule_count, nat_count, captured_at, source_assessment_id, normalized_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rev_id, engagement_id, norm.asset.asset_id, norm.asset.hostname, norm.asset.vendor,
                norm.raw_sha256, len(norm.rules), len(norm.nat_rules), ts, source_assessment_id,
                norm.model_dump_json(),
            ),
        )
        for r in norm.rules:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO normalized_rules
                (revision_id, engagement_id, asset_id, hostname, vendor, rule_id, rule_name, rule_order,
                 source_zones_json, destination_zones_json, source_addresses_json, destination_addresses_json,
                 services_json, applications_json, action, enabled, logging_enabled, hit_count, comment, is_latest)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                (
                    rev_id, engagement_id, norm.asset.asset_id, norm.asset.hostname, norm.asset.vendor,
                    r.rule_id, r.name, r.order,
                    json.dumps(r.source_zones), json.dumps(r.destination_zones),
                    json.dumps(r.source_addresses), json.dumps(r.destination_addresses),
                    json.dumps(r.services), json.dumps(r.applications),
                    r.action, int(r.enabled),
                    None if r.logging_enabled is None else int(r.logging_enabled),
                    r.hit_count, r.comment,
                ),
            )

        # M38: Event-driven change detection when a prior revision exists with different hash
        change_event_id: str | None = None
        if prev_row and prev_row["raw_sha256"] != norm.raw_sha256:
            prev_norm = NormalizedFirewallConfig.model_validate_json(prev_row["normalized_json"])
            drift = compute_config_drift(prev_norm, norm)
            if drift["total_changes"] > 0:
                change_event_id = f"CEV-{uuid.uuid4().hex[:8].upper()}"
                cls_sum = drift["classification_summary"]
                self.conn.execute(
                    """
                    INSERT INTO change_events
                    (event_id, engagement_id, asset_id, hostname, prev_revision_id, new_revision_id,
                     total_changes, degrading_count, improving_count, summary_json, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        change_event_id, engagement_id, norm.asset.asset_id, norm.asset.hostname,
                        prev_row["revision_id"], rev_id, drift["total_changes"],
                        cls_sum.get(DriftClassification.SECURITY_DEGRADING.value, 0),
                        cls_sum.get(DriftClassification.SECURITY_IMPROVING.value, 0),
                        json.dumps(drift, default=str), ts,
                    ),
                )

        self.conn.commit()
        self.audit.log(
            action="policy_repo.revision_committed",
            actor=actor,
            target=rev_id,
            engagement_id=engagement_id,
            details={"asset_id": norm.asset.asset_id, "rules": len(norm.rules), "change_event": change_event_id},
        )
        return {"revision_id": rev_id, "change_event_id": change_event_id, "rules_indexed": len(norm.rules)}

    def list_revisions(self, asset_id: str | None = None, engagement_id: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT revision_id, engagement_id, asset_id, hostname, vendor, raw_sha256, "  # noqa: S608
            f"rule_count, nat_count, captured_at, source_assessment_id FROM policy_revisions {where} ORDER BY captured_at DESC",
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_change_events(self, engagement_id: str | None = None, asset_id: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if asset_id:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT event_id, engagement_id, asset_id, hostname, prev_revision_id, new_revision_id, "  # noqa: S608
            f"total_changes, degrading_count, improving_count, detected_at FROM change_events {where} ORDER BY detected_at DESC",
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_latest_normalized(self, asset_id: str) -> NormalizedFirewallConfig | None:
        row = self.conn.execute(
            "SELECT normalized_json FROM policy_revisions WHERE asset_id = ? ORDER BY captured_at DESC LIMIT 1",
            (asset_id,),
        ).fetchone()
        return NormalizedFirewallConfig.model_validate_json(row["normalized_json"]) if row else None

    def list_latest_normalized_for_engagement(self, engagement_id: str) -> list[NormalizedFirewallConfig]:
        rows = self.conn.execute(
            "SELECT asset_id, normalized_json FROM policy_revisions "
            "WHERE engagement_id = ? ORDER BY captured_at DESC",
            (engagement_id,),
        ).fetchall()
        seen: set[str] = set()
        out: list[NormalizedFirewallConfig] = []
        for r in rows:
            if r["asset_id"] not in seen:
                seen.add(r["asset_id"])
                out.append(NormalizedFirewallConfig.model_validate_json(r["normalized_json"]))
        return out
