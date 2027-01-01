"""Parameterized SQLite repositories for engagements, assets, assessments, findings, evidence, and retests."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from tirfirewall.core.finding import AssetAssessmentResult, Finding
from tirfirewall.core.models import NormalizedFirewallConfig


def _now() -> str:
    return datetime.now(UTC).isoformat()


class TIRRepository:
    """Repository providing safe, parameterized persistence operations."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    # --- Engagements ---
    def create_engagement(
        self,
        engagement_id: str,
        client_name: str,
        project_name: str,
        authorized: bool = False,
        authorization_ref: str | None = None,
        approval_start: str | None = None,
        approval_end: str | None = None,
        permitted_activities: list[str] | None = None,
        scope_targets: list[str] | None = None,
        asset_scope: list[str] | None = None,
        config_scope: list[str] | None = None,
        lead_analyst: str | None = None,
    ) -> dict[str, Any]:
        ts = _now()
        self.conn.execute(
            """
            INSERT INTO engagements
            (engagement_id, client_name, project_name, authorized, authorization_ref,
             approval_start, approval_end, permitted_activities_json,
             scope_json, asset_scope_json, config_scope_json,
             lead_analyst, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (
                engagement_id,
                client_name,
                project_name,
                int(authorized),
                authorization_ref,
                approval_start,
                approval_end,
                json.dumps(permitted_activities or ["offline_config_audit"]),
                json.dumps(scope_targets or []),
                json.dumps(asset_scope or []),
                json.dumps(config_scope or []),
                lead_analyst,
                ts,
                ts,
            ),
        )
        self.conn.commit()
        return self.get_engagement(engagement_id) or {}

    def _hydrate_engagement(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["authorized"] = bool(d["authorized"])
        d["scope_targets"] = json.loads(d.pop("scope_json", "[]"))
        d["permitted_activities"] = json.loads(d.pop("permitted_activities_json", '["offline_config_audit"]'))
        d["asset_scope"] = json.loads(d.pop("asset_scope_json", "[]"))
        d["config_scope"] = json.loads(d.pop("config_scope_json", "[]"))
        return d

    def get_engagement(self, engagement_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
        return self._hydrate_engagement(row) if row else None

    def list_engagements(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM engagements ORDER BY created_at DESC").fetchall()
        return [self._hydrate_engagement(r) for r in rows]

    def find_duplicate_assessment(self, engagement_id: str, raw_sha256: str) -> dict[str, Any] | None:
        """Detect identical config hash already assessed in the same engagement (Sec 4.3)."""
        row = self.conn.execute(
            "SELECT assessment_id, asset_id, assessed_at, run_state FROM assessments "
            "WHERE engagement_id = ? AND raw_sha256 = ? AND run_state = 'completed' "
            "ORDER BY assessed_at DESC LIMIT 1",
            (engagement_id, raw_sha256),
        ).fetchone()
        return dict(row) if row else None

    # --- Assets ---
    def upsert_asset(
        self,
        engagement_id: str,
        norm: NormalizedFirewallConfig,
        vault_path: str | None = None,
        vault_encrypted: bool = False,
    ) -> None:
        a = norm.asset
        self.conn.execute(
            """
            INSERT INTO assets
            (asset_id, engagement_id, hostname, vendor, platform, model, management_ip,
             firmware_version, environment, criticality, assessment_profile,
             vault_path, raw_sha256, redacted_sha256, vault_encrypted, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(asset_id) DO UPDATE SET
                hostname=excluded.hostname,
                vendor=excluded.vendor,
                platform=excluded.platform,
                model=excluded.model,
                management_ip=excluded.management_ip,
                firmware_version=excluded.firmware_version,
                vault_path=COALESCE(excluded.vault_path, assets.vault_path),
                raw_sha256=COALESCE(excluded.raw_sha256, assets.raw_sha256),
                redacted_sha256=COALESCE(excluded.redacted_sha256, assets.redacted_sha256),
                vault_encrypted=excluded.vault_encrypted
            """,
            (
                a.asset_id,
                engagement_id,
                a.hostname,
                a.vendor,
                a.platform,
                a.model,
                a.management_ip,
                a.firmware_version,
                a.environment,
                a.criticality,
                a.assessment_profile.value,
                vault_path,
                norm.raw_sha256,
                norm.redacted_sha256,
                int(vault_encrypted),
                _now(),
            ),
        )
        self.conn.commit()

    def list_assets(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT * FROM assets WHERE engagement_id = ? ORDER BY hostname ASC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM assets ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    # --- Assessments & Findings ---
    def save_assessment(
        self,
        result: AssetAssessmentResult,
        normalized: NormalizedFirewallConfig,
        run_state: str = "completed",
    ) -> None:
        s = result.summary
        self.conn.execute(
            """
            INSERT INTO assessments
            (assessment_id, engagement_id, asset_id, assessed_at, run_state, collection_method, adapter_tier,
             overall_risk_rating, overall_risk_score, cis_compliance_percent,
             total_findings, critical_count, high_count, medium_count, low_count, info_count,
             raw_sha256, normalized_json, result_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.assessment_id,
                result.engagement_id,
                result.asset_id,
                result.assessed_at.isoformat(),
                run_state,
                result.collection_method,
                result.adapter_tier,
                s.overall_risk_rating.value,
                s.overall_risk_score,
                s.cis_compliance_percent,
                s.total_findings,
                s.critical,
                s.high,
                s.medium,
                s.low,
                s.informational,
                result.raw_sha256,
                normalized.model_dump_json(),
                result.model_dump_json(),
            ),
        )
        ts = _now()
        for f in result.findings:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO findings
                (assessment_id, engagement_id, asset_id, finding_id, fingerprint, check_id, title,
                 severity, status, validation_status, retest_status, owner, target_date,
                 accepted_risk_approver, accepted_risk_expiry, comments_json, finding_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.assessment_id,
                    result.engagement_id,
                    result.asset_id,
                    f.finding_id,
                    f.fingerprint,
                    f.check_id,
                    f.title,
                    f.severity.value,
                    f.status.value,
                    f.validation_status.value,
                    f.retest_status.value,
                    f.owner,
                    f.target_date,
                    f.accepted_risk_approver,
                    f.accepted_risk_expiry,
                    json.dumps(f.comments),
                    f.model_dump_json(),
                    ts,
                ),
            )
        self.conn.commit()

    def load_assessment(self, assessment_id: str) -> tuple[AssetAssessmentResult, NormalizedFirewallConfig] | None:
        row = self.conn.execute(
            "SELECT result_json, normalized_json FROM assessments WHERE assessment_id = ?",
            (assessment_id,),
        ).fetchone()
        if not row:
            return None
        return (
            AssetAssessmentResult.model_validate_json(row["result_json"]),
            NormalizedFirewallConfig.model_validate_json(row["normalized_json"]),
        )

    def list_assessments(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT assessment_id, engagement_id, asset_id, assessed_at, collection_method, "
                "adapter_tier, overall_risk_rating, overall_risk_score, cis_compliance_percent, "
                "total_findings, critical_count, high_count, medium_count, low_count, info_count "
                "FROM assessments WHERE engagement_id = ? ORDER BY assessed_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT assessment_id, engagement_id, asset_id, assessed_at, collection_method, "
                "adapter_tier, overall_risk_rating, overall_risk_score, cis_compliance_percent, "
                "total_findings, critical_count, high_count, medium_count, low_count, info_count "
                "FROM assessments ORDER BY assessed_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_findings(
        self,
        engagement_id: str | None = None,
        assessment_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
    ) -> list[Finding]:
        clauses: list[str] = []
        params: list[Any] = []
        if engagement_id:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if assessment_id:
            clauses.append("assessment_id = ?")
            params.append(assessment_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT finding_json FROM findings {where} ORDER BY id ASC"  # noqa: S608 - clauses strictly allowlisted
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        return [Finding.model_validate_json(r["finding_json"]) for r in rows]

    def update_finding(self, assessment_id: str, finding: Finding) -> None:
        self.conn.execute(
            """
            UPDATE findings SET
                status = ?, validation_status = ?, retest_status = ?,
                owner = ?, target_date = ?, accepted_risk_approver = ?,
                accepted_risk_expiry = ?, comments_json = ?, finding_json = ?, updated_at = ?
            WHERE assessment_id = ? AND fingerprint = ?
            """,
            (
                finding.status.value,
                finding.validation_status.value,
                finding.retest_status.value,
                finding.owner,
                finding.target_date,
                finding.accepted_risk_approver,
                finding.accepted_risk_expiry,
                json.dumps(finding.comments),
                finding.model_dump_json(),
                _now(),
                assessment_id,
                finding.fingerprint,
            ),
        )
        self.conn.commit()

    # --- Evidence ---
    def add_evidence(
        self,
        evidence_id: str,
        engagement_id: str,
        evidence_type: str,
        title: str,
        source: str,
        sha256: str,
        file_path: str | None = None,
        asset_id: str | None = None,
        finding_fingerprint: str | None = None,
        redacted_excerpt: str | None = None,
        collected_by: str = "system",
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO evidence
            (evidence_id, engagement_id, asset_id, finding_fingerprint, evidence_type, title,
             source, file_path, sha256, redacted_excerpt, collected_at, collected_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence_id,
                engagement_id,
                asset_id,
                finding_fingerprint,
                evidence_type,
                title,
                source,
                file_path,
                sha256,
                redacted_excerpt,
                _now(),
                collected_by,
            ),
        )
        self.conn.commit()

    def list_evidence(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT * FROM evidence WHERE engagement_id = ? ORDER BY collected_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM evidence ORDER BY collected_at DESC").fetchall()
        return [dict(r) for r in rows]

    # --- Manual Results ---
    def add_manual_result(
        self,
        manual_id: str,
        engagement_id: str,
        asset_id: str,
        control_id: str,
        title: str,
        status: str,
        severity: str,
        notes: str,
        analyst: str,
        evidence_id: str | None = None,
    ) -> None:
        self.conn.execute(
            """
            INSERT INTO manual_results
            (manual_id, engagement_id, asset_id, control_id, title, status, severity, notes, evidence_id, analyst, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                manual_id,
                engagement_id,
                asset_id,
                control_id,
                title,
                status,
                severity,
                notes,
                evidence_id,
                analyst,
                _now(),
            ),
        )
        self.conn.commit()

    def list_manual_results(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT * FROM manual_results WHERE engagement_id = ? ORDER BY recorded_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM manual_results ORDER BY recorded_at DESC").fetchall()
        return [dict(r) for r in rows]

    # --- Retest ---
    def save_retest(self, record: dict[str, Any]) -> None:
        self.conn.execute(
            """
            INSERT INTO retest_runs
            (retest_id, engagement_id, asset_id, baseline_assessment_id, retest_assessment_id,
             resolved_count, partially_resolved_count, still_open_count, reopened_count,
             new_findings_count, report_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["retest_id"],
                record["engagement_id"],
                record["asset_id"],
                record["baseline_assessment_id"],
                record["retest_assessment_id"],
                record["resolved_count"],
                record["partially_resolved_count"],
                record["still_open_count"],
                record["reopened_count"],
                record["new_findings_count"],
                json.dumps(record, default=str),
                _now(),
            ),
        )
        self.conn.commit()

    def list_retests(self, engagement_id: str | None = None) -> list[dict[str, Any]]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT * FROM retest_runs WHERE engagement_id = ? ORDER BY created_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM retest_runs ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]
