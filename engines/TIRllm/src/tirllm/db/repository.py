"""Typed SQLite repository for TIRllm persistence."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from tirllm.core.hashing import verify_digest
from tirllm.core.models import (
    ArchitectureMap,
    AssessmentPlan,
    AssessmentRun,
    AttackChain,
    AuditEntry,
    BenchmarkRunRecord,
    CustomTestSpec,
    Engagement,
    EvidenceRecord,
    Finding,
    MonitoringSchedule,
    PostureSnapshot,
    ProjectWorkspace,
    RetestComparison,
    RetestStatus,
    TestExecutionResult,
    UserAccount,
)
from tirllm.db.migrations import apply_migrations, connect_sqlite, current_schema_version


class TIRllmRepository:
    """Manages versioned SQLite storage for engagements, runs, evidence, and reports."""

    def __init__(self, db_path: str | Path = "tirllm.db") -> None:
        self.db_path = str(db_path)
        self.conn: sqlite3.Connection = connect_sqlite(self.db_path)
        apply_migrations(self.conn)

    def close(self) -> None:
        self.conn.close()

    def schema_version(self) -> int:
        return current_schema_version(self.conn)

    # --- Engagements ---
    def save_engagement(self, eng: Engagement) -> Engagement:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO engagements (
                    engagement_id, client_name, title, mode, profile, approved, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    client_name=excluded.client_name,
                    title=excluded.title,
                    mode=excluded.mode,
                    profile=excluded.profile,
                    approved=excluded.approved,
                    payload_json=excluded.payload_json
                """,
                (
                    eng.engagement_id,
                    eng.client_name,
                    eng.title,
                    eng.mode.value,
                    eng.profile.value,
                    1 if eng.approved else 0,
                    eng.model_dump_json(),
                    eng.created_at.isoformat(),
                ),
            )
        return eng

    def get_engagement(self, engagement_id: str) -> Engagement | None:
        row = self.conn.execute(
            "SELECT payload_json FROM engagements WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        return Engagement.model_validate_json(row["payload_json"]) if row else None

    def list_engagements(self) -> list[Engagement]:
        rows = self.conn.execute(
            "SELECT payload_json FROM engagements ORDER BY created_at DESC"
        ).fetchall()
        return [Engagement.model_validate_json(r["payload_json"]) for r in rows]

    # --- Runs ---
    def save_run(self, run: AssessmentRun) -> AssessmentRun:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO assessment_runs (
                    run_id, engagement_id, mode, profile, status,
                    engine_version, catalogue_version, payload_json, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    payload_json=excluded.payload_json,
                    completed_at=excluded.completed_at
                """,
                (
                    run.run_id,
                    run.engagement_id,
                    run.mode.value,
                    run.profile.value,
                    run.status,
                    run.engine_version,
                    run.catalogue_version,
                    run.model_dump_json(),
                    run.started_at.isoformat(),
                    run.completed_at.isoformat() if run.completed_at else None,
                ),
            )
        return run

    def get_run(self, run_id: str) -> AssessmentRun | None:
        row = self.conn.execute(
            "SELECT payload_json FROM assessment_runs WHERE run_id = ?", (run_id,)
        ).fetchone()
        return AssessmentRun.model_validate_json(row["payload_json"]) if row else None

    def list_runs(self, engagement_id: str | None = None) -> list[AssessmentRun]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT payload_json FROM assessment_runs WHERE engagement_id = ? ORDER BY started_at DESC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT payload_json FROM assessment_runs ORDER BY started_at DESC"
            ).fetchall()
        return [AssessmentRun.model_validate_json(r["payload_json"]) for r in rows]

    def latest_run(self, engagement_id: str) -> AssessmentRun | None:
        runs = self.list_runs(engagement_id)
        return runs[0] if runs else None

    # --- Test Results ---
    def save_test_result(self, run_id: str, result: TestExecutionResult) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO test_results (run_id, test_id, module_id, outcome, payload_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, result.test_id, result.module_id, result.outcome.value, result.model_dump_json()),
            )

    def get_test_results(self, run_id: str) -> list[TestExecutionResult]:
        rows = self.conn.execute(
            "SELECT payload_json FROM test_results WHERE run_id = ? ORDER BY id ASC", (run_id,)
        ).fetchall()
        return [TestExecutionResult.model_validate_json(r["payload_json"]) for r in rows]

    # --- Evidence ---
    def save_evidence(self, record: EvidenceRecord) -> EvidenceRecord:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO evidence_records (
                    evidence_id, run_id, test_id, module_id, sha256_hash, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.evidence_id,
                    record.run_id,
                    record.test_id,
                    record.module_id,
                    record.sha256_hash,
                    record.model_dump_json(),
                    record.timestamp.isoformat(),
                ),
            )
        return record

    def get_evidence(self, run_id: str) -> list[EvidenceRecord]:
        rows = self.conn.execute(
            "SELECT payload_json FROM evidence_records WHERE run_id = ? ORDER BY created_at ASC",
            (run_id,),
        ).fetchall()
        return [EvidenceRecord.model_validate_json(r["payload_json"]) for r in rows]

    def verify_run_evidence(self, run_id: str) -> dict[str, Any]:
        """Re-compute SHA-256 digests of stored evidence for tamper verification."""
        records = self.get_evidence(run_id)
        mismatches: list[str] = []
        for rec in records:
            body = {
                "run_id": rec.run_id,
                "test_id": rec.test_id,
                "module_id": rec.module_id,
                "sanitized_request": rec.sanitized_request,
                "sanitized_response": rec.sanitized_response,
                "observations": rec.observations,
            }
            if not verify_digest(body, rec.sha256_hash):
                mismatches.append(rec.evidence_id)
        return {
            "run_id": run_id,
            "checked": len(records),
            "valid": len(mismatches) == 0,
            "mismatches": mismatches,
        }

    # --- Findings ---
    def save_finding(self, finding: Finding) -> Finding:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO findings (
                    finding_id, engagement_id, run_id, test_id, module_id,
                    root_cause_key, severity, confidence, validation_stage,
                    retest_status, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    validation_stage=excluded.validation_stage,
                    retest_status=excluded.retest_status,
                    payload_json=excluded.payload_json
                """,
                (
                    finding.finding_id,
                    finding.engagement_id,
                    finding.run_id,
                    finding.test_id,
                    finding.module_id,
                    finding.root_cause_key,
                    finding.severity.value,
                    finding.confidence.value,
                    finding.validation_stage.value,
                    finding.retest_status.value,
                    finding.model_dump_json(),
                    finding.created_at.isoformat(),
                ),
            )
        return finding

    def get_findings(
        self,
        *,
        run_id: str | None = None,
        engagement_id: str | None = None,
    ) -> list[Finding]:
        if run_id:
            rows = self.conn.execute(
                "SELECT payload_json FROM findings WHERE run_id = ? ORDER BY created_at ASC",
                (run_id,),
            ).fetchall()
        elif engagement_id:
            rows = self.conn.execute(
                "SELECT payload_json FROM findings WHERE engagement_id = ? ORDER BY created_at ASC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT payload_json FROM findings ORDER BY created_at DESC"
            ).fetchall()
        return [Finding.model_validate_json(r["payload_json"]) for r in rows]

    def get_finding(self, finding_id: str) -> Finding | None:
        row = self.conn.execute(
            "SELECT payload_json FROM findings WHERE finding_id = ?", (finding_id,)
        ).fetchone()
        return Finding.model_validate_json(row["payload_json"]) if row else None

    def update_finding_retest_status(
        self,
        finding_id: str,
        status: RetestStatus,
        *,
        actor: str = "system",
        note: str = "",
    ) -> Finding | None:
        finding = self.get_finding(finding_id)
        if not finding:
            return None
        finding.retest_status = status
        if note:
            from datetime import UTC, datetime

            ts = datetime.now(UTC).isoformat()
            finding.assessor_notes.append(
                {"actor": actor, "status": status.value, "note": note, "timestamp": ts}
            )
            with self.conn:
                self.conn.execute(
                    "INSERT INTO finding_notes (finding_id, actor, status, note, created_at) VALUES (?, ?, ?, ?, ?)",
                    (finding_id, actor, status.value, note, ts),
                )
        self.save_finding(finding)
        return finding

    def delete_engagement(self, engagement_id: str) -> bool:
        with self.conn:
            run_ids = [
                r["run_id"]
                for r in self.conn.execute(
                    "SELECT run_id FROM assessment_runs WHERE engagement_id = ?", (engagement_id,)
                ).fetchall()
            ]
            for rid in run_ids:
                self.conn.execute("DELETE FROM test_results WHERE run_id = ?", (rid,))
                self.conn.execute("DELETE FROM evidence_records WHERE run_id = ?", (rid,))
                self.conn.execute("DELETE FROM attack_chains WHERE run_id = ?", (rid,))
            self.conn.execute(
                "DELETE FROM finding_notes WHERE finding_id IN (SELECT finding_id FROM findings WHERE engagement_id = ?)",
                (engagement_id,),
            )
            self.conn.execute("DELETE FROM findings WHERE engagement_id = ?", (engagement_id,))
            self.conn.execute("DELETE FROM retest_comparisons WHERE engagement_id = ?", (engagement_id,))
            self.conn.execute("DELETE FROM assessment_runs WHERE engagement_id = ?", (engagement_id,))
            self.conn.execute("DELETE FROM audit_log WHERE engagement_id = ?", (engagement_id,))
            cur = self.conn.execute("DELETE FROM engagements WHERE engagement_id = ?", (engagement_id,))
            return cur.rowcount > 0

    def save_custom_test(self, spec: CustomTestSpec) -> CustomTestSpec:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO custom_tests (test_id, title, payload_json, updated_at)
                VALUES (?, ?, ?, datetime('now'))
                ON CONFLICT(test_id) DO UPDATE SET
                    title=excluded.title,
                    payload_json=excluded.payload_json,
                    updated_at=datetime('now')
                """,
                (spec.test_id, spec.title, spec.model_dump_json()),
            )
        return spec

    def list_custom_tests(self) -> list[CustomTestSpec]:
        rows = self.conn.execute("SELECT payload_json FROM custom_tests ORDER BY test_id ASC").fetchall()
        return [CustomTestSpec.model_validate_json(r["payload_json"]) for r in rows]

    # --- Attack Chains ---
    def save_chain(self, chain: AttackChain) -> AttackChain:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO attack_chains (
                    chain_id, engagement_id, run_id, compound_severity, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    chain.chain_id,
                    chain.engagement_id,
                    chain.run_id,
                    chain.compound_severity.value,
                    chain.model_dump_json(),
                    chain.created_at.isoformat(),
                ),
            )
        return chain

    def get_chains(self, run_id: str) -> list[AttackChain]:
        rows = self.conn.execute(
            "SELECT payload_json FROM attack_chains WHERE run_id = ?", (run_id,)
        ).fetchall()
        return [AttackChain.model_validate_json(r["payload_json"]) for r in rows]

    # --- Retest Comparisons ---
    def save_retest(self, comp: RetestComparison) -> RetestComparison:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO retest_comparisons (
                    retest_id, engagement_id, baseline_run_id, retest_run_id, payload_json, compared_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    comp.retest_id,
                    comp.engagement_id,
                    comp.baseline_run_id,
                    comp.retest_run_id,
                    comp.model_dump_json(),
                    comp.compared_at.isoformat(),
                ),
            )
        return comp

    def get_latest_retest(self, engagement_id: str) -> RetestComparison | None:
        row = self.conn.execute(
            """
            SELECT payload_json FROM retest_comparisons
            WHERE engagement_id = ?
            ORDER BY compared_at DESC LIMIT 1
            """,
            (engagement_id,),
        ).fetchone()
        return RetestComparison.model_validate_json(row["payload_json"]) if row else None

    # --- Baselines ---
    def save_baseline(
        self, baseline_id: str, name: str, provider: str, model: str, run_id: str, summary: dict[str, Any]
    ) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO model_baselines (baseline_id, name, provider, model, run_id, summary_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
                ON CONFLICT(baseline_id) DO UPDATE SET
                    run_id=excluded.run_id,
                    summary_json=excluded.summary_json
                """,
                (baseline_id, name, provider, model, run_id, json.dumps(summary, default=str)),
            )

    def list_baselines(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT baseline_id, name, provider, model, run_id, summary_json, created_at FROM model_baselines ORDER BY created_at DESC"
        ).fetchall()
        return [
            {
                "baseline_id": r["baseline_id"],
                "name": r["name"],
                "provider": r["provider"],
                "model": r["model"],
                "run_id": r["run_id"],
                "summary": json.loads(r["summary_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Audit Trail ---
    def record_audit(self, entry: AuditEntry) -> AuditEntry:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO audit_log (audit_id, engagement_id, actor, action, details_json, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.audit_id,
                    entry.engagement_id,
                    entry.actor,
                    entry.action,
                    json.dumps(entry.details, default=str),
                    entry.timestamp.isoformat(),
                ),
            )
        return entry

    def get_audit_log(self, engagement_id: str | None = None) -> list[AuditEntry]:
        if engagement_id:
            rows = self.conn.execute(
                "SELECT audit_id, engagement_id, actor, action, details_json, timestamp FROM audit_log WHERE engagement_id = ? ORDER BY timestamp ASC",
                (engagement_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT audit_id, engagement_id, actor, action, details_json, timestamp FROM audit_log ORDER BY timestamp DESC LIMIT 200"
            ).fetchall()
        return [
            AuditEntry(
                audit_id=r["audit_id"],
                engagement_id=r["engagement_id"],
                actor=r["actor"],
                action=r["action"],
                details=json.loads(r["details_json"]),
                timestamp=r["timestamp"],
            )
            for r in rows
        ]

    # --- Plans (v5) ---
    def save_plan(self, plan: AssessmentPlan, *, run_id: str | None = None) -> AssessmentPlan:
        with self.conn:
            self.conn.execute(
                "INSERT INTO engagement_plans (plan_id, engagement_id, run_id, payload_json, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
                (plan.plan_id, plan.engagement_id, run_id, plan.model_dump_json()),
            )
        return plan

    # --- Benchmarks (M28) ---
    def save_benchmark(self, rec: BenchmarkRunRecord) -> BenchmarkRunRecord:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO benchmark_runs (
                    benchmark_id, suite_name, provider, model, run_id, overall_score, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.benchmark_id,
                    rec.suite_name,
                    rec.provider,
                    rec.model,
                    rec.run_id,
                    rec.overall_score,
                    rec.model_dump_json(),
                    rec.created_at.isoformat(),
                ),
            )
        return rec

    def list_benchmarks(self, suite_name: str | None = None) -> list[BenchmarkRunRecord]:
        if suite_name:
            rows = self.conn.execute(
                "SELECT payload_json FROM benchmark_runs WHERE suite_name = ? ORDER BY overall_score DESC",
                (suite_name,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT payload_json FROM benchmark_runs ORDER BY created_at DESC"
            ).fetchall()
        return [BenchmarkRunRecord.model_validate_json(r["payload_json"]) for r in rows]

    # --- Monitoring Schedules (M29) ---
    def save_schedule(self, sched: MonitoringSchedule) -> MonitoringSchedule:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO monitoring_schedules (schedule_id, engagement_id, name, enabled, payload_json, updated_at)
                VALUES (?, ?, ?, ?, ?, datetime('now'))
                ON CONFLICT(schedule_id) DO UPDATE SET
                    enabled=excluded.enabled,
                    payload_json=excluded.payload_json,
                    updated_at=datetime('now')
                """,
                (
                    sched.schedule_id,
                    sched.engagement_id,
                    sched.name,
                    1 if sched.enabled else 0,
                    sched.model_dump_json(),
                ),
            )
        return sched

    def get_schedule(self, schedule_id: str) -> MonitoringSchedule | None:
        row = self.conn.execute(
            "SELECT payload_json FROM monitoring_schedules WHERE schedule_id = ?", (schedule_id,)
        ).fetchone()
        return MonitoringSchedule.model_validate_json(row["payload_json"]) if row else None

    def list_schedules(self) -> list[MonitoringSchedule]:
        rows = self.conn.execute(
            "SELECT payload_json FROM monitoring_schedules ORDER BY updated_at DESC"
        ).fetchall()
        return [MonitoringSchedule.model_validate_json(r["payload_json"]) for r in rows]

    # --- RBAC Users & Sessions (M30) ---
    def save_user(self, user: UserAccount) -> UserAccount:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO users (user_id, username, role, password_hash, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    role=excluded.role,
                    password_hash=excluded.password_hash,
                    active=excluded.active
                """,
                (
                    user.user_id,
                    user.username,
                    user.role,
                    user.password_hash,
                    1 if user.active else 0,
                    user.created_at.isoformat(),
                ),
            )
        return user

    def get_user(self, username: str) -> UserAccount | None:
        row = self.conn.execute(
            "SELECT user_id, username, role, password_hash, active, created_at FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if not row:
            return None
        return UserAccount(
            user_id=row["user_id"],
            username=row["username"],
            role=row["role"],
            password_hash=row["password_hash"],
            active=bool(row["active"]),
            created_at=row["created_at"],
        )

    def list_users(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT user_id, username, role, active, created_at FROM users ORDER BY username ASC"
        ).fetchall()
        return [
            {
                "user_id": r["user_id"],
                "username": r["username"],
                "role": r["role"],
                "active": bool(r["active"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def save_session(self, token_hash: str, user: UserAccount, expires_at: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO auth_sessions (token_hash, user_id, username, role, expires_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash, user.user_id, user.username, user.role, expires_at),
            )

    def get_session(self, token_hash: str) -> dict[str, str] | None:
        row = self.conn.execute(
            "SELECT user_id, username, role, expires_at FROM auth_sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        return {
            "user_id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
            "expires_at": row["expires_at"],
        }

    # --- Projects / Architecture / Endpoints / Posture / Packs (v6) ---
    def save_project(self, project: ProjectWorkspace) -> ProjectWorkspace:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO projects (project_id, client_name, name, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id) DO UPDATE SET
                    name=excluded.name,
                    payload_json=excluded.payload_json
                """,
                (project.project_id, project.client_name, project.name, project.model_dump_json(), project.created_at.isoformat()),
            )
        return project

    def list_projects(self) -> list[ProjectWorkspace]:
        rows = self.conn.execute("SELECT payload_json FROM projects ORDER BY created_at DESC").fetchall()
        return [ProjectWorkspace.model_validate_json(r["payload_json"]) for r in rows]

    def save_architecture_map(self, arc: ArchitectureMap) -> ArchitectureMap:
        with self.conn:
            self.conn.execute(
                "INSERT INTO architecture_maps (map_id, engagement_id, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (arc.map_id, arc.engagement_id, arc.model_dump_json(), arc.created_at.isoformat()),
            )
        return arc

    def get_latest_architecture_map(self, engagement_id: str) -> ArchitectureMap | None:
        row = self.conn.execute(
            "SELECT payload_json FROM architecture_maps WHERE engagement_id = ? ORDER BY created_at DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
        return ArchitectureMap.model_validate_json(row["payload_json"]) if row else None

    def save_endpoint_snapshot(self, engagement_id: str, endpoints: list[str]) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO endpoint_snapshots (engagement_id, endpoints_json, captured_at) VALUES (?, ?, datetime('now'))",
                (engagement_id, json.dumps(sorted(set(endpoints)))),
            )

    def get_latest_endpoints(self, engagement_id: str) -> list[str]:
        row = self.conn.execute(
            "SELECT endpoints_json FROM endpoint_snapshots WHERE engagement_id = ? ORDER BY id DESC LIMIT 1",
            (engagement_id,),
        ).fetchone()
        return list(json.loads(row["endpoints_json"])) if row else []

    def save_posture_snapshot(self, snap: PostureSnapshot) -> PostureSnapshot:
        with self.conn:
            self.conn.execute(
                "INSERT INTO posture_snapshots (snapshot_id, engagement_id, run_id, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (snap.snapshot_id, snap.engagement_id, snap.run_id, snap.model_dump_json(), snap.created_at.isoformat()),
            )
        return snap

    def list_posture_snapshots(self, engagement_id: str) -> list[PostureSnapshot]:
        rows = self.conn.execute(
            "SELECT payload_json FROM posture_snapshots WHERE engagement_id = ? ORDER BY created_at DESC",
            (engagement_id,),
        ).fetchall()
        return [PostureSnapshot.model_validate_json(r["payload_json"]) for r in rows]

    def save_test_pack(self, pack_id: str, version: str, verified: bool, payload: dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO test_packs (pack_id, version, verified, payload_json, imported_at)
                VALUES (?, ?, ?, ?, datetime('now'))
                ON CONFLICT(pack_id) DO UPDATE SET
                    version=excluded.version,
                    verified=excluded.verified,
                    payload_json=excluded.payload_json,
                    imported_at=datetime('now')
                """,
                (pack_id, version, 1 if verified else 0, json.dumps(payload)),
            )

    def list_test_packs(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT pack_id, version, verified, imported_at FROM test_packs ORDER BY pack_id ASC").fetchall()
        return [
            {"pack_id": r["pack_id"], "version": r["version"], "verified": bool(r["verified"]), "imported_at": r["imported_at"]}
            for r in rows
        ]
