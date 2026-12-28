"""Assessment Orchestration Engine implementing the 10-step TIRdb penetration testing lifecycle."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..connectors import get_connector
from ..connectors.base import DatabaseSnapshot
from ..core.compliance import ComplianceMapper
from ..core.correlation import deduplicate_and_assign_ids
from ..core.models import (
    DiscoveryAsset,
    EngagementRecord,
    EvidenceItem,
    Finding,
    ModuleExecutionResult,
    SafetyOptions,
    TargetAsset,
    utc_now_iso,
)
from ..core.safety import AuditLogger, EmergencyStopError, SafetyGuard
from ..core.secrets import EncryptedSecretVault
from ..core.storage import TIRdbStorage
from ..intel.cve_manager import CVEIntelManager
from ..modules import AssessmentContext, BaseSecurityModule, resolve_modules

ProgressCallback = Callable[[ModuleExecutionResult, int, int], None]


@dataclass
class AssessmentRunSummary:
    run_id: str
    engagement_id: str
    status: str
    started_at: str
    finished_at: str
    module_results: list[ModuleExecutionResult] = field(default_factory=list)
    discovered_assets: list[DiscoveryAsset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    evidence_items: list[EvidenceItem] = field(default_factory=list)
    tests_passed: int = 0
    tests_skipped: int = 0
    errors_count: int = 0
    evidence_directory: str = ""


class AssessmentOrchestrator:
    """Coordinates target loading, safety guardrails, connector snapshots, modules, and persistence."""

    def __init__(
        self,
        storage: TIRdbStorage | None = None,
        vault: EncryptedSecretVault | None = None,
        intel_manager: CVEIntelManager | None = None,
        compliance_mapper: ComplianceMapper | None = None,
    ) -> None:
        self.storage = storage or TIRdbStorage()
        self.vault = vault or EncryptedSecretVault()
        self.intel_manager = intel_manager or CVEIntelManager(self.storage)
        self.compliance_mapper = compliance_mapper or ComplianceMapper()

    def _evidence_dir(self, engagement: EngagementRecord) -> Path:
        if engagement.evidence_directory:
            p = Path(engagement.evidence_directory)
        else:
            p = self.storage.db_path.parent / "evidence" / engagement.engagement_id
        p.mkdir(parents=True, exist_ok=True)
        return p

    def run_assessment(
        self,
        *,
        engagement: EngagementRecord,
        targets: list[TargetAsset],
        module_names: list[str] | None = None,
        safety_options: SafetyOptions | None = None,
        progress_callback: ProgressCallback | None = None,
        resume_checkpoint: dict[str, Any] | None = None,
    ) -> AssessmentRunSummary:
        started_at = utc_now_iso()
        run_id = f"RUN-{uuid.uuid4().hex[:10].upper()}"
        ev_dir = self._evidence_dir(engagement)
        engagement.evidence_directory = str(ev_dir)
        engagement.assessment_status = "In Progress"
        self.storage.save_engagement(engagement)

        known_secrets = self.vault.get_known_secrets(engagement.engagement_id)
        audit_logger = AuditLogger(log_path=ev_dir / "audit_log.jsonl", known_secrets=known_secrets)
        stop_file = ev_dir / ".emergency_stop"
        guard = SafetyGuard(
            engagement=engagement,
            options=safety_options or SafetyOptions(authorization_confirmed=engagement.authorization_confirmed),
            audit_logger=audit_logger,
            stop_file=stop_file,
        )
        guard.clear_emergency_stop_file()

        modules: list[BaseSecurityModule] = resolve_modules(module_names)
        completed_keys: set[str] = set(resume_checkpoint.get("completed_steps", [])) if resume_checkpoint else set()
        checkpoint_state: dict[str, Any] = {"completed_steps": sorted(completed_keys)}

        # Ensure targets belong to authorized scope & collect initial connector snapshots safely
        snapshots: dict[str, DatabaseSnapshot] = {}
        connectors_and_creds: list[tuple[TargetAsset, Any, dict[str, Any]]] = []
        for tgt in targets:
            scope_key = tgt.sqlite_path or tgt.host
            if scope_key not in ("config-only", "cloud-metadata"):
                guard.assert_target_in_scope(scope_key)
            for ep in tgt.application_endpoints:
                guard.assert_target_in_scope(ep)
            self.storage.save_target(tgt)

            creds = self.vault.get_credential(engagement.engagement_id, tgt.secret_ref) or {}
            if not creds and tgt.username:
                creds = {"username": tgt.username, "password": ""}
            if creds.get("password"):
                audit_logger.add_known_secrets([str(creds["password"])])
                if str(creds["password"]) not in known_secrets:
                    known_secrets.append(str(creds["password"]))

            conn = get_connector(tgt, credentials=creds, safety_guard=guard, safety_options=guard.options)
            t_label = tgt.sqlite_path or (f"{tgt.host}:{tgt.port}" if tgt.port else tgt.host)
            try:
                snap = conn.collect_configuration()
            except Exception as exc:
                # Section 8.4: failure in one connector must NOT stop assessment of other instances
                snap = DatabaseSnapshot(
                    engine=tgt.database_type,
                    host=tgt.host,
                    port=int(tgt.port or 0),
                    database_name=tgt.database_name,
                    warnings=[f"Connector failure on {t_label}: {exc}"],
                )
            snapshots[t_label] = snap
            connectors_and_creds.append((tgt, conn, creds))

        summary = AssessmentRunSummary(
            run_id=run_id,
            engagement_id=engagement.engagement_id,
            status="Completed",
            started_at=started_at,
            finished_at=started_at,
            evidence_directory=str(ev_dir),
        )

        raw_findings: list[Finding] = []
        total_steps = max(1, len(connectors_and_creds) * len(modules))
        step_idx = 0
        aborted = False

        try:
            for tgt, conn, creds in connectors_and_creds:
                t_label = tgt.sqlite_path or (f"{tgt.host}:{tgt.port}" if tgt.port else tgt.host)
                snap = snapshots[t_label]
                ctx = AssessmentContext(
                    engagement=engagement,
                    target=tgt,
                    connector=conn,
                    snapshot=snap,
                    safety_guard=guard,
                    evidence_dir=ev_dir,
                    intel_manager=self.intel_manager,
                    compliance_mapper=self.compliance_mapper,
                    credentials=creds,
                    all_targets=targets,
                    all_snapshots=snapshots,
                    discovered_assets=summary.discovered_assets,
                    known_secrets=known_secrets,
                    previous_findings=self.storage.list_findings(engagement.engagement_id),
                )

                for mod in modules:
                    step_idx += 1
                    step_key = f"{tgt.target_id}::{mod.module_id}"
                    if step_key in completed_keys:
                        continue
                    guard.check_active()
                    audit_logger.record(
                        "module_start",
                        engagement_id=engagement.engagement_id,
                        target=t_label,
                        module_id=mod.module_id,
                    )
                    res = mod.execute(ctx)
                    summary.module_results.append(res)
                    summary.tests_passed += res.tests_passed
                    summary.tests_skipped += res.tests_skipped
                    summary.errors_count += res.errors_count
                    raw_findings.extend(res.findings)
                    summary.evidence_items.extend(res.evidence_items)
                    if res.discovery_assets:
                        summary.discovered_assets.extend(res.discovery_assets)
                        ctx.discovered_assets = summary.discovered_assets

                    completed_keys.add(step_key)
                    checkpoint_state["completed_steps"] = sorted(completed_keys)
                    self.storage.save_execution_run(
                        run_id=run_id,
                        engagement_id=engagement.engagement_id,
                        target=t_label,
                        modules=[m.module_key for m in modules],
                        status="In Progress",
                        tests_passed=summary.tests_passed,
                        findings_count=len(raw_findings),
                        tests_skipped=summary.tests_skipped,
                        errors_count=summary.errors_count,
                        checkpoint=checkpoint_state,
                        started_at=started_at,
                        finished_at=utc_now_iso(),
                    )

                    if progress_callback is not None:
                        progress_callback(res, step_idx, total_steps)
        except EmergencyStopError as exc:
            aborted = True
            summary.status = "Aborted"
            summary.errors_count += 1
            audit_logger.record("assessment_aborted", reason=str(exc))
        finally:
            for _, conn, _ in connectors_and_creds:
                try:
                    conn.close()
                except Exception:
                    pass

        # Deduplicate & assign stable TIRDB-NNN IDs
        existing_findings = self.storage.list_findings(engagement.engagement_id)
        next_num = self.storage.next_finding_number(engagement.engagement_id)
        new_deduped = deduplicate_and_assign_ids(raw_findings, starting_number=next_num)

        # Merge with any prior findings on the same engagement without duplicating fingerprints
        existing_by_fp = {f.fingerprint: f for f in existing_findings}
        final_to_save: list[Finding] = []
        id_remap: dict[str, str] = {}
        for f in new_deduped:
            if f.fingerprint in existing_by_fp:
                prior = existing_by_fp[f.fingerprint]
                old_id = f.finding_id
                f.finding_id = prior.finding_id
                f.retest_status = prior.retest_status
                id_remap[old_id] = prior.finding_id
            final_to_save.append(f)

        # Link evidence items to finalized finding_id and persist
        for f in final_to_save:
            for eid in f.evidence_ids:
                for ev in summary.evidence_items:
                    if ev.evidence_id == eid:
                        ev.finding_id = f.finding_id
        for ev in summary.evidence_items:
            if ev.finding_id in id_remap:
                ev.finding_id = id_remap[ev.finding_id]
            self.storage.save_evidence(ev)

        if summary.discovered_assets:
            self.storage.save_discovered_databases(engagement.engagement_id, summary.discovered_assets)
        if final_to_save:
            self.storage.save_findings(engagement.engagement_id, final_to_save, known_secrets=known_secrets)

        summary.findings = self.storage.list_findings(engagement.engagement_id)
        summary.finished_at = utc_now_iso()
        engagement.assessment_status = "Aborted" if aborted else "Completed"
        self.storage.save_engagement(engagement)
        self.storage.save_execution_run(
            run_id=run_id,
            engagement_id=engagement.engagement_id,
            target=", ".join(t.sqlite_path or t.host for t in targets),
            modules=[m.module_key for m in modules],
            status=summary.status,
            tests_passed=summary.tests_passed,
            findings_count=len(final_to_save),
            tests_skipped=summary.tests_skipped,
            errors_count=summary.errors_count,
            checkpoint=checkpoint_state,
            started_at=started_at,
            finished_at=summary.finished_at,
        )
        return summary
