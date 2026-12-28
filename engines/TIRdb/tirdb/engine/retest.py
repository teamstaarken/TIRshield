"""Vulnerability Retest & Remediation Verification Engine."""

from __future__ import annotations

import uuid
from typing import Any

from ..connectors import get_connector
from ..core.models import RetestStatus, SafetyOptions
from ..core.safety import AuditLogger, SafetyGuard
from ..core.secrets import EncryptedSecretVault
from ..core.storage import TIRdbStorage
from ..intel.cve_manager import CVEIntelManager
from ..modules import AssessmentContext, MODULE_BY_KEY
from .orchestrator import AssessmentOrchestrator


class RetestEngine:
    """Re-executes targeted modules to verify remediation fixes and record retest history."""

    def __init__(
        self,
        storage: TIRdbStorage | None = None,
        vault: EncryptedSecretVault | None = None,
    ) -> None:
        self.storage = storage or TIRdbStorage()
        self.vault = vault or EncryptedSecretVault()

    def retest(
        self,
        *,
        engagement_id: str,
        finding_id: str | None = None,
        safety_options: SafetyOptions | None = None,
    ) -> list[dict[str, Any]]:
        engagement = self.storage.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError(f"Engagement '{engagement_id}' not found.")

        findings = self.storage.list_findings(engagement_id)
        if finding_id:
            targets_findings = [f for f in findings if f.finding_id.upper() == finding_id.upper()]
            if not targets_findings:
                raise KeyError(f"Finding '{finding_id}' not found in engagement '{engagement_id}'.")
        else:
            targets_findings = [f for f in findings if f.retest_status != RetestStatus.FIXED]

        targets = self.storage.list_targets(engagement_id)
        if not targets:
            raise ValueError(f"No stored targets found for engagement '{engagement_id}'.")

        orchestrator = AssessmentOrchestrator(storage=self.storage, vault=self.vault)
        ev_dir = orchestrator._evidence_dir(engagement)
        known_secrets = self.vault.get_known_secrets(engagement_id)
        guard = SafetyGuard(
            engagement=engagement,
            options=safety_options or SafetyOptions(authorization_confirmed=engagement.authorization_confirmed),
            audit_logger=AuditLogger(log_path=ev_dir / "retest_audit.jsonl", known_secrets=known_secrets),
        )
        intel = CVEIntelManager(self.storage)

        results: list[dict[str, Any]] = []
        for f in targets_findings:
            mod = MODULE_BY_KEY.get((f.module_id or "").lower())
            if mod is None:
                results.append(
                    {
                        "finding_id": f.finding_id,
                        "previous_status": f.retest_status.value,
                        "new_status": f.retest_status.value,
                        "summary": f"No runnable module mapped to '{f.module_id}'.",
                    }
                )
                continue

            # Match target asset
            matched_target = next(
                (
                    t
                    for t in targets
                    if t.host == f.host
                    and (int(t.port or 0) == f.port or f.port == 0 or t.sqlite_path == f.affected_component)
                ),
                targets[0],
            )
            creds = self.vault.get_credential(engagement_id, matched_target.secret_ref) or {}
            conn = get_connector(matched_target, credentials=creds, safety_guard=guard, safety_options=guard.options)
            try:
                snap = conn.collect_configuration()
                ctx = AssessmentContext(
                    engagement=engagement,
                    target=matched_target,
                    connector=conn,
                    snapshot=snap,
                    safety_guard=guard,
                    evidence_dir=ev_dir,
                    intel_manager=intel,
                    compliance_mapper=orchestrator.compliance_mapper,
                    credentials=creds,
                    all_targets=targets,
                    known_secrets=known_secrets,
                )
                mod_res = mod.execute(ctx)
            finally:
                conn.close()

            still_present = any(
                nf.fingerprint == f.fingerprint or nf.check_id == f.check_id for nf in mod_res.findings
            )
            prev_status = f.retest_status
            if mod_res.status == "Completed" and mod_res.errors_count == 0 and not still_present:
                new_status = RetestStatus.FIXED
                ver_msg = f"Verified FIXED: module {mod.module_id} re-executed cleanly with 0 matching findings."
            elif still_present:
                new_status = RetestStatus.OPEN
                ver_msg = f"Still OPEN: module {mod.module_id} reproduced '{f.check_id}'."
            else:
                new_status = RetestStatus.PARTIALLY_FIXED
                ver_msg = f"Inconclusive / Partially Fixed ({mod_res.status}): {', '.join(mod_res.skip_reasons or mod_res.error_messages)}"

            self.storage.update_finding_status(
                engagement_id,
                f.finding_id,
                new_status,
                notes=ver_msg,
                updated_by=engagement.tester_name,
            )
            ev_id = mod_res.evidence_items[0].evidence_id if mod_res.evidence_items else ""
            for ev in mod_res.evidence_items:
                ev.finding_id = f.finding_id
                self.storage.save_evidence(ev)
            self.storage.record_retest(
                retest_id=f"RET-{uuid.uuid4().hex[:8].upper()}",
                engagement_id=engagement_id,
                finding_id=f.finding_id,
                previous_status=prev_status,
                new_status=new_status,
                verification_summary=ver_msg,
                evidence_id=ev_id,
                tester_name=engagement.tester_name,
            )
            results.append(
                {
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "previous_status": prev_status.value,
                    "new_status": new_status.value,
                    "summary": ver_msg,
                }
            )
        return results
