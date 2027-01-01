"""Full finding remediation lifecycle state machine with ownership, comments, and audit trail."""

from __future__ import annotations

from datetime import UTC, datetime

from tirfirewall.core.constants import FindingStatus, ValidationStatus
from tirfirewall.core.exceptions import InvalidTransitionError
from tirfirewall.core.finding import Finding
from tirfirewall.database.repository import TIRRepository
from tirfirewall.security.audit import AuditLogger

# Permissible lifecycle transitions (strictly validated; analysts can reopen/re-triage)
ALLOWED_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.IDENTIFIED: {FindingStatus.OPEN, FindingStatus.FALSE_POSITIVE, FindingStatus.NOT_APPLICABLE, FindingStatus.ACCEPTED_RISK},
    FindingStatus.OPEN: {
        FindingStatus.REMEDIATION_ASSIGNED, FindingStatus.IN_PROGRESS, FindingStatus.READY_FOR_RETEST,
        FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK, FindingStatus.DEFERRED, FindingStatus.CLOSED,
    },
    FindingStatus.REMEDIATION_ASSIGNED: {FindingStatus.IN_PROGRESS, FindingStatus.READY_FOR_RETEST, FindingStatus.DEFERRED, FindingStatus.ACCEPTED_RISK},
    FindingStatus.IN_PROGRESS: {FindingStatus.READY_FOR_RETEST, FindingStatus.DEFERRED, FindingStatus.ACCEPTED_RISK, FindingStatus.OPEN},
    FindingStatus.READY_FOR_RETEST: {FindingStatus.CLOSED, FindingStatus.PARTIALLY_CLOSED, FindingStatus.REOPENED},
    FindingStatus.PARTIALLY_CLOSED: {FindingStatus.IN_PROGRESS, FindingStatus.READY_FOR_RETEST, FindingStatus.CLOSED, FindingStatus.REOPENED},
    FindingStatus.REOPENED: {FindingStatus.REMEDIATION_ASSIGNED, FindingStatus.IN_PROGRESS, FindingStatus.READY_FOR_RETEST, FindingStatus.ACCEPTED_RISK},
    FindingStatus.CLOSED: {FindingStatus.REOPENED},
    FindingStatus.FALSE_POSITIVE: {FindingStatus.OPEN},
    FindingStatus.ACCEPTED_RISK: {FindingStatus.OPEN, FindingStatus.CLOSED},
    FindingStatus.DEFERRED: {FindingStatus.OPEN, FindingStatus.REMEDIATION_ASSIGNED, FindingStatus.IN_PROGRESS},
    FindingStatus.NOT_APPLICABLE: {FindingStatus.OPEN},
}


class RemediationTracker:
    """Manages finding lifecycle transitions, ownership, due dates, comments & risk acceptance."""

    def __init__(self, repo: TIRRepository, audit: AuditLogger) -> None:
        self.repo = repo
        self.audit = audit

    def transition(
        self,
        assessment_id: str,
        finding_id_or_fp: str,
        new_status: FindingStatus,
        actor: str = "analyst",
        owner: str | None = None,
        target_date: str | None = None,
        comment: str | None = None,
        validation_status: ValidationStatus | None = None,
        accepted_risk_approver: str | None = None,
        accepted_risk_expiry: str | None = None,
    ) -> Finding:
        findings = self.repo.list_findings(assessment_id=assessment_id)
        match = next(
            (f for f in findings if f.finding_id.upper() == finding_id_or_fp.upper() or f.fingerprint == finding_id_or_fp),
            None,
        )
        if match is None:
            raise KeyError(f"Finding '{finding_id_or_fp}' not found in assessment '{assessment_id}'.")
        if new_status != match.status and new_status not in ALLOWED_TRANSITIONS.get(match.status, set()):
            raise InvalidTransitionError(f"Transition {match.status.value} -> {new_status.value} is not allowed.")
        if new_status == FindingStatus.ACCEPTED_RISK and (not accepted_risk_approver or not accepted_risk_expiry):
            raise InvalidTransitionError("ACCEPTED_RISK requires both approver name and expiry date.")

        old_status = match.status
        match.status = new_status
        if owner is not None:
            match.owner = owner
        if target_date is not None:
            match.target_date = target_date
        if validation_status is not None:
            match.validation_status = validation_status
        if new_status == FindingStatus.ACCEPTED_RISK:
            match.accepted_risk_approver = accepted_risk_approver
            match.accepted_risk_expiry = accepted_risk_expiry
        if comment:
            ts = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
            match.comments.append(f"[{ts} | {actor}] {comment}")
        self.repo.update_finding(assessment_id, match)
        self.audit.log(
            action="finding.updated",
            actor=actor,
            target=f"{assessment_id}:{match.finding_id}",
            details={
                "fingerprint": match.fingerprint,
                "old_status": old_status.value,
                "new_status": new_status.value,
                "owner": match.owner,
                "validation": match.validation_status.value,
            },
        )
        return match
