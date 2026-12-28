"""Remediation, Exception Governance, SLA & Retest Workflow Engine (M18)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from tirinfra.core.db import Database
from tirinfra.core.enums import FindingStatus, Severity
from tirinfra.core.models import FindingRecord
from tirinfra.core.security import sha256_text

ALLOWED_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.OPEN: {
        FindingStatus.UNDER_REVIEW,
        FindingStatus.IN_PROGRESS,
        FindingStatus.REMEDIATED,
        FindingStatus.RETEST_REQUIRED,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.UNDER_REVIEW: {
        FindingStatus.OPEN,
        FindingStatus.IN_PROGRESS,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.FALSE_POSITIVE,
    },
    FindingStatus.IN_PROGRESS: {
        FindingStatus.REMEDIATED,
        FindingStatus.RETEST_REQUIRED,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.OPEN,
    },
    FindingStatus.REMEDIATED: {
        FindingStatus.RETEST_REQUIRED,
        FindingStatus.CLOSED,
        FindingStatus.OPEN,
    },
    FindingStatus.RETEST_REQUIRED: {
        FindingStatus.CLOSED,
        FindingStatus.OPEN,
        FindingStatus.IN_PROGRESS,
    },
    FindingStatus.CLOSED: {
        FindingStatus.OPEN,
        FindingStatus.RETEST_REQUIRED,
    },
    FindingStatus.RISK_ACCEPTED: {
        FindingStatus.OPEN,
        FindingStatus.UNDER_REVIEW,
    },
    FindingStatus.FALSE_POSITIVE: {
        FindingStatus.OPEN,
        FindingStatus.UNDER_REVIEW,
    },
}

DEFAULT_SLA_DAYS: dict[Severity, int] = {
    Severity.CRITICAL: 7,
    Severity.HIGH: 30,
    Severity.MEDIUM: 60,
    Severity.LOW: 90,
    Severity.INFO: 180,
}


def compute_target_date(severity: Severity, from_dt: datetime | None = None) -> str:
    base = from_dt or datetime.now(UTC)
    return (base + timedelta(days=DEFAULT_SLA_DAYS[severity])).date().isoformat()


class RemediationManager:
    def __init__(self, db: Database) -> None:
        self.db = db

    def transition(
        self,
        finding_id: str,
        new_status: FindingStatus,
        *,
        actor: str,
        comment: str = "",
        owner: str | None = None,
        target_date: str | None = None,
        evidence_text: str = "",
        exception_expires_at: str | None = None,
    ) -> FindingRecord:
        finding = self.db.get_finding(finding_id)
        if finding is None:
            raise KeyError(f"Finding not found: {finding_id}")

        allowed = ALLOWED_TRANSITIONS.get(finding.status, set())
        if new_status != finding.status and new_status not in allowed:
            raise ValueError(
                f"Invalid status transition {finding.status.value!r} -> {new_status.value!r}."
            )

        if new_status == FindingStatus.RISK_ACCEPTED:
            if not exception_expires_at:
                raise ValueError("Risk Accepted findings require an explicit exception_expires_at date.")
            exc_id = f"EXC-{sha256_text(f'{finding_id}|{exception_expires_at}|{actor}')[:8].upper()}"
            self.db.add_exception(
                exception_id=exc_id,
                finding_id=finding.finding_id,
                engagement_id=finding.engagement_id,
                reason=comment or "Approved risk acceptance",
                approved_by=actor,
                expires_at=exception_expires_at,
            )

        old_status = finding.status
        updated = finding.model_copy(
            update={
                "status": new_status,
                "owner": owner if owner is not None else finding.owner,
                "target_date": target_date if target_date is not None else (finding.target_date or compute_target_date(finding.severity)),
            }
        )
        self.db.update_finding_json(updated)
        ev_hash = sha256_text(evidence_text) if evidence_text else ""
        self.db.add_retest_history(
            finding_id=finding.finding_id,
            engagement_id=finding.engagement_id,
            old_status=old_status.value,
            new_status=new_status.value,
            actor=actor,
            comment=comment,
            evidence_sha256=ev_hash,
        )
        return updated

    def expire_exceptions(self, engagement_id: str, now_date: str | None = None) -> list[str]:
        """Reopen Risk Accepted findings whose exception window has expired."""
        today = now_date or datetime.now(UTC).date().isoformat()
        reopened: list[str] = []
        for exc in self.db.list_exceptions(engagement_id):
            if exc.get("active") and str(exc.get("expires_at", ""))[:10] < today:
                finding = self.db.get_finding(str(exc["finding_id"]))
                if finding and finding.status == FindingStatus.RISK_ACCEPTED:
                    self.transition(
                        finding.finding_id,
                        FindingStatus.OPEN,
                        actor="system:exception_expiry",
                        comment=f"Exception {exc['exception_id']} expired on {exc['expires_at']}.",
                    )
                    reopened.append(finding.finding_id)
        return reopened

    def summarize(self, engagement_id: str) -> dict[str, Any]:
        findings = self.db.list_findings(engagement_id)
        by_status: dict[str, int] = {s.value: 0 for s in FindingStatus}
        overdue = 0
        today = datetime.now(UTC).date().isoformat()
        for f in findings:
            by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
            if (
                f.status not in {FindingStatus.CLOSED, FindingStatus.FALSE_POSITIVE, FindingStatus.RISK_ACCEPTED}
                and f.target_date
                and f.target_date[:10] < today
            ):
                overdue += 1
        return {
            "total": len(findings),
            "by_status": by_status,
            "overdue": overdue,
            "exceptions": self.db.list_exceptions(engagement_id),
        }
