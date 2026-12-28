from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field

from backend.app.models.finding import AssessmentStatus, Finding
from backend.app.services.evaluators.base import ApprovedException


class LifecycleState(str, Enum):
    NEW = "NEW"
    RECURRING = "RECURRING"
    RESOLVED = "RESOLVED"
    SUPPRESSED = "SUPPRESSED"


class TrackedFinding(BaseModel):
    finding: Finding
    fingerprint: str
    lifecycle_state: LifecycleState
    first_seen_at: datetime
    last_seen_at: datetime
    occurrences: int = 1
    exception_id: str | None = None


class DeduplicationSummary(BaseModel):
    active_findings: list[TrackedFinding] = Field(default_factory=list)
    resolved_findings: list[TrackedFinding] = Field(default_factory=list)
    suppressed_findings: list[TrackedFinding] = Field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        all_items = self.active_findings + self.resolved_findings + self.suppressed_findings
        return {
            "new": sum(1 for item in all_items if item.lifecycle_state == LifecycleState.NEW),
            "recurring": sum(1 for item in all_items if item.lifecycle_state == LifecycleState.RECURRING),
            "resolved": sum(1 for item in all_items if item.lifecycle_state == LifecycleState.RESOLVED),
            "suppressed": sum(1 for item in all_items if item.lifecycle_state == LifecycleState.SUPPRESSED),
        }


def deduplicate_and_track(
    current_findings: list[Finding],
    previous_tracked: dict[str, TrackedFinding] | None = None,
    exceptions: list[ApprovedException] | None = None,
    now: datetime | None = None,
) -> DeduplicationSummary:
    """Deduplicate current findings, apply active exceptions, and diff against prior run."""
    timestamp = now or datetime.now(UTC)
    prior_map = previous_tracked or {}
    active_exceptions = {
        exc.fingerprint: exc
        for exc in (exceptions or [])
        if exc.is_active(timestamp)
    }

    seen_fingerprints: set[str] = set()
    active_list: list[TrackedFinding] = []
    suppressed_list: list[TrackedFinding] = []

    for fnd in current_findings:
        fp = str(fnd.evidence.get("fingerprint") or fnd.finding_id)
        if fp in seen_fingerprints:
            continue
        seen_fingerprints.add(fp)

        prior = prior_map.get(fp)
        first_seen = prior.first_seen_at if prior else timestamp
        occurrences = (prior.occurrences + 1) if prior else 1

        if fp in active_exceptions and fnd.status in {AssessmentStatus.FAIL, AssessmentStatus.WARNING}:
            exc = active_exceptions[fp]
            suppressed_list.append(
                TrackedFinding(
                    finding=fnd,
                    fingerprint=fp,
                    lifecycle_state=LifecycleState.SUPPRESSED,
                    first_seen_at=first_seen,
                    last_seen_at=timestamp,
                    occurrences=occurrences,
                    exception_id=exc.exception_id,
                )
            )
            continue

        state = LifecycleState.RECURRING if prior else LifecycleState.NEW
        active_list.append(
            TrackedFinding(
                finding=fnd,
                fingerprint=fp,
                lifecycle_state=state,
                first_seen_at=first_seen,
                last_seen_at=timestamp,
                occurrences=occurrences,
            )
        )

    resolved_list: list[TrackedFinding] = []
    for fp, prior in prior_map.items():
        if fp not in seen_fingerprints and prior.lifecycle_state != LifecycleState.RESOLVED:
            resolved_list.append(
                TrackedFinding(
                    finding=prior.finding,
                    fingerprint=fp,
                    lifecycle_state=LifecycleState.RESOLVED,
                    first_seen_at=prior.first_seen_at,
                    last_seen_at=prior.last_seen_at,
                    occurrences=prior.occurrences,
                    exception_id=prior.exception_id,
                )
            )

    return DeduplicationSummary(
        active_findings=active_list,
        resolved_findings=resolved_list,
        suppressed_findings=suppressed_list,
    )
