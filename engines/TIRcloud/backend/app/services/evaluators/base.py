from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from backend.app.models.finding import AssessmentStatus, Finding, Severity


class ResourceRecord(BaseModel):
    provider: str
    scope_id: str
    resource_type: str
    resource_id: str
    region: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)


class ApprovedException(BaseModel):
    exception_id: str
    fingerprint: str
    reason: str
    approved_by: str
    expires_at: datetime | None = None

    def is_active(self, now: datetime | None = None) -> bool:
        current = now or datetime.now(UTC)
        if self.expires_at is None:
            return True
        return self.expires_at > current


class AssessmentContext(BaseModel):
    run_id: str
    provider: str
    scope_id: str
    assessed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    granted_permissions: set[str] = Field(default_factory=set)
    exceptions: list[ApprovedException] = Field(default_factory=list)


def compute_finding_fingerprint(
    provider: str,
    scope_id: str,
    resource_id: str,
    rule_id: str,
    context_key: str = "",
) -> str:
    raw = "|".join(
        [
            provider.strip().lower(),
            scope_id.strip(),
            resource_id.strip(),
            rule_id.strip().upper(),
            context_key.strip().lower(),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class BaseEvaluator(ABC):
    rule_id: str
    rule_version: str = "1.0.0"
    required_permissions: list[str] = []

    def has_required_permissions(self, context: AssessmentContext) -> bool:
        if not self.required_permissions:
            return True
        return all(perm in context.granted_permissions for perm in self.required_permissions)

    def build_not_assessed(
        self,
        context: AssessmentContext,
        resource_id: str,
        title: str,
        reason: str,
    ) -> Finding:
        fp = compute_finding_fingerprint(
            provider=context.provider,
            scope_id=context.scope_id,
            resource_id=resource_id,
            rule_id=self.rule_id,
            context_key="not_assessed",
        )
        return Finding(
            finding_id=f"fnd-{fp[:12]}",
            rule_id=self.rule_id,
            rule_version=self.rule_version,
            provider=context.provider,
            scope_id=context.scope_id,
            resource_id=resource_id,
            title=title,
            status=AssessmentStatus.NOT_ASSESSED,
            severity=Severity.INFORMATIONAL,
            confidence="LOW",
            evidence={
                "fingerprint": fp,
                "reason": reason,
                "required_permissions": self.required_permissions,
                "assessed_at": context.assessed_at.isoformat(),
            },
            remediation="Grant the required read-only permissions and re-run assessment.",
        )

    @abstractmethod
    def evaluate(
        self,
        resources: list[ResourceRecord],
        context: AssessmentContext,
    ) -> list[Finding]:
        """Evaluate normalized resources and return structured findings."""
