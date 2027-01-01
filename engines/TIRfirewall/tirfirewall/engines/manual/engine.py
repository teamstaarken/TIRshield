"""Manual assessment engine (Module M22) for unsupported/analyst-validated controls."""

from __future__ import annotations

import uuid
from typing import Any

from tirfirewall.core.constants import ControlStatus, Severity
from tirfirewall.database.repository import TIRRepository
from tirfirewall.security.audit import AuditLogger


class ManualAssessmentEngine:
    """Records evidence-backed analyst assessment entries for manual/unsupported controls."""

    def __init__(self, repo: TIRRepository, audit: AuditLogger) -> None:
        self.repo = repo
        self.audit = audit

    def record(
        self,
        engagement_id: str,
        asset_id: str,
        control_id: str,
        title: str,
        status: ControlStatus,
        severity: Severity,
        notes: str,
        analyst: str,
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        manual_id = f"MAN-{uuid.uuid4().hex[:8].upper()}"
        self.repo.add_manual_result(
            manual_id=manual_id,
            engagement_id=engagement_id,
            asset_id=asset_id,
            control_id=control_id,
            title=title,
            status=status.value,
            severity=severity.value,
            notes=notes,
            analyst=analyst,
            evidence_id=evidence_id,
        )
        self.audit.log(
            action="manual_assessment.recorded",
            actor=analyst,
            target=f"{asset_id}:{control_id}",
            engagement_id=engagement_id,
            details={"manual_id": manual_id, "status": status.value, "evidence_id": evidence_id},
        )
        return {"manual_id": manual_id, "control_id": control_id, "status": status.value}
