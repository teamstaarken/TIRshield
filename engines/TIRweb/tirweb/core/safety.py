"""Engagement metadata, production safety guardrails, emergency stop, and JSONL audit logging."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

from ..models import AssessmentMode
from .redaction import redact_text, redact_url

EnvironmentTier = Literal["development", "testing", "staging", "production"]


class EngagementMetadata(BaseModel):
    """Formal engagement governance record attached to every assessment run."""

    engagement_id: str = "LOCAL-ENGAGEMENT"
    authorized_operator: str = "Security Assessment Team"
    environment: EnvironmentTier = "staging"
    authorization_confirmed: bool = False
    target: str = ""
    assessment_mode: str = "safe_active"


class AuditLogger:
    """Append-only structured JSONL audit log for security assessment accountability."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path
        self.events: list[dict[str, Any]] = []

    def record(self, event_type: str, **details: Any) -> dict[str, Any]:
        sanitized: dict[str, Any] = {}
        for k, v in details.items():
            if isinstance(v, str):
                sanitized[k] = redact_url(redact_text(v)) if k == "target" else redact_text(v)
            else:
                sanitized[k] = v

        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event": event_type,
            **sanitized,
        }
        self.events.append(entry)
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        return entry


class SafetyGuard:
    """Enforces production safety downgrades and emergency-stop cancellation."""

    def __init__(
        self,
        engagement: EngagementMetadata | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.engagement = engagement or EngagementMetadata()
        self.audit = audit_logger or AuditLogger()
        self.stop_event = asyncio.Event()

    def trigger_emergency_stop(self, reason: str = "Operator requested emergency stop") -> None:
        self.stop_event.set()
        self.audit.record(
            "emergency_stop",
            engagement_id=self.engagement.engagement_id,
            operator=self.engagement.authorized_operator,
            reason=reason,
        )

    def check_active(self) -> None:
        if self.stop_event.is_set():
            raise RuntimeError("Emergency stop active: assessment halted.")

    def enforce_mode_policy(self, requested_mode: AssessmentMode) -> tuple[AssessmentMode, str | None]:
        """Prevent unintended comprehensive/destructive scans on production without confirmation."""
        if (
            self.engagement.environment == "production"
            and requested_mode == AssessmentMode.COMPREHENSIVE
            and not self.engagement.authorization_confirmed
        ):
            msg = (
                "Production safety guardrail: 'comprehensive' mode downgraded to 'safe_active' "
                "because --confirm-authorized was not explicitly passed."
            )
            self.audit.record(
                "production_safety_downgrade",
                engagement_id=self.engagement.engagement_id,
                requested_mode=requested_mode.value,
                enforced_mode=AssessmentMode.SAFE_ACTIVE.value,
            )
            return AssessmentMode.SAFE_ACTIVE, msg

        if self.engagement.environment == "production" and not self.engagement.authorization_confirmed:
            return requested_mode, (
                "WARNING: Target marked as 'production' environment. Using non-destructive defaults; "
                "pass --confirm-authorized to record explicit engagement authorization."
            )
        return requested_mode, None


def default_engagement_record(
    *,
    engagement_id: str,
    operator: str,
    environment: EnvironmentTier,
    authorization_confirmed: bool,
    target: str,
    mode: AssessmentMode,
) -> dict[str, Any]:
    return EngagementMetadata(
        engagement_id=engagement_id,
        authorized_operator=operator,
        environment=environment,
        authorization_confirmed=authorization_confirmed,
        target=target,
        assessment_mode=mode.value,
    ).model_dump()
