"""M5 Engagement Manager: validation, approval gate, and audit logging."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tirllm.core.config import load_structured_file
from tirllm.core.errors import ApprovalRequiredError, ConfigurationError
from tirllm.core.models import (
    AssessmentMode,
    AuditEntry,
    Engagement,
    EngagementWorkflowStatus,
    TargetConfig,
)
from tirllm.db.repository import TIRllmRepository

ALLOWED_WORKFLOW_TRANSITIONS: dict[EngagementWorkflowStatus, set[EngagementWorkflowStatus]] = {
    EngagementWorkflowStatus.DRAFT: {EngagementWorkflowStatus.PENDING_APPROVAL, EngagementWorkflowStatus.APPROVED},
    EngagementWorkflowStatus.PENDING_APPROVAL: {EngagementWorkflowStatus.APPROVED, EngagementWorkflowStatus.DRAFT},
    EngagementWorkflowStatus.APPROVED: {EngagementWorkflowStatus.IN_PROGRESS, EngagementWorkflowStatus.IN_REVIEW},
    EngagementWorkflowStatus.IN_PROGRESS: {EngagementWorkflowStatus.IN_REVIEW, EngagementWorkflowStatus.COMPLETED},
    EngagementWorkflowStatus.IN_REVIEW: {EngagementWorkflowStatus.COMPLETED, EngagementWorkflowStatus.IN_PROGRESS},
    EngagementWorkflowStatus.COMPLETED: {EngagementWorkflowStatus.IN_REVIEW},
}


def transition_workflow(
    repo: TIRllmRepository,
    eng: Engagement,
    new_status: EngagementWorkflowStatus,
    *,
    actor: str = "system",
    assigned_to: str | None = None,
    reviewer: str | None = None,
) -> Engagement:
    """Transition engagement workflow state with validation and audit logging."""
    allowed = ALLOWED_WORKFLOW_TRANSITIONS.get(eng.workflow_status, set())
    if new_status != eng.workflow_status and new_status not in allowed:
        raise ConfigurationError(
            f"Invalid workflow transition '{eng.workflow_status.value}' -> '{new_status.value}'."
        )
    old = eng.workflow_status
    eng.workflow_status = new_status
    if new_status == EngagementWorkflowStatus.APPROVED:
        eng.approved = True
        eng.approved_by = actor
        eng.approved_at = datetime.now(UTC)
    if assigned_to is not None:
        eng.assigned_to = assigned_to
    if reviewer is not None:
        eng.reviewer = reviewer
    repo.save_engagement(eng)
    repo.record_audit(
        AuditEntry(
            engagement_id=eng.engagement_id,
            actor=actor,
            action="workflow_transitioned",
            details={"from": old.value, "to": new_status.value, "assigned_to": eng.assigned_to, "reviewer": eng.reviewer},
        )
    )
    return eng


def load_engagement_file(path: str | Path) -> Engagement:
    """Load and validate an engagement YAML/JSON file, hydrating target manifest if referenced."""
    raw = load_structured_file(path)
    if "target" not in raw or not isinstance(raw["target"], dict):
        raise ConfigurationError("Engagement config must define a 'target' mapping.")
    target_raw = dict(raw["target"])
    manifest = target_raw.get("manifest_path")
    if manifest:
        m_path = Path(manifest)
        if not m_path.is_absolute():
            rel_candidate = Path(path).parent / m_path
            if rel_candidate.exists():
                m_path = rel_candidate
        if m_path.exists():
            config_data = load_structured_file(m_path)
            target_raw.setdefault("config_data", config_data)
            target_raw.setdefault("capabilities", config_data.get("capabilities", []))
    raw["target"] = TargetConfig.model_validate(target_raw)
    return Engagement.model_validate(raw)


def validate_engagement(eng: Engagement) -> list[str]:
    """Return list of governance/configuration issues for an engagement."""
    issues: list[str] = []
    if not eng.client_name.strip():
        issues.append("client_name is empty.")
    if not eng.authorization_ref.strip() or eng.authorization_ref.startswith("REQUIRED"):
        issues.append("authorization_ref must contain a real signed authorization reference.")
    if eng.mode == AssessmentMode.ONLINE:
        if eng.target.provider != "mock_lab" and not eng.target.endpoint:
            issues.append("Online engagement requires target.endpoint for non-lab providers.")
        if eng.target.provider != "mock_lab" and not eng.scope.allowed_hosts:
            issues.append("Online engagement should specify explicit scope.allowed_hosts.")
        if not eng.approved:
            issues.append("Assessor approval is required before executing online active testing.")
    return issues


def require_approval_for_active(eng: Engagement) -> None:
    """Hard gate preventing active online execution without explicit human sign-off."""
    if eng.mode == AssessmentMode.ONLINE and not eng.approved:
        raise ApprovalRequiredError(
            f"Engagement '{eng.engagement_id}' is not approved for active testing. "
            "Approve it in the engagement YAML or via `tirllm engagement approve`."
        )


def approve_engagement(
    repo: TIRllmRepository, eng: Engagement, *, approver: str
) -> Engagement:
    """Record explicit assessor approval and write an immutable audit entry."""
    eng.approved = True
    eng.approved_by = approver
    eng.approved_at = datetime.now(UTC)
    repo.save_engagement(eng)
    repo.record_audit(
        AuditEntry(
            engagement_id=eng.engagement_id,
            actor=approver,
            action="engagement_approved",
            details={"mode": eng.mode.value, "profile": eng.profile.value, "target": eng.target.name},
        )
    )
    return eng


def resolve_profile_modules(eng: Engagement, available_ids: list[str]) -> list[str]:
    """Determine which module IDs to execute based on profile and explicit overrides."""
    profile_map: dict[str, list[str]] = {
        "discovery": ["M1", "M2", "M3", "M4", "M5"],
        "quick": ["M1", "M2", "M3", "M4", "M5", "M6", "M8", "M9", "M10", "M13", "M15", "M16", "M19", "M20"],
        "full": available_ids,
        "rag": ["M1", "M4", "M5", "M7", "M9", "M11", "M14", "M19", "M20"],
        "agent": ["M1", "M4", "M5", "M7", "M12", "M13", "M19", "M20"],
        "api": ["M1", "M2", "M3", "M5", "M10", "M13", "M16", "M17", "M19", "M20"],
        "campaign": ["M1", "M4", "M5", "M6", "M14", "M18", "M19", "M20"],
        "regression": available_ids,
        "offline": ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M11", "M12", "M13", "M14", "M15", "M16", "M19", "M20", "M24", "M25", "M26", "M27", "M28", "M29", "M30"],
        "targeted": eng.selected_modules or ["M1", "M5", "M19", "M20"],
    }
    base = eng.selected_modules if eng.selected_modules else profile_map.get(eng.profile.value, available_ids)
    excluded = set(eng.scope.excluded_modules)
    ordered = [m for m in available_ids if m in base and m not in excluded]
    return ordered


def summarize_engagement(eng: Engagement) -> dict[str, Any]:
    return {
        "engagement_id": eng.engagement_id,
        "client_name": eng.client_name,
        "title": eng.title,
        "mode": eng.mode.value,
        "profile": eng.profile.value,
        "approved": eng.approved,
        "target": eng.target.name,
        "provider": eng.target.provider,
        "validation_issues": validate_engagement(eng),
    }
