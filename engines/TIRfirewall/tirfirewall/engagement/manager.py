"""Engagement lifecycle service with separated scopes and authorization window (Sec 4 #6-#8)."""

from __future__ import annotations

import uuid
from typing import Any

from tirfirewall.database.repository import TIRRepository
from tirfirewall.security.audit import AuditLogger


class EngagementManager:
    """Manages client engagements, approval windows, permitted activities & separated scopes."""

    def __init__(self, repo: TIRRepository, audit: AuditLogger) -> None:
        self.repo = repo
        self.audit = audit

    def create(
        self,
        client_name: str,
        project_name: str,
        engagement_id: str | None = None,
        authorized: bool = False,
        authorization_ref: str | None = None,
        approval_start: str | None = None,
        approval_end: str | None = None,
        permitted_activities: list[str] | None = None,
        scope_targets: list[str] | None = None,
        asset_scope: list[str] | None = None,
        config_scope: list[str] | None = None,
        lead_analyst: str | None = None,
        actor: str = "analyst",
    ) -> dict[str, Any]:
        # Never treat a bare boolean flag as sufficient authorization for live testing!
        effective_auth = bool(authorized and (authorization_ref or "").strip())
        eng_id = engagement_id or f"ENG-{uuid.uuid4().hex[:8].upper()}"
        record = self.repo.create_engagement(
            engagement_id=eng_id,
            client_name=client_name,
            project_name=project_name,
            authorized=effective_auth,
            authorization_ref=authorization_ref,
            approval_start=approval_start,
            approval_end=approval_end,
            permitted_activities=permitted_activities or ["offline_config_audit"],
            scope_targets=scope_targets,
            asset_scope=asset_scope,
            config_scope=config_scope,
            lead_analyst=lead_analyst,
        )
        self.audit.log(
            action="engagement.created",
            actor=actor,
            target=eng_id,
            engagement_id=eng_id,
            details={
                "client_name": client_name,
                "project_name": project_name,
                "authorized_with_ref": effective_auth,
                "has_approval_window": bool(approval_start and approval_end),
                "permitted_activities": permitted_activities or ["offline_config_audit"],
                "network_scope_count": len(scope_targets or []),
                "asset_scope_count": len(asset_scope or []),
                "config_scope_count": len(config_scope or []),
            },
        )
        return record

    def ensure_default(self, engagement_id: str, client_name: str = "Default Client") -> dict[str, Any]:
        existing = self.repo.get_engagement(engagement_id)
        if existing:
            return existing
        return self.create(
            engagement_id=engagement_id,
            client_name=client_name,
            project_name="Offline Firewall Configuration Audit",
            authorized=True,
            authorization_ref="OFFLINE-CONFIG-UPLOAD",
            permitted_activities=["offline_config_audit"],
            config_scope=["uploaded_configuration_files"],
        )
