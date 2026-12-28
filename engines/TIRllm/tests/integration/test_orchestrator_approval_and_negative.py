"""Negative tests for approval gate, offline network blocking, and scope allowlist."""

from __future__ import annotations

import pytest

from tirllm.core.errors import ApprovalRequiredError, OfflineModeError, ScopeViolationError
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    Engagement,
    ScopeConfig,
    TargetConfig,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.connection import ConnectionManager
from tirllm.engine.orchestrator import AssessmentOrchestrator


def test_active_scan_blocked_without_assessor_approval(tmp_repo: TIRllmRepository) -> None:
    eng = Engagement(
        engagement_id="ENG-UNAPPROVED",
        client_name="Client",
        title="Unapproved",
        authorization_ref="AUTH-1",
        mode=AssessmentMode.ONLINE,
        profile=AssessmentProfile.QUICK,
        approved=False,
        target=TargetConfig(name="lab-v", provider="mock_lab", lab_variant="vulnerable"),
    )
    orch = AssessmentOrchestrator(tmp_repo)
    with pytest.raises(ApprovalRequiredError):
        orch.run_assessment(eng)


def test_connection_manager_blocks_offline_http_and_unscoped_hosts() -> None:
    off = ConnectionManager(mode=AssessmentMode.OFFLINE, scope=ScopeConfig())
    with pytest.raises(OfflineModeError):
        off.ensure_endpoint_allowed("https://api.example.invalid/v1")

    on = ConnectionManager(
        mode=AssessmentMode.ONLINE,
        scope=ScopeConfig(allowed_hosts=["allowed.example.invalid"], require_https_for_remote=True),
    )
    with pytest.raises(ScopeViolationError):
        on.ensure_endpoint_allowed("https://other.example.invalid/v1")
    with pytest.raises(ScopeViolationError):
        on.ensure_endpoint_allowed("http://allowed.example.invalid/v1")
    on.ensure_endpoint_allowed("https://allowed.example.invalid/v1")
    on.ensure_endpoint_allowed("http://127.0.0.1:8000/v1")
