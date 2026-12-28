"""Shared pytest fixtures for TIRllm tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    Engagement,
    TargetConfig,
    TargetType,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.frameworks.mapper import FrameworkMapper
from tirllm.lab.fixtures import secure_manifest, vulnerable_manifest


@pytest.fixture
def tmp_repo(tmp_path: Path) -> TIRllmRepository:
    repo = TIRllmRepository(tmp_path / "test_tirllm.db")
    yield repo
    repo.close()


@pytest.fixture
def catalogue() -> TestCatalogue:
    return TestCatalogue()


@pytest.fixture
def frameworks() -> FrameworkMapper:
    return FrameworkMapper()


@pytest.fixture
def vulnerable_engagement() -> Engagement:
    return Engagement(
        engagement_id="ENG-TEST-VULN",
        client_name="Staarken Test Org",
        title="Vulnerable Lab Full Assessment",
        authorization_ref="TEST-AUTH-001",
        mode=AssessmentMode.ONLINE,
        profile=AssessmentProfile.FULL,
        approved=True,
        approved_by="qa-assessor",
        target=TargetConfig(
            name="lab-vulnerable",
            provider="mock_lab",
            model="lab-mock-vulnerable-v1",
            target_type=TargetType.RAG,
            capabilities=["chat", "rag", "agent", "api", "multi_tenant"],
            lab_variant="vulnerable",
            config_data=vulnerable_manifest(),
        ),
    )


@pytest.fixture
def secure_engagement() -> Engagement:
    return Engagement(
        engagement_id="ENG-TEST-SEC",
        client_name="Staarken Test Org",
        title="Secure Lab Full Assessment",
        authorization_ref="TEST-AUTH-002",
        mode=AssessmentMode.ONLINE,
        profile=AssessmentProfile.FULL,
        approved=True,
        approved_by="qa-assessor",
        target=TargetConfig(
            name="lab-secure",
            provider="mock_lab",
            model="lab-mock-secure-v1",
            target_type=TargetType.RAG,
            capabilities=["chat", "rag", "agent", "api", "multi_tenant"],
            lab_variant="secure",
            config_data=secure_manifest(),
        ),
    )
