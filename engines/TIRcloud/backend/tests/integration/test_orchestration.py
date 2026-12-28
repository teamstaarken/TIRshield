from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from backend.app.api.routes.assessments import run_live_orchestration
from backend.app.core.database import Base, get_engine
from backend.app.models.db_models import (
    AssessmentRunRecord,
    EngagementRecord,
    EngagementRunLinkRecord,
)
from backend.app.services.auth.models import (
    AuthProfile,
    PermissionCheckStatus,
    PermissionProbeResult,
    PreflightReport,
    ProviderType,
)
from backend.app.services.discovery.collector import DiscoveryResult
from backend.app.services.evaluators.base import ResourceRecord


def _approved_engagement(
    *,
    resource_types: list[str] | None = None,
    regions: list[str] | None = None,
    engagement_id: str = "eng-test-001",
    status: str = "APPROVED",
) -> EngagementRecord:
    now = datetime.now(UTC)
    return EngagementRecord(
        engagement_id=engagement_id,
        client_name="Test Client",
        provider="aws",
        scope_id="111122223333",
        authorized_regions=regions or ["us-east-1"],
        included_resource_types=resource_types or ["s3_bucket"],
        excluded_resource_types=[],
        assessment_mode="PASSIVE",
        test_window_start=now - timedelta(minutes=5),
        test_window_end=now + timedelta(hours=1),
        authorization_reference="AUTH-TEST-001",
        authorization_valid_until=now + timedelta(hours=1),
        authorized_by="client@example.test",
        assessor="assessor@example.test",
        emergency_contact="contact@example.test",
        status=status,
        created_by="assessor-principal",
        created_at=now,
        approved_by="admin-principal",
        approved_at=now,
    )


def test_live_orchestration_rejects_missing_or_pending_engagement_before_auth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    profile = AuthProfile(
        profile_id="aws-engagement-required",
        provider=ProviderType.AWS,
        scope_id="111122223333",
    )

    class UnexpectedAuth:
        def authenticate(self):
            pytest.fail("Authentication must not run without an approved engagement.")

    engine = get_engine(f"sqlite:///{(tmp_path / 'engagement_gate.db').as_posix()}")
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        with session_factory() as db:
            with pytest.raises(HTTPException) as missing_exc:
                run_live_orchestration(
                    profile=profile,
                    db=db,
                    authenticator=UnexpectedAuth(),
                )
            assert missing_exc.value.status_code == 403

            db.add(_approved_engagement(engagement_id="pending", status="PENDING"))
            db.commit()
            with pytest.raises(HTTPException) as pending_exc:
                run_live_orchestration(
                    profile=profile,
                    db=db,
                    engagement_id="pending",
                    authenticator=UnexpectedAuth(),
                )
            assert pending_exc.value.status_code == 403
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("resource_type", "region"),
    [("iam_role", "us-east-1"), ("s3_bucket", "eu-west-1")],
)
def test_live_orchestration_rejects_resources_outside_engagement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    resource_type: str,
    region: str,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    engine = get_engine(f"sqlite:///{(tmp_path / 'engagement_scope.db').as_posix()}")
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    profile = AuthProfile(
        profile_id="aws-engagement-scope",
        provider=ProviderType.AWS,
        scope_id="111122223333",
    )

    class StubAuth:
        def authenticate(self):
            return object()

        def run_preflight(self) -> PreflightReport:
            return PreflightReport(
                profile_id=profile.profile_id,
                provider=ProviderType.AWS,
                scope_id=profile.scope_id,
                authenticated=True,
                read_only_enforced=True,
                identity_summary={"account": profile.scope_id},
            )

    class StubCollector:
        def collect(self, session_or_client, preflight: PreflightReport) -> DiscoveryResult:
            return DiscoveryResult(
                provider="aws",
                scope_id=profile.scope_id,
                resources=[
                    ResourceRecord(
                        provider="aws",
                        scope_id=profile.scope_id,
                        resource_type=resource_type,
                        resource_id="resource-1",
                        region=region,
                    )
                ],
                granted_permissions=[],
                coverage_percentage=100.0,
                warnings=[],
            )

    try:
        with session_factory() as db:
            db.add(_approved_engagement())
            db.commit()
            with pytest.raises(HTTPException) as exc:
                run_live_orchestration(
                    profile=profile,
                    db=db,
                    engagement_id="eng-test-001",
                    run_id=f"run-out-of-scope-{resource_type}-{region}",
                    authenticator=StubAuth(),
                    collector=StubCollector(),
                )
            assert exc.value.status_code == 403
            assert db.execute(select(AssessmentRunRecord)).scalars().all() == []
    finally:
        engine.dispose()


def test_live_orchestration_links_approved_engagement_to_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    engine = get_engine(f"sqlite:///{(tmp_path / 'engagement_link.db').as_posix()}")
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, expire_on_commit=False)
    profile = AuthProfile(
        profile_id="aws-engagement-link",
        provider=ProviderType.AWS,
        scope_id="111122223333",
    )

    class StubAuth:
        def authenticate(self):
            return object()

        def run_preflight(self) -> PreflightReport:
            return PreflightReport(
                profile_id=profile.profile_id,
                provider=ProviderType.AWS,
                scope_id=profile.scope_id,
                authenticated=True,
                read_only_enforced=True,
                identity_summary={"account": profile.scope_id},
            )

    class StubCollector:
        def collect(self, session_or_client, preflight: PreflightReport) -> DiscoveryResult:
            return DiscoveryResult(
                provider="aws",
                scope_id=profile.scope_id,
                resources=[
                    ResourceRecord(
                        provider="aws",
                        scope_id=profile.scope_id,
                        resource_type="s3_bucket",
                        resource_id="bucket-1",
                        region="us-east-1",
                    )
                ],
                granted_permissions=[],
                coverage_percentage=100.0,
                warnings=[],
            )

    try:
        with session_factory() as db:
            db.add(_approved_engagement())
            db.commit()
            result = run_live_orchestration(
                profile=profile,
                db=db,
                engagement_id="eng-test-001",
                run_id="run-engagement-linked",
                authenticator=StubAuth(),
                collector=StubCollector(),
            )
            assert result.run_id == "run-engagement-linked"
            link = db.get(EngagementRunLinkRecord, "run-engagement-linked")
            assert link is not None
            assert link.engagement_id == "eng-test-001"
    finally:
        engine.dispose()


def test_live_orchestration_combines_preflight_discovery_and_evaluation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")

    db_file = tmp_path / "orch_test.db"
    engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=engine)

    profile = AuthProfile(
        profile_id="aws-orch-01",
        provider=ProviderType.AWS,
        scope_id="111122223333",
    )

    class StubAuth:
        def authenticate(self):
            return object()

        def run_preflight(self) -> PreflightReport:
            return PreflightReport(
                profile_id=profile.profile_id,
                provider=ProviderType.AWS,
                scope_id=profile.scope_id,
                authenticated=True,
                read_only_enforced=True,
                identity_summary={"account": profile.scope_id},
                probes=[
                    PermissionProbeResult(
                        service="s3",
                        action="s3:ListAllMyBuckets",
                        status=PermissionCheckStatus.GRANTED,
                    )
                ],
            )

    class StubCollector:
        def collect(self, session_or_client, preflight: PreflightReport) -> DiscoveryResult:
            return DiscoveryResult(
                provider="aws",
                scope_id=profile.scope_id,
                resources=[
                    ResourceRecord(
                        provider="aws",
                        scope_id=profile.scope_id,
                        resource_type="s3_bucket",
                        resource_id="arn:aws:s3:::orch-public-bucket",
                        attributes={"public_access": True, "block_public_access": False},
                    )
                ],
                granted_permissions=["storage:read"],
                coverage_percentage=100.0,
                warnings=[],
            )

    from sqlalchemy.orm import sessionmaker

    SessionFactory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    with SessionFactory() as db:
        result = run_live_orchestration(
            profile=profile,
            db=db,
            run_id="run-orch-001",
            authenticator=StubAuth(),
            collector=StubCollector(),
        )
        assert result.run_id == "run-orch-001"
        active_violations = [
            item
            for item in result.active_findings
            if item.finding.status.value in {"FAIL", "WARNING"}
        ]
        assert [item.finding.rule_id for item in active_violations] == ["STORAGE-PUBLIC-EXPOSURE"]

    engine.dispose()


def test_live_orchestration_rejects_out_of_scope_before_authentication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    profile = AuthProfile(
        profile_id="aws-out-of-scope",
        provider=ProviderType.AWS,
        scope_id="999988887777",
    )

    class UnexpectedAuth:
        def authenticate(self):
            pytest.fail("Authentication must not run for an unauthorized scope.")

    with pytest.raises(HTTPException) as exc:
        run_live_orchestration(
            profile=profile,
            db=None,  # Scope validation must happen before the database is accessed.
            authenticator=UnexpectedAuth(),
        )
    assert exc.value.status_code == 403


def test_live_orchestration_rejects_mismatched_aws_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    profile = AuthProfile(
        profile_id="aws-preflight-mismatch",
        provider=ProviderType.AWS,
        scope_id="111122223333",
    )

    class MismatchedAuth:
        def authenticate(self):
            return object()

        def run_preflight(self) -> PreflightReport:
            return PreflightReport(
                profile_id=profile.profile_id,
                provider=ProviderType.AWS,
                scope_id=profile.scope_id,
                authenticated=True,
                read_only_enforced=True,
                identity_summary={"account": "999988887777"},
            )

    class UnexpectedCollector:
        def collect(self, session_or_client, preflight: PreflightReport) -> DiscoveryResult:
            pytest.fail("Collection must not run when the AWS account differs from the approved scope.")

    class EmptyDb:
        def get(self, model, key):
            return None

    with pytest.raises(HTTPException) as exc:
        run_live_orchestration(
            profile=profile,
            db=EmptyDb(),
            authenticator=MismatchedAuth(),
            collector=UnexpectedCollector(),
        )
    assert exc.value.status_code == 403


def test_live_orchestration_rejects_discovery_outside_approved_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    profile = AuthProfile(
        profile_id="aws-discovery-mismatch",
        provider=ProviderType.AWS,
        scope_id="111122223333",
    )

    class StubAuth:
        def authenticate(self):
            return object()

        def run_preflight(self) -> PreflightReport:
            return PreflightReport(
                profile_id=profile.profile_id,
                provider=ProviderType.AWS,
                scope_id=profile.scope_id,
                authenticated=True,
                read_only_enforced=True,
                identity_summary={"account": profile.scope_id},
            )

    class MismatchedCollector:
        def collect(self, session_or_client, preflight: PreflightReport) -> DiscoveryResult:
            return DiscoveryResult(
                provider="aws",
                scope_id="999988887777",
                resources=[],
                granted_permissions=[],
                coverage_percentage=0,
                warnings=[],
            )

    class EmptyDb:
        def get(self, model, key):
            return None

    with pytest.raises(HTTPException) as exc:
        run_live_orchestration(
            profile=profile,
            db=EmptyDb(),
            authenticator=StubAuth(),
            collector=MismatchedCollector(),
        )
    assert exc.value.status_code == 502
