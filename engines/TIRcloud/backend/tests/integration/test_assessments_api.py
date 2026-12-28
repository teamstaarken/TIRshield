from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app
from backend.app.services.evaluators.base import compute_finding_fingerprint


def test_assessment_api_lifecycle_exceptions_and_exports(tmp_path: Path) -> None:
    db_file = tmp_path / "test_tircloud.db"
    test_engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    try:
        with TestClient(app, headers={"X-API-Key": "tir-assessor-dev-key"}) as client:
            # Run 1: Two findings (S3 public bucket + IAM wildcard role); include k8s:pods:read
            # so PrivilegedWorkloadEvaluator passes with 0 pods rather than emitting NOT_ASSESSED.
            run1_payload = {
                "run_id": "run-q1-2026",
                "provider": "aws",
                "scope_id": "111122223333",
                "granted_permissions": ["iam:read", "storage:read", "network:read", "k8s:pods:read"],
                "coverage_percentage": 100.0,
                "resources": [
                    {
                        "provider": "aws",
                        "scope_id": "111122223333",
                        "resource_type": "s3_bucket",
                        "resource_id": "arn:aws:s3:::public-website-assets",
                        "attributes": {"public_access": True, "block_public_access": False},
                    },
                    {
                        "provider": "aws",
                        "scope_id": "111122223333",
                        "resource_type": "iam_role",
                        "resource_id": "arn:aws:iam::111122223333:role/LegacyWildcard",
                        "attributes": {"allowed_actions": ["*"], "allowed_resources": ["*"]},
                    },
                ],
            }
            resp1 = client.post("/api/v1/assessments/runs", json=run1_payload)
            assert resp1.status_code == 201
            data1 = resp1.json()
            active_violations = [
                item
                for item in data1["active_findings"]
                if item["finding"]["status"] in {"FAIL", "WARNING"}
            ]
            assert {
                item["finding"]["rule_id"] for item in active_violations
            } == {"STORAGE-PUBLIC-EXPOSURE", "IAM-WILDCARD-PRIVILEGE"}
            assert all(
                item["finding"]["validation_status"] == "CONFIGURATION_BASED"
                for item in active_violations
            )

            # Approve exception for the public website assets bucket
            bucket_fp = compute_finding_fingerprint(
                provider="aws",
                scope_id="111122223333",
                resource_id="arn:aws:s3:::public-website-assets",
                rule_id="STORAGE-PUBLIC-EXPOSURE",
                context_key="public_exposure",
            )
            exc_resp = client.post(
                "/api/v1/assessments/exceptions",
                json={
                    "exception_id": "exc-web-assets",
                    "fingerprint": bucket_fp,
                    "provider": "aws",
                    "scope_id": "111122223333",
                    "reason": "Public static marketing assets approved by CISO",
                    "approved_by": "ciso@staarken.example",
                    "expires_at": (datetime.now(UTC) + timedelta(days=90)).isoformat(),
                },
            )
            assert exc_resp.status_code == 201

            # Run 2: Bucket still present (now SUPPRESSED), IAM wildcard role remediated (RESOLVED)
            run2_payload = {
                "run_id": "run-q2-2026",
                "provider": "aws",
                "scope_id": "111122223333",
                "granted_permissions": ["iam:read", "storage:read", "network:read", "k8s:pods:read"],
                "coverage_percentage": 100.0,
                "resources": [
                    {
                        "provider": "aws",
                        "scope_id": "111122223333",
                        "resource_type": "s3_bucket",
                        "resource_id": "arn:aws:s3:::public-website-assets",
                        "attributes": {"public_access": True, "block_public_access": False},
                    }
                ],
            }
            resp2 = client.post("/api/v1/assessments/runs", json=run2_payload)
            assert resp2.status_code == 201
            data2 = resp2.json()
            assert data2["lifecycle_counts"]["suppressed"] == 1
            assert data2["lifecycle_counts"]["resolved"] == 1

            # Fetch stored run & export JSON + Excel
            get_resp = client.get("/api/v1/assessments/runs/run-q2-2026")
            assert get_resp.status_code == 200

            json_export = client.get("/api/v1/assessments/runs/run-q2-2026/export?format=json")
            assert json_export.status_code == 200
            assert json_export.json()["run_id"] == "run-q2-2026"

            xlsx_export = client.get("/api/v1/assessments/runs/run-q2-2026/export?format=xlsx")
            assert xlsx_export.status_code == 200
            assert len(xlsx_export.content) > 1000

            csv_export = client.get("/api/v1/assessments/runs/run-q1-2026/export?format=csv")
            assert csv_export.status_code == 200
            csv_text = csv_export.content.decode("utf-8-sig")
            assert "Validation Status" in csv_text
            assert "CONFIGURATION_BASED" in csv_text
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_engagement_authorization_requires_admin_approval_and_supports_revocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")
    monkeypatch.setenv(
        "TIRCLOUD_API_KEYS",
        "test-admin-key:admin,test-assessor-key:assessor",
    )
    test_engine = get_engine(f"sqlite:///{(tmp_path / 'engagement_api.db').as_posix()}")
    Base.metadata.create_all(bind=test_engine)
    testing_session_local = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    def override_get_db():
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    now = datetime.now(UTC)
    payload = {
        "engagement_id": "client-test-2026",
        "client_name": "Test Client",
        "provider": "aws",
        "scope_id": "111122223333",
        "authorized_regions": ["us-east-1"],
        "included_resource_types": ["s3_bucket"],
        "excluded_resource_types": [],
        "assessment_mode": "PASSIVE",
        "test_window_start": (now - timedelta(minutes=1)).isoformat(),
        "test_window_end": (now + timedelta(hours=1)).isoformat(),
        "authorization_reference": "AUTH-REF-2026-001",
        "authorization_valid_until": (now + timedelta(hours=1)).isoformat(),
        "authorized_by": "client@example.test",
        "assessor": "assessor@example.test",
        "emergency_contact": "contact@example.test",
    }

    try:
        with TestClient(app) as client:
            created = client.post(
                "/api/v1/assessments/engagements",
                json=payload,
                headers={"X-API-Key": "test-assessor-key"},
            )
            assert created.status_code == 201
            assert created.json()["status"] == "PENDING"

            assessor_approval = client.post(
                "/api/v1/assessments/engagements/client-test-2026/approve",
                headers={"X-API-Key": "test-assessor-key"},
            )
            assert assessor_approval.status_code == 403

            admin_approval = client.post(
                "/api/v1/assessments/engagements/client-test-2026/approve",
                headers={"X-API-Key": "test-admin-key"},
            )
            assert admin_approval.status_code == 200
            assert admin_approval.json()["status"] == "APPROVED"

            revoked = client.post(
                "/api/v1/assessments/engagements/client-test-2026/revoke",
                headers={"X-API-Key": "test-admin-key"},
            )
            assert revoked.status_code == 200
            assert revoked.json()["status"] == "REVOKED"
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()

