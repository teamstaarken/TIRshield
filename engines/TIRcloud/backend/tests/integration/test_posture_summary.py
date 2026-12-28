from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


def test_storage_governance_compute_db_and_summary_endpoint(tmp_path: Path) -> None:
    db_file = tmp_path / "posture_summary.db"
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
            resp = client.post(
                "/api/v1/assessments/runs",
                json={
                    "run_id": "run-summary-01",
                    "provider": "aws",
                    "scope_id": "111122223333",
                    "granted_permissions": [
                        "storage:read",
                        "network:read",
                        "iam:read",
                        "encryption:read",
                        "logging:read",
                        "k8s:pods:read",
                        "k8s:rbac:read",
                    ],
                    "coverage_percentage": 100.0,
                    "resources": [
                        {
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "resource_type": "s3_bucket",
                            "resource_id": "arn:aws:s3:::unversioned-bucket",
                            "attributes": {
                                "public_access": False,
                                "block_public_access": True,
                                "logging_enabled": False,
                                "versioning_enabled": False,
                            },
                        },
                        {
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "resource_type": "rds_instance",
                            "resource_id": "db-public-prod",
                            "attributes": {"publicly_accessible": True},
                        },
                    ],
                },
            )
            assert resp.status_code == 201

            summary_resp = client.get("/api/v1/assessments/runs/run-summary-01/summary")
            assert summary_resp.status_code == 200
            summary_data = summary_resp.json()
            assert summary_data["overall_posture"] == "CRITICAL_RISK"
            assert summary_data["severity_counts"]["CRITICAL"] >= 1
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
