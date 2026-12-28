from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


def test_api_key_authentication_and_rbac_enforcement(tmp_path: Path) -> None:
    db_file = tmp_path / "rbac_test.db"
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

    sample_run = {
        "run_id": "run-rbac-01",
        "provider": "aws",
        "scope_id": "111122223333",
        "granted_permissions": ["storage:read"],
        "resources": [],
    }

    try:
        with TestClient(app) as client:
            # 1. Missing key -> 401
            unauth = client.post("/api/v1/assessments/runs", json=sample_run)
            assert unauth.status_code == 401

            # 2. Invalid key -> 401
            bad_key = client.post(
                "/api/v1/assessments/runs",
                json=sample_run,
                headers={"X-API-Key": "invalid-token"},
            )
            assert bad_key.status_code == 401

            # 3. Viewer key cannot mutate (POST -> 403)
            viewer_post = client.post(
                "/api/v1/assessments/runs",
                json=sample_run,
                headers={"X-API-Key": "tir-viewer-dev-key"},
            )
            assert viewer_post.status_code == 403

            # 4. Assessor key can create run (201)
            assessor_post = client.post(
                "/api/v1/assessments/runs",
                json=sample_run,
                headers={"X-API-Key": "tir-assessor-dev-key"},
            )
            assert assessor_post.status_code == 201

            # 5. Viewer key can read run (GET -> 200)
            viewer_get = client.get(
                "/api/v1/assessments/runs/run-rbac-01",
                headers={"X-API-Key": "tir-viewer-dev-key"},
            )
            assert viewer_get.status_code == 200
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
