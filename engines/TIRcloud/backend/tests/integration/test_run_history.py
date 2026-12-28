from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


def test_list_assessment_runs_with_filters(tmp_path: Path) -> None:
    db_file = tmp_path / "run_history.db"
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
            r1 = client.post(
                "/api/v1/assessments/runs",
                json={
                    "run_id": "run-hist-aws-1",
                    "provider": "aws",
                    "scope_id": "111122223333",
                    "granted_permissions": ["storage:read"],
                    "resources": [],
                },
            )
            assert r1.status_code == 201

            r2 = client.post(
                "/api/v1/assessments/runs",
                json={
                    "run_id": "run-hist-gcp-1",
                    "provider": "gcp",
                    "scope_id": "proj-sec-01",
                    "granted_permissions": ["iam:read"],
                    "resources": [],
                },
            )
            assert r2.status_code == 201

            all_runs = client.get("/api/v1/assessments/runs")
            assert all_runs.status_code == 200
            assert len(all_runs.json()) == 2

            aws_runs = client.get(
                "/api/v1/assessments/runs",
                params={"provider": "aws", "scope_id": "111122223333"},
            )
            assert aws_runs.status_code == 200
            assert [item["run_id"] for item in aws_runs.json()] == ["run-hist-aws-1"]
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
