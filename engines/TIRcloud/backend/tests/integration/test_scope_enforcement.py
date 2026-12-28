from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


@pytest.fixture
def scoped_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENV", "test")
    monkeypatch.setenv("READ_ONLY_MODE", "true")
    monkeypatch.setenv("TIRCLOUD_API_KEYS", "scope-test-assessor:assessor")
    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:111122223333")

    engine = get_engine(f"sqlite:///{(tmp_path / 'scope_test.db').as_posix()}")
    Base.metadata.create_all(bind=engine)
    test_session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    def override_get_db():
        db = test_session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app, headers={"X-API-Key": "scope-test-assessor"}) as client:
        yield client
    app.dependency_overrides.clear()
    engine.dispose()


def test_runs_reject_unapproved_and_mixed_resource_scopes(scoped_client: TestClient) -> None:
    allowed = {
        "run_id": "run-approved-scope",
        "provider": "aws",
        "scope_id": "111122223333",
        "resources": [],
    }
    created = scoped_client.post("/api/v1/assessments/runs", json=allowed)
    assert created.status_code == 201

    out_of_scope = {**allowed, "run_id": "run-unapproved-scope", "scope_id": "999988887777"}
    rejected = scoped_client.post("/api/v1/assessments/runs", json=out_of_scope)
    assert rejected.status_code == 403

    mixed_resource = {
        **allowed,
        "run_id": "run-mixed-scope-resource",
        "resources": [
            {
                "provider": "aws",
                "scope_id": "999988887777",
                "resource_type": "s3_bucket",
                "resource_id": "arn:aws:s3:::out-of-scope",
                "attributes": {},
            }
        ],
    }
    rejected_resource = scoped_client.post("/api/v1/assessments/runs", json=mixed_resource)
    assert rejected_resource.status_code == 422


def test_batch_validates_all_scopes_before_starting_any_run(scoped_client: TestClient) -> None:
    response = scoped_client.post(
        "/api/v1/assessments/batch",
        json={
            "targets": [
                {"run_id": "run-batch-allowed", "provider": "aws", "scope_id": "111122223333"},
                {"run_id": "run-batch-denied", "provider": "aws", "scope_id": "999988887777"},
            ]
        },
    )
    assert response.status_code == 403
    assert scoped_client.get("/api/v1/assessments/runs").json() == []


def test_run_reads_are_limited_to_configured_scopes(
    scoped_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created = scoped_client.post(
        "/api/v1/assessments/runs",
        json={
            "run_id": "run-scope-read",
            "provider": "aws",
            "scope_id": "111122223333",
            "resources": [],
        },
    )
    assert created.status_code == 201

    monkeypatch.setenv("TIRCLOUD_ALLOWED_SCOPES", "aws:999988887777")
    assert scoped_client.get("/api/v1/assessments/runs/run-scope-read").status_code == 404
    assert scoped_client.get("/api/v1/assessments/runs").json() == []
