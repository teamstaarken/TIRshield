from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app
from backend.app.workers.job_runner import JobStatus, job_runner


def test_background_job_and_pdf_export(tmp_path: Path) -> None:
    db_file = tmp_path / "job_pdf_test.db"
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
            payload = {
                "run_id": "run-bg-pdf-01",
                "provider": "aws",
                "scope_id": "111122223333",
                "granted_permissions": ["storage:read"],
                "coverage_percentage": 100.0,
                "resources": [
                    {
                        "provider": "aws",
                        "scope_id": "111122223333",
                        "resource_type": "s3_bucket",
                        "resource_id": "arn:aws:s3:::bg-bucket",
                        "attributes": {"public_access": True, "block_public_access": False},
                    }
                ],
            }

            # Seed run and test PDF export
            run_resp = client.post("/api/v1/assessments/runs", json=payload)
            assert run_resp.status_code == 201

            pdf_resp = client.get("/api/v1/assessments/runs/run-bg-pdf-01/export?format=pdf")
            assert pdf_resp.status_code == 200
            assert pdf_resp.content.startswith(b"%PDF")

            # Submit background job
            job_payload = {**payload, "run_id": "run-bg-async-01"}
            job_resp = client.post("/api/v1/assessments/jobs", json=job_payload)
            assert job_resp.status_code == 202
            job_id = job_resp.json()["job_id"]

            completed_job = job_runner.wait_for_job(job_id, timeout=5.0)
            assert completed_job is not None
            assert completed_job.status == JobStatus.COMPLETED
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()

