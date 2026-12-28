from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


def test_list_and_revoke_exceptions_lifecycle(tmp_path: Path) -> None:
    db_file = tmp_path / "exceptions_crud.db"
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
            create_resp = client.post(
                "/api/v1/assessments/exceptions",
                json={
                    "exception_id": "exc-test-01",
                    "fingerprint": "fp-abc-123",
                    "provider": "aws",
                    "scope_id": "111122223333",
                    "reason": "Approved maintenance bucket",
                    "approved_by": "sec-lead@staarken.example",
                },
            )
            assert create_resp.status_code == 201

            list_resp = client.get(
                "/api/v1/assessments/exceptions",
                params={"provider": "aws", "scope_id": "111122223333"},
            )
            assert list_resp.status_code == 200
            assert [e["exception_id"] for e in list_resp.json()] == ["exc-test-01"]

            del_resp = client.delete("/api/v1/assessments/exceptions/exc-test-01")
            assert del_resp.status_code == 204

            after_del = client.get("/api/v1/assessments/exceptions")
            assert after_del.status_code == 200
            assert after_del.json() == []

            missing_del = client.delete("/api/v1/assessments/exceptions/exc-test-01")
            assert missing_del.status_code == 404
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
