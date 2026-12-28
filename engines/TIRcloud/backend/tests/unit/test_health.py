from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_health_check() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_sample_finding() -> None:
    response = client.get("/api/v1/sample-finding")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "FAIL"
    assert data["severity"] == "HIGH"
