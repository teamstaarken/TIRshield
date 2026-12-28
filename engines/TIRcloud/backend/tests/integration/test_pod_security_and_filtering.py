from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


def test_pod_security_evaluator_and_finding_search_filters(tmp_path: Path) -> None:
    db_file = tmp_path / "podsec_filter.db"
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
                    "run_id": "run-k8s-filter-01",
                    "provider": "kubernetes",
                    "scope_id": "eks-prod-01",
                    "granted_permissions": [
                        "k8s:pods:read",
                        "k8s:rbac:read",
                        "iam:read",
                        "storage:read",
                        "network:read",
                        "encryption:read",
                        "logging:read",
                    ],
                    "coverage_percentage": 100.0,
                    "resources": [
                        {
                            "provider": "kubernetes",
                            "scope_id": "eks-prod-01",
                            "resource_type": "k8s_pod",
                            "resource_id": "default/hostnet-agent",
                            "attributes": {
                                "host_network": True,
                                "allow_privilege_escalation": True,
                                "run_as_non_root": False,
                                "capabilities_add": ["CAP_SYS_ADMIN"],
                            },
                        },
                        {
                            "provider": "kubernetes",
                            "scope_id": "eks-prod-01",
                            "resource_type": "k8s_pod",
                            "resource_id": "payments/checkout-api",
                            "attributes": {
                                "host_network": False,
                                "allow_privilege_escalation": False,
                                "run_as_non_root": True,
                                "capabilities_add": [],
                            },
                        },
                    ],
                },
            )
            assert resp.status_code == 201

            # Filter by rule_id and search query q
            filtered = client.get(
                "/api/v1/assessments/runs/run-k8s-filter-01",
                params={"rule_id": "K8S-POD-SECURITY-VIOLATION", "q": "hostnet-agent"},
            )
            assert filtered.status_code == 200
            active = filtered.json()["active_findings"]
            assert len(active) == 1
            assert active[0]["finding"]["resource_id"] == "default/hostnet-agent"

            # Filter by non-matching severity -> empty active_findings
            none_match = client.get(
                "/api/v1/assessments/runs/run-k8s-filter-01",
                params={"severity": "CRITICAL"},
            )
            assert none_match.status_code == 200
            assert none_match.json()["active_findings"] == []
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
