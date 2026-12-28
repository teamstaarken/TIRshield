from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app


def test_azure_and_gcp_policy_evaluators(tmp_path: Path) -> None:
    db_file = tmp_path / "az_gcp_policy.db"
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
            az_resp = client.post(
                "/api/v1/assessments/runs",
                json={
                    "run_id": "run-az-policy-01",
                    "provider": "azure",
                    "scope_id": "sub-prod-001",
                    "granted_permissions": ["storage:read"],
                    "resources": [
                        {
                            "provider": "azure",
                            "scope_id": "sub-prod-001",
                            "resource_type": "azure_key_vault",
                            "resource_id": "/subscriptions/sub-prod-001/resourceGroups/rg-sec/providers/Microsoft.KeyVault/vaults/kv-prod",
                            "attributes": {
                                "soft_delete_enabled": True,
                                "purge_protection_enabled": False,
                            },
                        },
                        {
                            "provider": "azure",
                            "scope_id": "sub-prod-001",
                            "resource_type": "azure_defender_plan",
                            "resource_id": "/subscriptions/sub-prod-001/providers/Microsoft.Security/pricings/KeyVaults",
                            "attributes": {
                                "plan_name": "KeyVaults",
                                "pricing_tier": "Free",
                            },
                        },
                    ],
                },
            )
            assert az_resp.status_code == 201
            az_rules = [item["finding"]["rule_id"] for item in az_resp.json()["active_findings"]]
            assert az_rules.count("AZURE-KEYVAULT-DEFENDER-POSTURE") == 2

            gcp_resp = client.post(
                "/api/v1/assessments/runs",
                json={
                    "run_id": "run-gcp-policy-01",
                    "provider": "gcp",
                    "scope_id": "proj-prod-001",
                    "granted_permissions": ["iam:read"],
                    "resources": [
                        {
                            "provider": "gcp",
                            "scope_id": "proj-prod-001",
                            "resource_type": "gcp_service_account_key",
                            "resource_id": "projects/proj-prod-001/serviceAccounts/ci@proj-prod-001.iam.gserviceaccount.com/keys/k123",
                            "attributes": {
                                "key_type": "USER_MANAGED",
                                "age_days": 145,
                            },
                        },
                        {
                            "provider": "gcp",
                            "scope_id": "proj-prod-001",
                            "resource_type": "gcp_audit_config",
                            "resource_id": "projects/proj-prod-001/auditConfigs/allServices",
                            "attributes": {
                                "data_read_enabled": True,
                                "data_write_enabled": False,
                            },
                        },
                    ],
                },
            )
            assert gcp_resp.status_code == 201
            gcp_rules = [item["finding"]["rule_id"] for item in gcp_resp.json()["active_findings"]]
            assert gcp_rules.count("GCP-IAM-KEY-ROTATION-AUDIT") == 2
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
