from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app
from backend.app.services.scheduler.quarterly import QuarterlyScheduleConfig, compute_quarterly_status


def test_quarterly_schedule_and_run_comparison(tmp_path: Path) -> None:
    db_file = tmp_path / "quarterly_compare.db"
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
                    "run_id": "run-q1",
                    "provider": "aws",
                    "scope_id": "111122223333",
                    "granted_permissions": ["storage:read", "network:read", "iam:read", "k8s:pods:read", "encryption:read", "logging:read", "k8s:rbac:read"],
                    "resources": [
                        {
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "resource_type": "s3_bucket",
                            "resource_id": "arn:aws:s3:::old-bucket",
                            "attributes": {"public_access": True, "block_public_access": False},
                        },
                        {
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "resource_type": "s3_bucket",
                            "resource_id": "arn:aws:s3:::stable-bucket",
                            "region": "us-east-1",
                            "attributes": {"versioning": False},
                        },
                    ],
                },
            )
            assert r1.status_code == 201

            r2 = client.post(
                "/api/v1/assessments/runs",
                json={
                    "run_id": "run-q2",
                    "provider": "aws",
                    "scope_id": "111122223333",
                    "granted_permissions": ["storage:read", "network:read", "iam:read", "k8s:pods:read", "encryption:read", "logging:read", "k8s:rbac:read"],
                    "resources": [
                        {
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "resource_type": "s3_bucket",
                            "resource_id": "arn:aws:s3:::new-bucket",
                            "attributes": {"public_access": True, "block_public_access": False},
                        },
                        {
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "resource_type": "s3_bucket",
                            "resource_id": "arn:aws:s3:::stable-bucket",
                            "region": "us-east-2",
                            "attributes": {"versioning": True},
                        },
                    ],
                },
            )
            assert r2.status_code == 201

            cmp_resp = client.get(
                "/api/v1/assessments/runs/compare",
                params={"baseline_run_id": "run-q1", "target_run_id": "run-q2"},
            )
            assert cmp_resp.status_code == 200
            cmp_data = cmp_resp.json()
            assert len(cmp_data["newly_introduced"]) == 1
            assert len(cmp_data["resolved_since_baseline"]) == 1
            assert cmp_data["asset_change_counts"] == {"ADDED": 1, "REMOVED": 1, "CHANGED": 1}
            asset_changes = {change["resource_id"]: change for change in cmp_data["asset_changes"]}
            assert asset_changes["arn:aws:s3:::new-bucket"]["change_type"] == "ADDED"
            assert asset_changes["arn:aws:s3:::old-bucket"]["change_type"] == "REMOVED"
            stable_change = asset_changes["arn:aws:s3:::stable-bucket"]
            assert stable_change["change_type"] == "CHANGED"
            assert set(stable_change["changed_fields"]) == {"region", "attributes.versioning"}

            inventory_resp = client.get(
                "/api/v1/assessments/runs/run-q2/assets",
                params={"limit": 1, "offset": 0},
            )
            assert inventory_resp.status_code == 200
            inventory = inventory_resp.json()
            assert inventory["total_assets"] == 2
            assert len(inventory["assets"]) == 1
            assert inventory["assets"][0]["resource_id"] == "arn:aws:s3:::new-bucket"
            assert inventory["assets"][0]["active_finding_count"] > 0
            assert "attributes" not in inventory["assets"][0]

            next_page = client.get(
                "/api/v1/assessments/runs/run-q2/assets",
                params={"limit": 1, "offset": 1},
            )
            assert next_page.status_code == 200
            assert next_page.json()["assets"][0]["resource_id"] == "arn:aws:s3:::stable-bucket"

            sched_resp = client.get(
                "/api/v1/assessments/schedules/quarterly",
                params={"provider": "aws", "scope_id": "111122223333"},
            )
            assert sched_resp.status_code == 200
            assert sched_resp.json()["last_run_id"] == "run-q2"
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_compute_quarterly_status_logic() -> None:
    cfg = QuarterlyScheduleConfig(provider="aws", scope_id="111122223333", grace_days=7)
    due_status = compute_quarterly_status(
        cfg,
        last_run_id=None,
        last_completed_at=None,
        now=datetime(2026, 4, 15, tzinfo=UTC),
    )
    assert due_status.is_due is True
    assert due_status.current_quarter == "Q2 2026"

