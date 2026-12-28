from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.database import Base, get_db, get_engine
from backend.app.main import app
from backend.app.services.evaluators.base import AssessmentContext, ResourceRecord
from backend.app.services.evaluators.extended_rules import IamTrustPolicyEvaluator


def test_iam_trust_evaluator_detects_unguarded_cross_account() -> None:
    ctx = AssessmentContext(
        run_id="run-trust-01",
        provider="aws",
        scope_id="111122223333",
        granted_permissions={"iam:read"},
    )
    role = ResourceRecord(
        provider="aws",
        scope_id="111122223333",
        resource_type="iam_role",
        resource_id="arn:aws:iam::111122223333:role/ExternalPartnerRole",
        attributes={
            "assume_role_policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
                        "Action": "sts:AssumeRole",
                    }
                ]
            }
        },
    )
    findings = IamTrustPolicyEvaluator().evaluate([role], ctx)
    assert len(findings) == 1
    assert findings[0].rule_id == "IAM-RISKY-TRUST-POLICY"


def test_multi_scope_batch_endpoint(tmp_path: Path) -> None:
    db_file = tmp_path / "batch_test.db"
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
                "/api/v1/assessments/batch",
                json={
                    "batch_id": "batch-q4-2026",
                    "targets": [
                        {
                            "run_id": "run-acct-1",
                            "provider": "aws",
                            "scope_id": "111122223333",
                            "granted_permissions": ["storage:read"],
                            "resources": [
                                {
                                    "provider": "aws",
                                    "scope_id": "111122223333",
                                    "resource_type": "s3_bucket",
                                    "resource_id": "arn:aws:s3:::acct1-public",
                                    "attributes": {"public_access": True, "block_public_access": False},
                                }
                            ],
                        },
                        {
                            "run_id": "run-acct-2",
                            "provider": "aws",
                            "scope_id": "444455556666",
                            "granted_permissions": ["storage:read"],
                            "resources": [],
                        },
                    ],
                },
            )
            assert resp.status_code == 201
            data = resp.json()
            assert data["total_scopes"] == 2
            assert data["completed_scopes"] == 2
            assert data["failed_scopes"] == 0
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
