from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy.orm import sessionmaker

from backend.app import cli
from backend.app.core.database import Base, get_engine
from backend.app.models.finding import AssessmentStatus
from backend.app.services.evaluators.base import AssessmentContext, ResourceRecord
from backend.app.services.evaluators.extended_rules import (
    KubernetesRbacEvaluator,
    KubernetesSecretExposureEvaluator,
)


def test_k8s_rbac_secret_read_and_pod_secret_exposure() -> None:
    ctx = AssessmentContext(
        run_id="run-k8s-sec-01",
        provider="kubernetes",
        scope_id="prod-cluster",
        granted_permissions={"k8s:rbac:read", "k8s:pods:read"},
    )
    resources = [
        ResourceRecord(
            provider="kubernetes",
            scope_id="prod-cluster",
            resource_type="k8s_cluster_role",
            resource_id="clusterrole/secret-reader",
            attributes={
                "role_name": "secret-reader",
                "verbs": ["get", "list"],
                "resources": ["secrets"],
            },
        ),
        ResourceRecord(
            provider="kubernetes",
            scope_id="prod-cluster",
            resource_type="k8s_pod",
            resource_id="payments/billing-worker",
            attributes={
                "secret_env_refs": ["DB_PASSWORD_SECRET"],
                "automount_service_account_token": True,
            },
        ),
    ]

    rbac_findings = KubernetesRbacEvaluator().evaluate(resources, ctx)
    sec_findings = KubernetesSecretExposureEvaluator().evaluate(resources, ctx)

    assert len(rbac_findings) == 1
    assert rbac_findings[0].status == AssessmentStatus.FAIL
    assert len(sec_findings) == 1
    assert sec_findings[0].rule_id == "K8S-SECRET-EXPOSURE"


def test_cli_export_openapi_and_batch_run(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "batch_cli.db"
    test_engine = get_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=test_engine)
    TestSession = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    monkeypatch.setattr(cli, "SessionLocal", TestSession)
    monkeypatch.setattr(cli, "init_db", lambda: Base.metadata.create_all(bind=test_engine))

    contracts_dir = tmp_path / "contracts"
    assert cli.main(["export-openapi", "--out-dir", str(contracts_dir)]) == 0
    assert (contracts_dir / "openapi.json").exists()
    assert (contracts_dir / "schemas" / "AssessmentRunRequest.schema.json").exists()

    manifest = tmp_path / "multi_scope.json"
    manifest.write_text(
        json.dumps(
            {
                "batch_id": "batch-cli-01",
                "targets": [
                    {
                        "run_id": "run-batch-aws-1",
                        "provider": "aws",
                        "scope_id": "111122223333",
                        "granted_permissions": ["storage:read"],
                        "resources": [],
                    },
                    {
                        "run_id": "run-batch-k8s-1",
                        "provider": "kubernetes",
                        "scope_id": "eks-prod",
                        "granted_permissions": ["k8s:pods:read"],
                        "resources": [],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "exports"
    rc = cli.main(
        [
            "batch-run",
            "--manifest",
            str(manifest),
            "--export-format",
            "json",
            "--out-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    assert (out_dir / "run-batch-aws-1.json").exists()
    assert (out_dir / "run-batch-k8s-1.json").exists()

    test_engine.dispose()
