from __future__ import annotations

from backend.app.models.finding import AssessmentStatus
from backend.app.services.evaluators.base import AssessmentContext, ResourceRecord
from backend.app.services.evaluators.extended_rules import (
    AuditLoggingEvaluator,
    EncryptionAtRestEvaluator,
    KubernetesRbacEvaluator,
)


def test_extended_evaluators_encryption_logging_and_rbac() -> None:
    ctx = AssessmentContext(
        run_id="run-ext-01",
        provider="aws",
        scope_id="111122223333",
        granted_permissions={"encryption:read", "logging:read", "k8s:rbac:read"},
    )

    resources = [
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="ebs_volume",
            resource_id="vol-0123456789abcdef0",
            attributes={"encrypted": False},
        ),
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="audit_trail",
            resource_id="arn:aws:cloudtrail:us-east-1:111122223333:trail/main-trail",
            attributes={"is_logging": False, "log_file_validation": False},
        ),
        ResourceRecord(
            provider="kubernetes",
            scope_id="prod-eks",
            resource_type="k8s_role_binding",
            resource_id="clusterrolebinding/ops-cluster-admin",
            attributes={"role_name": "cluster-admin", "subjects": ["User:ops-admin"], "verbs": ["*"]},
        ),
    ]

    enc_findings = EncryptionAtRestEvaluator().evaluate(resources, ctx)
    log_findings = AuditLoggingEvaluator().evaluate(resources, ctx)
    rbac_findings = KubernetesRbacEvaluator().evaluate(resources, ctx)

    assert len(enc_findings) == 1
    assert enc_findings[0].status == AssessmentStatus.FAIL
    assert len(log_findings) == 1
    assert log_findings[0].status == AssessmentStatus.FAIL
    assert len(rbac_findings) == 1
    assert rbac_findings[0].status == AssessmentStatus.FAIL
