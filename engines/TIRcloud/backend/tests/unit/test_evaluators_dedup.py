from __future__ import annotations

from datetime import UTC, datetime, timedelta

from backend.app.models.finding import AssessmentStatus
from backend.app.services.evaluators.base import (
    ApprovedException,
    AssessmentContext,
    ResourceRecord,
    compute_finding_fingerprint,
)
from backend.app.services.evaluators.deduplicator import (
    deduplicate_and_track,
)
from backend.app.services.evaluators.rules import (
    OpenNetworkIngressEvaluator,
    PrivilegedWorkloadEvaluator,
    PublicStorageExposureEvaluator,
    WildcardPrivilegeEvaluator,
)


def test_evaluators_detect_issues_and_handle_missing_permissions() -> None:
    ctx = AssessmentContext(
        run_id="run-001",
        provider="aws",
        scope_id="111122223333",
        granted_permissions={"iam:read", "storage:read"},  # network:read intentionally omitted
    )

    resources = [
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="iam_role",
            resource_id="arn:aws:iam::111122223333:role/AdminWildcard",
            attributes={"allowed_actions": ["*"], "allowed_resources": ["*"]},
        ),
        ResourceRecord(
            provider="aws",
            scope_id="111122223333",
            resource_type="s3_bucket",
            resource_id="arn:aws:s3:::public-logs-demo",
            attributes={"public_access": True, "block_public_access": False},
        ),
    ]

    iam_findings = WildcardPrivilegeEvaluator().evaluate(resources, ctx)
    storage_findings = PublicStorageExposureEvaluator().evaluate(resources, ctx)
    net_findings = OpenNetworkIngressEvaluator().evaluate(resources, ctx)

    assert len(iam_findings) == 1
    assert iam_findings[0].status == AssessmentStatus.FAIL

    assert len(storage_findings) == 1
    assert storage_findings[0].status == AssessmentStatus.FAIL

    assert len(net_findings) == 1
    assert net_findings[0].status == AssessmentStatus.NOT_ASSESSED


def test_k8s_privileged_workload_evaluator() -> None:
    ctx = AssessmentContext(
        run_id="run-k8s-1",
        provider="kubernetes",
        scope_id="prod-eks",
        granted_permissions={"k8s:pods:read"},
    )
    pods = [
        ResourceRecord(
            provider="kubernetes",
            scope_id="prod-eks",
            resource_type="k8s_pod",
            resource_id="default/debug-pod",
            attributes={"privileged": True, "uses_host_path": False},
        )
    ]
    findings = PrivilegedWorkloadEvaluator().evaluate(pods, ctx)
    assert len(findings) == 1
    assert findings[0].status == AssessmentStatus.FAIL


def test_deduplication_tracks_new_recurring_resolved_and_exceptions() -> None:
    now = datetime.now(UTC)
    ctx = AssessmentContext(
        run_id="run-002",
        provider="aws",
        scope_id="111122223333",
        assessed_at=now,
        granted_permissions={"storage:read"},
    )
    bucket_a = ResourceRecord(
        provider="aws",
        scope_id="111122223333",
        resource_type="s3_bucket",
        resource_id="arn:aws:s3:::bucket-a",
        attributes={"public_access": True, "block_public_access": False},
    )
    bucket_b = ResourceRecord(
        provider="aws",
        scope_id="111122223333",
        resource_type="s3_bucket",
        resource_id="arn:aws:s3:::bucket-b",
        attributes={"public_access": True, "block_public_access": False},
    )

    evaluator = PublicStorageExposureEvaluator()
    run1_findings = evaluator.evaluate([bucket_a, bucket_b], ctx)
    summary1 = deduplicate_and_track(run1_findings, now=now)
    assert summary1.counts["new"] == 2

    prior_map = {item.fingerprint: item for item in summary1.active_findings}
    fp_b = compute_finding_fingerprint(
        provider="aws",
        scope_id="111122223333",
        resource_id="arn:aws:s3:::bucket-b",
        rule_id=evaluator.rule_id,
        context_key="public_exposure",
    )
    exc = ApprovedException(
        exception_id="exc-01",
        fingerprint=fp_b,
        reason="Approved static website asset bucket",
        approved_by="security-lead",
        expires_at=now + timedelta(days=30),
    )

    # Run 2: bucket_a remediated (disappeared), bucket_b suppressed by exception, duplicate passed
    run2_findings = evaluator.evaluate([bucket_b], ctx) + evaluator.evaluate([bucket_b], ctx)
    summary2 = deduplicate_and_track(
        run2_findings,
        previous_tracked=prior_map,
        exceptions=[exc],
        now=now + timedelta(days=7),
    )

    assert summary2.counts["resolved"] == 1
    assert summary2.counts["suppressed"] == 1
    assert len(summary2.suppressed_findings) == 1
