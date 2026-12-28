from __future__ import annotations

import uuid
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.services.evaluators.base import ResourceRecord


class ScopeAssessmentTarget(BaseModel):
    run_id: str | None = None
    provider: str
    scope_id: str
    granted_permissions: list[str] = Field(default_factory=list)
    coverage_percentage: float = 100.0
    resources: list[ResourceRecord] = Field(default_factory=list)


class ScopeBatchResult(BaseModel):
    provider: str
    scope_id: str
    run_id: str
    status: str
    active_findings_count: int
    lifecycle_counts: dict[str, int] = Field(default_factory=dict)
    error: str | None = None


class BatchRunSummary(BaseModel):
    batch_id: str
    total_scopes: int
    completed_scopes: int
    failed_scopes: int
    total_active_findings: int
    results: list[ScopeBatchResult] = Field(default_factory=list)


def execute_batch_assessments(
    targets: list[ScopeAssessmentTarget],
    db: Session,
    batch_id: str | None = None,
) -> BatchRunSummary:
    from backend.app.api.routes.assessments import _persist_evaluation

    resolved_batch_id = batch_id or f"batch-{uuid.uuid4().hex[:10]}"
    results: list[ScopeBatchResult] = []
    completed = 0
    failed = 0
    total_active = 0

    for target in targets:
        run_id = target.run_id or f"run-{uuid.uuid4().hex[:12]}"
        try:
            resp = _persist_evaluation(
                db=db,
                run_id=run_id,
                provider=target.provider.lower(),
                scope_id=target.scope_id,
                granted_permissions=set(target.granted_permissions),
                coverage_percentage=target.coverage_percentage,
                resources=target.resources,
            )
            completed += 1
            active_cnt = len(resp.active_findings)
            total_active += active_cnt
            results.append(
                ScopeBatchResult(
                    provider=target.provider.lower(),
                    scope_id=target.scope_id,
                    run_id=resp.run_id,
                    status="COMPLETED",
                    active_findings_count=active_cnt,
                    lifecycle_counts=resp.lifecycle_counts,
                )
            )
        except Exception as exc:  # noqa: BLE001
            failed += 1
            results.append(
                ScopeBatchResult(
                    provider=target.provider.lower(),
                    scope_id=target.scope_id,
                    run_id=run_id,
                    status="FAILED",
                    active_findings_count=0,
                    error=str(exc),
                )
            )

    return BatchRunSummary(
        batch_id=resolved_batch_id,
        total_scopes=len(targets),
        completed_scopes=completed,
        failed_scopes=failed,
        total_active_findings=total_active,
        results=results,
    )
