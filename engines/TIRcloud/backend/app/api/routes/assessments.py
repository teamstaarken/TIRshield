from __future__ import annotations

import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.scope import (
    get_allowed_scopes,
    is_restricted_environment,
    validate_assessment_scope,
    validate_live_profile,
)
from backend.app.core.security import (
    AuthenticatedPrincipal,
    UserRole,
    audit_logger,
    require_roles,
)
from backend.app.models.db_models import (
    AssessmentRunRecord,
    ControlResultRecord,
    EngagementRecord,
    EngagementRunLinkRecord,
    ExceptionRecord,
    FindingRecord,
    ResourceSnapshotRecord,
)
from backend.app.models.finding import AssessmentStatus, Finding, Severity
from backend.app.services.auth.models import (
    AuthProfile,
    CloudAuthError,
    PreflightReport,
    ProviderType,
)
from backend.app.services.auth.preflight import get_authenticator
from backend.app.services.batch_runner import (
    BatchRunSummary,
    ScopeAssessmentTarget,
    execute_batch_assessments,
)
from backend.app.services.compliance.mapper import (
    ComplianceMapper,
    ControlComplianceResult,
)
from backend.app.services.discovery.collector import (
    DiscoveryResult,
    extract_granted_permissions,
    get_collector,
)
from backend.app.services.evaluators.azure_gcp_rules import (
    AzureKeyVaultAndDefenderEvaluator,
    GcpServiceAccountKeyAndAuditEvaluator,
)
from backend.app.services.evaluators.base import (
    ApprovedException,
    AssessmentContext,
    BaseEvaluator,
    ResourceRecord,
)
from backend.app.services.evaluators.cloud_posture_rules import (
    ComputeDatabaseExposureEvaluator,
    KubernetesPodSecurityEvaluator,
    StorageGovernanceEvaluator,
)
from backend.app.services.evaluators.deduplicator import (
    DeduplicationSummary,
    LifecycleState,
    TrackedFinding,
    deduplicate_and_track,
)
from backend.app.services.evaluators.extended_rules import (
    AuditLoggingEvaluator,
    EncryptionAtRestEvaluator,
    IamTrustPolicyEvaluator,
    KubernetesRbacEvaluator,
    KubernetesSecretExposureEvaluator,
)
from backend.app.services.evaluators.rules import (
    OpenNetworkIngressEvaluator,
    PrivilegedWorkloadEvaluator,
    PublicStorageExposureEvaluator,
    WildcardPrivilegeEvaluator,
)
from backend.app.services.reporting.exporter import (
    build_report_payload,
    export_report_csv,
    export_report_excel,
    export_report_json,
    sanitize_evidence,
)
from backend.app.services.reporting.pdf_exporter import export_report_pdf
from backend.app.services.scheduler.quarterly import (
    AssetSnapshot,
    HistoricalComparisonReport,
    QuarterlyScheduleConfig,
    QuarterlyScheduleStatus,
    compare_assessment_runs,
    compute_quarterly_status,
)
from backend.app.workers.job_runner import AssessmentJob, job_runner

router = APIRouter(prefix="/api/v1/assessments", tags=["assessments"])


def _filter_to_allowed_scopes(stmt: Any, model: Any, allowed_scopes: set[tuple[str, str]] | None) -> Any:
    if allowed_scopes is None:
        return stmt
    scope_conditions = [
        and_(model.provider == provider, model.scope_id == scope_id)
        for provider, scope_id in allowed_scopes
    ]
    return stmt.where(or_(*scope_conditions))


def _validate_record_scope(
    record: AssessmentRunRecord | ExceptionRecord | EngagementRecord | AssessmentJob,
) -> None:
    allowed_scopes = get_allowed_scopes()
    if allowed_scopes is not None and (record.provider.lower(), record.scope_id) not in allowed_scopes:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment record not found.",
        )


def _validate_resources_scope(
    provider: str,
    scope_id: str,
    resources: list[ResourceRecord],
) -> None:
    if any(
        resource.provider != provider or resource.scope_id != scope_id
        for resource in resources
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Every resource must belong to the authorized assessment provider and scope.",
        )

DEFAULT_EVALUATORS: list[BaseEvaluator] = [
    AzureKeyVaultAndDefenderEvaluator(),
    GcpServiceAccountKeyAndAuditEvaluator(),
    KubernetesPodSecurityEvaluator(),
    StorageGovernanceEvaluator(),
    ComputeDatabaseExposureEvaluator(),
    KubernetesSecretExposureEvaluator(),
    IamTrustPolicyEvaluator(),
    EncryptionAtRestEvaluator(),
    AuditLoggingEvaluator(),
    KubernetesRbacEvaluator(),
    WildcardPrivilegeEvaluator(),
    PublicStorageExposureEvaluator(),
    OpenNetworkIngressEvaluator(),
    PrivilegedWorkloadEvaluator(),
]


class BatchAssessmentRequest(BaseModel):
    batch_id: str | None = None
    targets: list[ScopeAssessmentTarget] = Field(default_factory=list)


class AssessmentRunRequest(BaseModel):
    run_id: str | None = None
    provider: str
    scope_id: str
    granted_permissions: list[str] = Field(default_factory=list)
    coverage_percentage: float = 100.0
    resources: list[ResourceRecord] = Field(default_factory=list)


class OrchestrateRequest(BaseModel):
    run_id: str | None = None
    engagement_id: str | None = None
    profile: AuthProfile


class EngagementCreateRequest(BaseModel):
    engagement_id: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    client_name: str = Field(min_length=1, max_length=128)
    provider: ProviderType
    scope_id: str = Field(min_length=1, max_length=128)
    authorized_regions: list[str] = Field(min_length=1)
    included_resource_types: list[str] = Field(min_length=1)
    excluded_resource_types: list[str] = Field(default_factory=list)
    assessment_mode: Literal["PASSIVE"] = "PASSIVE"
    test_window_start: datetime
    test_window_end: datetime
    authorization_reference: str = Field(min_length=1, max_length=256)
    authorization_valid_until: datetime
    authorized_by: str = Field(min_length=1, max_length=128)
    assessor: str = Field(min_length=1, max_length=128)
    emergency_contact: str = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def validate_engagement_scope(self) -> EngagementCreateRequest:
        timestamps = (
            self.test_window_start,
            self.test_window_end,
            self.authorization_valid_until,
        )
        if any(value.tzinfo is None for value in timestamps):
            raise ValueError("Engagement dates must include a timezone.")
        if self.test_window_start >= self.test_window_end:
            raise ValueError("The test window start must be before its end.")
        if self.authorization_valid_until < self.test_window_end:
            raise ValueError("Authorization must remain valid through the test window.")

        regions = [region.strip().lower() for region in self.authorized_regions]
        included = [resource.strip().lower() for resource in self.included_resource_types]
        excluded = [resource.strip().lower() for resource in self.excluded_resource_types]
        if any(not region or region == "*" for region in regions):
            raise ValueError("List explicit authorized regions; wildcard regions are not allowed.")
        if any(not resource or resource == "*" for resource in included + excluded):
            raise ValueError("List explicit resource types; wildcard resource types are not allowed.")
        if set(included) & set(excluded):
            raise ValueError("A resource type cannot be both included and excluded.")
        return self


class EngagementResponse(BaseModel):
    engagement_id: str
    client_name: str
    provider: ProviderType
    scope_id: str
    authorized_regions: list[str]
    included_resource_types: list[str]
    excluded_resource_types: list[str]
    assessment_mode: Literal["PASSIVE"]
    test_window_start: datetime
    test_window_end: datetime
    authorization_reference: str
    authorization_valid_until: datetime
    authorized_by: str
    assessor: str
    emergency_contact: str
    status: Literal["PENDING", "APPROVED", "REVOKED"]
    created_by: str
    created_at: datetime
    approved_by: str | None = None
    approved_at: datetime | None = None
    revoked_by: str | None = None
    revoked_at: datetime | None = None


class ExceptionCreateRequest(BaseModel):
    exception_id: str | None = None
    fingerprint: str
    provider: str
    scope_id: str
    reason: str
    approved_by: str
    expires_at: datetime | None = None


class ExceptionResponse(BaseModel):
    exception_id: str
    fingerprint: str
    provider: str
    scope_id: str
    reason: str
    approved_by: str
    expires_at: datetime | None = None


class AssessmentRunResponse(BaseModel):
    run_id: str
    provider: str
    scope_id: str
    status: str
    coverage_percentage: float
    lifecycle_counts: dict[str, int]
    active_findings: list[TrackedFinding]
    resolved_findings: list[TrackedFinding]
    suppressed_findings: list[TrackedFinding]
    compliance_results: list[ControlComplianceResult]
    warnings: list[str] = Field(default_factory=list)


class AssetInventoryItem(BaseModel):
    resource_id: str
    resource_type: str
    region: str | None = None
    last_assessed_at: datetime
    finding_ids: list[str] = Field(default_factory=list)
    active_finding_count: int
    assessment_state: Literal["FINDINGS_REPORTED", "NO_FINDINGS_REPORTED"]


class AssetInventoryResponse(BaseModel):
    run_id: str
    provider: str
    scope_id: str
    total_assets: int
    limit: int
    offset: int
    assets: list[AssetInventoryItem] = Field(default_factory=list)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _required_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _engagement_response(record: EngagementRecord) -> EngagementResponse:
    return EngagementResponse(
        engagement_id=record.engagement_id,
        client_name=record.client_name,
        provider=ProviderType(record.provider),
        scope_id=record.scope_id,
        authorized_regions=list(record.authorized_regions),
        included_resource_types=list(record.included_resource_types),
        excluded_resource_types=list(record.excluded_resource_types),
        assessment_mode="PASSIVE",
        test_window_start=_required_utc(record.test_window_start),
        test_window_end=_required_utc(record.test_window_end),
        authorization_reference=record.authorization_reference,
        authorization_valid_until=_required_utc(record.authorization_valid_until),
        authorized_by=record.authorized_by,
        assessor=record.assessor,
        emergency_contact=record.emergency_contact,
        status=record.status,
        created_by=record.created_by,
        created_at=_required_utc(record.created_at),
        approved_by=record.approved_by,
        approved_at=_ensure_utc(record.approved_at),
        revoked_by=record.revoked_by,
        revoked_at=_ensure_utc(record.revoked_at),
    )


@router.post(
    "/engagements",
    response_model=EngagementResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_engagement(
    payload: EngagementCreateRequest,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(
        require_roles(UserRole.ADMIN, UserRole.ASSESSOR)
    ),
) -> EngagementResponse:
    provider, scope_id = validate_assessment_scope(payload.provider.value, payload.scope_id)
    if db.get(EngagementRecord, payload.engagement_id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Engagement '{payload.engagement_id}' already exists.",
        )

    record = EngagementRecord(
        engagement_id=payload.engagement_id,
        client_name=payload.client_name.strip(),
        provider=provider,
        scope_id=scope_id,
        authorized_regions=sorted({region.strip().lower() for region in payload.authorized_regions}),
        included_resource_types=sorted(
            {resource.strip().lower() for resource in payload.included_resource_types}
        ),
        excluded_resource_types=sorted(
            {resource.strip().lower() for resource in payload.excluded_resource_types}
        ),
        assessment_mode=payload.assessment_mode,
        test_window_start=_required_utc(payload.test_window_start),
        test_window_end=_required_utc(payload.test_window_end),
        authorization_reference=payload.authorization_reference.strip(),
        authorization_valid_until=_required_utc(payload.authorization_valid_until),
        authorized_by=payload.authorized_by.strip(),
        assessor=payload.assessor.strip(),
        emergency_contact=payload.emergency_contact.strip(),
        status="PENDING",
        created_by=principal.subject,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    audit_logger.info(
        "ENGAGEMENT_CREATED id=%s provider=%s scope=%s actor=%s",
        record.engagement_id,
        provider,
        scope_id,
        principal.subject,
    )
    return _engagement_response(record)


@router.get("/engagements/{engagement_id}", response_model=EngagementResponse)
def get_engagement(
    engagement_id: str,
    db: Session = Depends(get_db),
) -> EngagementResponse:
    get_allowed_scopes()
    record = db.get(EngagementRecord, engagement_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        )
    _validate_record_scope(record)
    return _engagement_response(record)


@router.post(
    "/engagements/{engagement_id}/approve",
    response_model=EngagementResponse,
)
def approve_engagement(
    engagement_id: str,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> EngagementResponse:
    record = db.get(EngagementRecord, engagement_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        )
    _validate_record_scope(record)
    if record.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Only pending engagements can be approved.",
        )
    now = datetime.now(UTC)
    if _required_utc(record.authorization_valid_until) <= now:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The client authorization has expired.",
        )
    if _required_utc(record.test_window_end) <= now:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The authorized test window has ended.",
        )

    record.status = "APPROVED"
    record.approved_by = principal.subject
    record.approved_at = now
    db.commit()
    db.refresh(record)
    audit_logger.info(
        "ENGAGEMENT_APPROVED id=%s provider=%s scope=%s actor=%s",
        record.engagement_id,
        record.provider,
        record.scope_id,
        principal.subject,
    )
    return _engagement_response(record)


@router.post(
    "/engagements/{engagement_id}/revoke",
    response_model=EngagementResponse,
)
def revoke_engagement(
    engagement_id: str,
    db: Session = Depends(get_db),
    principal: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> EngagementResponse:
    record = db.get(EngagementRecord, engagement_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        )
    _validate_record_scope(record)
    if record.status == "REVOKED":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Engagement authorization is already revoked.",
        )

    record.status = "REVOKED"
    record.revoked_by = principal.subject
    record.revoked_at = datetime.now(UTC)
    db.commit()
    db.refresh(record)
    audit_logger.info(
        "ENGAGEMENT_REVOKED id=%s provider=%s scope=%s actor=%s",
        record.engagement_id,
        record.provider,
        record.scope_id,
        principal.subject,
    )
    return _engagement_response(record)


def _load_prior_tracked(
    db: Session,
    provider: str,
    scope_id: str,
) -> dict[str, TrackedFinding]:
    latest_run = db.execute(
        select(AssessmentRunRecord)
        .where(
            AssessmentRunRecord.provider == provider,
            AssessmentRunRecord.scope_id == scope_id,
        )
        .order_by(AssessmentRunRecord.completed_at.desc())
        .limit(1)
    ).scalar_one_or_none()

    if latest_run is None:
        return {}

    prior_map: dict[str, TrackedFinding] = {}
    for row in latest_run.findings:
        fnd = Finding(
            finding_id=row.finding_id,
            rule_id=row.rule_id,
            rule_version=row.rule_version,
            provider=row.provider,
            scope_id=row.scope_id,
            resource_id=row.resource_id,
            title=row.title,
            status=AssessmentStatus(row.status),
            severity=Severity(row.severity),
            confidence=row.confidence,
            evidence=row.evidence,
            remediation=row.remediation,
        )
        prior_map[row.fingerprint] = TrackedFinding(
            finding=fnd,
            fingerprint=row.fingerprint,
            lifecycle_state=LifecycleState(row.lifecycle_state),
            first_seen_at=_ensure_utc(row.first_seen_at) or datetime.now(UTC),
            last_seen_at=_ensure_utc(row.last_seen_at) or datetime.now(UTC),
            occurrences=row.occurrences,
            exception_id=row.exception_id,
        )
    return prior_map


def _persist_evaluation(
    db: Session,
    run_id: str,
    provider: str,
    scope_id: str,
    granted_permissions: set[str],
    coverage_percentage: float,
    resources: list[ResourceRecord],
    warnings: list[str] | None = None,
    engagement_id: str | None = None,
) -> AssessmentRunResponse:
    provider, scope_id = validate_assessment_scope(provider, scope_id)
    _validate_resources_scope(provider, scope_id, resources)
    now = datetime.now(UTC)
    exc_rows = db.execute(
        select(ExceptionRecord).where(
            ExceptionRecord.provider == provider,
            ExceptionRecord.scope_id == scope_id,
        )
    ).scalars().all()
    exceptions = [
        ApprovedException(
            exception_id=row.exception_id,
            fingerprint=row.fingerprint,
            reason=row.reason,
            approved_by=row.approved_by,
            expires_at=_ensure_utc(row.expires_at),
        )
        for row in exc_rows
    ]

    prior_tracked = _load_prior_tracked(db, provider=provider, scope_id=scope_id)

    ctx = AssessmentContext(
        run_id=run_id,
        provider=provider,
        scope_id=scope_id,
        assessed_at=now,
        granted_permissions=granted_permissions,
        exceptions=exceptions,
    )

    raw_findings: list[Finding] = []
    evaluated_rule_ids: list[str] = []
    for evaluator in DEFAULT_EVALUATORS:
        evaluated_rule_ids.append(evaluator.rule_id)
        raw_findings.extend(evaluator.evaluate(resources, ctx))

    dedup_summary = deduplicate_and_track(
        current_findings=raw_findings,
        previous_tracked=prior_tracked,
        exceptions=exceptions,
        now=now,
    )

    active_raw_findings = [item.finding for item in dedup_summary.active_findings]
    compliance_results = ComplianceMapper().evaluate_controls(
        findings=active_raw_findings,
        evaluated_rule_ids=set(evaluated_rule_ids),
    )

    run_record = AssessmentRunRecord(
        run_id=run_id,
        provider=provider,
        scope_id=scope_id,
        status="COMPLETED",
        coverage_percentage=coverage_percentage,
        evaluated_rules=evaluated_rule_ids,
        started_at=now,
        completed_at=now,
    )
    db.add(run_record)

    for res in resources:
        db.add(
            ResourceSnapshotRecord(
                run_id=run_id,
                provider=provider,
                scope_id=scope_id,
                resource_type=res.resource_type,
                resource_id=res.resource_id,
                region=res.region,
                attributes=sanitize_evidence(res.attributes),
                captured_at=now,
            )
        )

    all_tracked = (
        dedup_summary.active_findings
        + dedup_summary.resolved_findings
        + dedup_summary.suppressed_findings
    )
    for item in all_tracked:
        f = item.finding
        db.add(
            FindingRecord(
                run_id=run_id,
                finding_id=f.finding_id,
                fingerprint=item.fingerprint,
                lifecycle_state=item.lifecycle_state.value,
                rule_id=f.rule_id,
                rule_version=f.rule_version,
                provider=f.provider,
                scope_id=f.scope_id,
                resource_id=f.resource_id,
                title=f.title,
                status=f.status.value,
                severity=f.severity.value,
                confidence=f.confidence,
                evidence=sanitize_evidence(f.evidence),
                remediation=f.remediation,
                exception_id=item.exception_id,
                first_seen_at=item.first_seen_at,
                last_seen_at=item.last_seen_at,
                occurrences=item.occurrences,
            )
        )

    for ctrl in compliance_results:
        db.add(
            ControlResultRecord(
                run_id=run_id,
                framework=ctrl.framework,
                framework_version=ctrl.framework_version,
                control_id=ctrl.control_id,
                control_title=ctrl.control_title,
                status=ctrl.status.value,
                mapped_rules=ctrl.mapped_rules,
                finding_ids=ctrl.finding_ids,
            )
        )

    if engagement_id is not None:
        db.add(
            EngagementRunLinkRecord(
                run_id=run_id,
                engagement_id=engagement_id,
                linked_at=now,
            )
        )

    db.commit()

    return AssessmentRunResponse(
        run_id=run_id,
        provider=provider,
        scope_id=scope_id,
        status="COMPLETED",
        coverage_percentage=coverage_percentage,
        lifecycle_counts=dedup_summary.counts,
        active_findings=dedup_summary.active_findings,
        resolved_findings=dedup_summary.resolved_findings,
        suppressed_findings=dedup_summary.suppressed_findings,
        compliance_results=compliance_results,
        warnings=list(warnings or []),
    )


def _validate_engagement_authorization(
    db: Session,
    engagement_id: str | None,
    profile: AuthProfile,
) -> EngagementRecord | None:
    if engagement_id is None:
        if is_restricted_environment():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="A pre-approved engagement ID is required for live assessment.",
            )
        return None

    record = db.get(EngagementRecord, engagement_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Engagement '{engagement_id}' not found.",
        )
    _validate_record_scope(record)
    if record.status != "APPROVED" or record.assessment_mode != "PASSIVE":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The engagement is not approved for passive assessment.",
        )
    if record.provider != profile.provider.value or record.scope_id != profile.scope_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The engagement does not authorize this provider scope.",
        )

    now = datetime.now(UTC)
    if _required_utc(record.authorization_valid_until) <= now:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Client authorization has expired.",
        )
    if not (_required_utc(record.test_window_start) <= now <= _required_utc(record.test_window_end)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The current time is outside the authorized assessment window.",
        )

    requested_region = None
    if profile.provider == ProviderType.AWS:
        requested_region = profile.aws_region
    elif profile.provider == ProviderType.AZURE:
        requested_region = profile.azure_region
    if (
        requested_region
        and requested_region.strip().lower() not in set(record.authorized_regions)
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The profile region is outside the authorized engagement regions.",
        )
    return record


def _validate_engagement_resources(
    engagement: EngagementRecord,
    resources: list[ResourceRecord],
) -> None:
    included = set(engagement.included_resource_types)
    excluded = set(engagement.excluded_resource_types)
    regions = set(engagement.authorized_regions)
    for resource in resources:
        resource_type = resource.resource_type.strip().lower()
        if resource_type not in included or resource_type in excluded:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The collector returned a resource type outside the engagement scope.",
            )
        region = (resource.region or "global").strip().lower()
        if region not in regions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The collector returned a resource outside the engagement regions.",
            )


def run_live_orchestration(
    profile: AuthProfile,
    db: Session,
    run_id: str | None = None,
    engagement_id: str | None = None,
    authenticator: Any | None = None,
    collector: Any | None = None,
) -> AssessmentRunResponse:
    validate_live_profile(profile)
    engagement = _validate_engagement_authorization(db, engagement_id, profile)
    resolved_run_id = run_id or f"run-{uuid.uuid4().hex[:12]}"
    if db.get(AssessmentRunRecord, resolved_run_id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Assessment run '{resolved_run_id}' already exists.",
        )

    auth = authenticator or get_authenticator(profile)
    try:
        session_or_client = auth.authenticate()
        preflight: PreflightReport = auth.run_preflight()
    except CloudAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    if not preflight.authenticated:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Cloud preflight did not confirm authentication.",
        )
    if not preflight.read_only_enforced:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cloud preflight did not confirm read-only assessment mode.",
        )
    if preflight.provider != profile.provider or preflight.scope_id != profile.scope_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cloud preflight identity does not match the authorized assessment scope.",
        )
    if (
        profile.provider == ProviderType.AWS
        and preflight.identity_summary.get("account") != profile.scope_id
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="AWS authenticated account does not match the authorized assessment scope.",
        )

    res_collector = collector or get_collector(profile)
    discovery: DiscoveryResult = res_collector.collect(session_or_client, preflight)
    provider = profile.provider.value
    scope_id = profile.scope_id
    if discovery.provider.strip().lower() != provider or discovery.scope_id != scope_id:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Cloud collector returned data for a different provider scope.",
        )
    _validate_resources_scope(provider, scope_id, discovery.resources)
    if engagement is not None:
        _validate_engagement_resources(engagement, discovery.resources)
    granted = set(discovery.granted_permissions) or extract_granted_permissions(preflight)
    if engagement is not None:
        audit_logger.info(
            "AUTHORIZED_PASSIVE_ASSESSMENT engagement=%s run=%s provider=%s scope=%s",
            engagement.engagement_id,
            resolved_run_id,
            provider,
            scope_id,
        )

    return _persist_evaluation(
        db=db,
        run_id=resolved_run_id,
        provider=provider,
        scope_id=scope_id,
        granted_permissions=granted,
        coverage_percentage=discovery.coverage_percentage,
        resources=discovery.resources,
        warnings=discovery.warnings,
        engagement_id=engagement.engagement_id if engagement else None,
    )


@router.post(
    "/exceptions",
    response_model=ExceptionResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_exception(
    payload: ExceptionCreateRequest,
    db: Session = Depends(get_db),
) -> ExceptionResponse:
    provider, scope_id = validate_assessment_scope(payload.provider, payload.scope_id)
    exc_id = payload.exception_id or f"exc-{uuid.uuid4().hex[:10]}"
    existing = db.get(ExceptionRecord, exc_id)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Exception '{exc_id}' already exists.",
        )

    record = ExceptionRecord(
        exception_id=exc_id,
        fingerprint=payload.fingerprint,
        provider=provider,
        scope_id=scope_id,
        reason=payload.reason,
        approved_by=payload.approved_by,
        expires_at=_ensure_utc(payload.expires_at),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return ExceptionResponse(
        exception_id=record.exception_id,
        fingerprint=record.fingerprint,
        provider=record.provider,
        scope_id=record.scope_id,
        reason=record.reason,
        approved_by=record.approved_by,
        expires_at=_ensure_utc(record.expires_at),
    )




@router.get("/exceptions", response_model=list[ExceptionResponse])
def list_exceptions(
    provider: str | None = Query(default=None),
    scope_id: str | None = Query(default=None),
    fingerprint: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[ExceptionResponse]:
    stmt = select(ExceptionRecord)
    provider_filter = provider.strip().lower() if provider and provider.strip() else None
    scope_filter = scope_id.strip() if scope_id and scope_id.strip() else None
    if provider_filter:
        stmt = stmt.where(ExceptionRecord.provider == provider_filter)
    if scope_filter:
        stmt = stmt.where(ExceptionRecord.scope_id == scope_filter)
    allowed_scopes = get_allowed_scopes()
    if provider_filter and scope_filter:
        validate_assessment_scope(provider_filter, scope_filter)
    stmt = _filter_to_allowed_scopes(stmt, ExceptionRecord, allowed_scopes)
    if fingerprint and fingerprint.strip():
        stmt = stmt.where(ExceptionRecord.fingerprint == fingerprint.strip())

    rows = db.execute(stmt.order_by(ExceptionRecord.created_at.desc())).scalars().all()
    return [
        ExceptionResponse(
            exception_id=row.exception_id,
            fingerprint=row.fingerprint,
            provider=row.provider,
            scope_id=row.scope_id,
            reason=row.reason,
            approved_by=row.approved_by,
            expires_at=_ensure_utc(row.expires_at),
        )
        for row in rows
    ]


@router.delete("/exceptions/{exception_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_exception(
    exception_id: str,
    db: Session = Depends(get_db),
) -> None:
    get_allowed_scopes()
    record = db.get(ExceptionRecord, exception_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Exception '{exception_id}' not found.",
        )
    _validate_record_scope(record)
    db.delete(record)
    db.commit()

@router.post(
    "/batch",
    response_model=BatchRunSummary,
    status_code=status.HTTP_201_CREATED,
)
def run_batch_assessments(
    payload: BatchAssessmentRequest,
    db: Session = Depends(get_db),
) -> BatchRunSummary:
    for target in payload.targets:
        provider, scope_id = validate_assessment_scope(target.provider, target.scope_id)
        _validate_resources_scope(provider, scope_id, target.resources)
    return execute_batch_assessments(
        targets=payload.targets,
        db=db,
        batch_id=payload.batch_id,
    )

@router.post(
    "/runs",
    response_model=AssessmentRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def execute_assessment_run(
    payload: AssessmentRunRequest,
    db: Session = Depends(get_db),
) -> AssessmentRunResponse:
    provider, scope_id = validate_assessment_scope(payload.provider, payload.scope_id)
    _validate_resources_scope(provider, scope_id, payload.resources)
    run_id = payload.run_id or f"run-{uuid.uuid4().hex[:12]}"

    if db.get(AssessmentRunRecord, run_id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Assessment run '{run_id}' already exists.",
        )

    return _persist_evaluation(
        db=db,
        run_id=run_id,
        provider=provider,
        scope_id=scope_id,
        granted_permissions=set(payload.granted_permissions),
        coverage_percentage=payload.coverage_percentage,
        resources=payload.resources,
    )


@router.post(
    "/jobs",
    response_model=AssessmentJob,
    status_code=status.HTTP_202_ACCEPTED,
)
def submit_assessment_job(payload: AssessmentRunRequest) -> AssessmentJob:
    provider, scope_id = validate_assessment_scope(payload.provider, payload.scope_id)
    _validate_resources_scope(provider, scope_id, payload.resources)
    return job_runner.submit_run_job(
        provider=provider,
        scope_id=scope_id,
        granted_permissions=payload.granted_permissions,
        coverage_percentage=payload.coverage_percentage,
        resources=payload.resources,
        run_id=payload.run_id,
    )


@router.get("/jobs/{job_id}", response_model=AssessmentJob)
def get_assessment_job(job_id: str) -> AssessmentJob:
    get_allowed_scopes()
    job = job_runner.get_job(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment job '{job_id}' not found.",
        )
    _validate_record_scope(job)
    return job


@router.post(
    "/orchestrate",
    response_model=AssessmentRunResponse,
    status_code=status.HTTP_201_CREATED,
)
def orchestrate_assessment(
    payload: OrchestrateRequest,
    db: Session = Depends(get_db),
) -> AssessmentRunResponse:
    return run_live_orchestration(
        profile=payload.profile,
        db=db,
        run_id=payload.run_id,
        engagement_id=payload.engagement_id,
    )


def _hydrate_run(run_record: AssessmentRunRecord) -> AssessmentRunResponse:
    active: list[TrackedFinding] = []
    resolved: list[TrackedFinding] = []
    suppressed: list[TrackedFinding] = []

    for row in run_record.findings:
        fnd = Finding(
            finding_id=row.finding_id,
            rule_id=row.rule_id,
            rule_version=row.rule_version,
            provider=row.provider,
            scope_id=row.scope_id,
            resource_id=row.resource_id,
            title=row.title,
            status=AssessmentStatus(row.status),
            severity=Severity(row.severity),
            confidence=row.confidence,
            evidence=row.evidence,
            remediation=row.remediation,
        )
        state = LifecycleState(row.lifecycle_state)
        tracked = TrackedFinding(
            finding=fnd,
            fingerprint=row.fingerprint,
            lifecycle_state=state,
            first_seen_at=_ensure_utc(row.first_seen_at) or datetime.now(UTC),
            last_seen_at=_ensure_utc(row.last_seen_at) or datetime.now(UTC),
            occurrences=row.occurrences,
            exception_id=row.exception_id,
        )
        if state == LifecycleState.RESOLVED:
            resolved.append(tracked)
        elif state == LifecycleState.SUPPRESSED:
            suppressed.append(tracked)
        else:
            active.append(tracked)

    summary = DeduplicationSummary(
        active_findings=active,
        resolved_findings=resolved,
        suppressed_findings=suppressed,
    )

    controls = [
        ControlComplianceResult(
            framework=c.framework,
            framework_version=c.framework_version,
            control_id=c.control_id,
            control_title=c.control_title,
            status=AssessmentStatus(c.status),
            mapped_rules=list(c.mapped_rules),
            finding_ids=list(c.finding_ids),
        )
        for c in run_record.controls
    ]

    return AssessmentRunResponse(
        run_id=run_record.run_id,
        provider=run_record.provider,
        scope_id=run_record.scope_id,
        status=run_record.status,
        coverage_percentage=run_record.coverage_percentage,
        lifecycle_counts=summary.counts,
        active_findings=active,
        resolved_findings=resolved,
        suppressed_findings=suppressed,
        compliance_results=controls,
    )




@router.get("/schedules/quarterly", response_model=QuarterlyScheduleStatus)
def get_quarterly_schedule_status(
    provider: str = Query(...),
    scope_id: str = Query(...),
    grace_days: int = Query(default=7, ge=0, le=60),
    db: Session = Depends(get_db),
) -> QuarterlyScheduleStatus:
    prov, scope_id = validate_assessment_scope(provider, scope_id)
    latest_run = db.execute(
        select(AssessmentRunRecord)
        .where(
            AssessmentRunRecord.provider == prov,
            AssessmentRunRecord.scope_id == scope_id,
        )
        .order_by(AssessmentRunRecord.completed_at.desc())
        .limit(1)
    ).scalar_one_or_none()

    config = QuarterlyScheduleConfig(
        provider=prov,
        scope_id=scope_id,
        grace_days=grace_days,
    )
    return compute_quarterly_status(
        config=config,
        last_run_id=latest_run.run_id if latest_run else None,
        last_completed_at=latest_run.completed_at if latest_run else None,
    )


@router.get("/runs/compare", response_model=HistoricalComparisonReport)
def compare_runs(
    baseline_run_id: str = Query(...),
    target_run_id: str = Query(...),
    db: Session = Depends(get_db),
) -> HistoricalComparisonReport:
    get_allowed_scopes()
    base_run = db.get(AssessmentRunRecord, baseline_run_id)
    if base_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Baseline assessment run '{baseline_run_id}' not found.",
        )
    target_run = db.get(AssessmentRunRecord, target_run_id)
    if target_run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Target assessment run '{target_run_id}' not found.",
        )
    _validate_record_scope(base_run)
    _validate_record_scope(target_run)
    if base_run.provider != target_run.provider or base_run.scope_id != target_run.scope_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Assessment runs can only be compared within the same provider scope.",
        )

    base_hydrated = _hydrate_run(base_run)
    target_hydrated = _hydrate_run(target_run)

    return compare_assessment_runs(
        provider=target_hydrated.provider,
        scope_id=target_hydrated.scope_id,
        baseline_run_id=baseline_run_id,
        target_run_id=target_run_id,
        baseline_active=base_hydrated.active_findings,
        target_active=target_hydrated.active_findings,
        baseline_assets=[
            AssetSnapshot(
                resource_id=snapshot.resource_id,
                resource_type=snapshot.resource_type,
                region=snapshot.region,
                attributes=snapshot.attributes or {},
            )
            for snapshot in base_run.snapshots
        ],
        target_assets=[
            AssetSnapshot(
                resource_id=snapshot.resource_id,
                resource_type=snapshot.resource_type,
                region=snapshot.region,
                attributes=snapshot.attributes or {},
            )
            for snapshot in target_run.snapshots
        ],
    )


def _filter_tracked_findings(
    items: list[TrackedFinding],
    severity: Severity | None = None,
    finding_status: AssessmentStatus | None = None,
    lifecycle_state: LifecycleState | None = None,
    rule_id: str | None = None,
    q: str | None = None,
) -> list[TrackedFinding]:
    needle = q.strip().lower() if q and q.strip() else None
    rule_needle = rule_id.strip().lower() if rule_id and rule_id.strip() else None

    filtered: list[TrackedFinding] = []
    for item in items:
        if lifecycle_state is not None and item.lifecycle_state != lifecycle_state:
            continue
        f = item.finding
        if severity is not None and f.severity != severity:
            continue
        if finding_status is not None and f.status != finding_status:
            continue
        if rule_needle is not None and f.rule_id.lower() != rule_needle:
            continue
        if needle is not None:
            haystack = " ".join(
                [
                    f.finding_id,
                    f.rule_id,
                    f.resource_id,
                    f.title,
                    f.remediation,
                    item.lifecycle_state.value,
                ]
            ).lower()
            if needle not in haystack:
                continue
        filtered.append(item)
    return filtered

class AssessmentRunSummaryItem(BaseModel):
    run_id: str
    provider: str
    scope_id: str
    status: str
    coverage_percentage: float
    started_at: datetime
    completed_at: datetime


@router.get("/runs", response_model=list[AssessmentRunSummaryItem])
def list_assessment_runs(
    provider: str | None = Query(default=None),
    scope_id: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[AssessmentRunSummaryItem]:
    stmt = select(AssessmentRunRecord)
    provider_filter = provider.strip().lower() if provider and provider.strip() else None
    scope_filter = scope_id.strip() if scope_id and scope_id.strip() else None
    if provider_filter:
        stmt = stmt.where(AssessmentRunRecord.provider == provider_filter)
    if scope_filter:
        stmt = stmt.where(AssessmentRunRecord.scope_id == scope_filter)
    allowed_scopes = get_allowed_scopes()
    if provider_filter and scope_filter:
        validate_assessment_scope(provider_filter, scope_filter)
    stmt = _filter_to_allowed_scopes(stmt, AssessmentRunRecord, allowed_scopes)

    rows = (
        db.execute(
            stmt.order_by(AssessmentRunRecord.completed_at.desc()).limit(limit)
        )
        .scalars()
        .all()
    )
    return [
        AssessmentRunSummaryItem(
            run_id=row.run_id,
            provider=row.provider,
            scope_id=row.scope_id,
            status=row.status,
            coverage_percentage=row.coverage_percentage,
            started_at=_ensure_utc(row.started_at) or datetime.now(UTC),
            completed_at=_ensure_utc(row.completed_at) or datetime.now(UTC),
        )
        for row in rows
    ]


@router.get("/runs/{run_id}", response_model=AssessmentRunResponse)
def get_assessment_run(
    run_id: str,
    severity: Severity | None = Query(default=None),
    finding_status: AssessmentStatus | None = Query(default=None, alias="status"),
    lifecycle_state: LifecycleState | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> AssessmentRunResponse:
    get_allowed_scopes()
    run_record = db.get(AssessmentRunRecord, run_id)
    if run_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment run '{run_id}' not found.",
        )
    _validate_record_scope(run_record)
    hydrated = _hydrate_run(run_record)
    return hydrated.model_copy(
        update={
            "active_findings": _filter_tracked_findings(
                hydrated.active_findings,
                severity=severity,
                finding_status=finding_status,
                lifecycle_state=lifecycle_state,
                rule_id=rule_id,
                q=q,
            ),
            "resolved_findings": _filter_tracked_findings(
                hydrated.resolved_findings,
                severity=severity,
                finding_status=finding_status,
                lifecycle_state=lifecycle_state,
                rule_id=rule_id,
                q=q,
            ),
            "suppressed_findings": _filter_tracked_findings(
                hydrated.suppressed_findings,
                severity=severity,
                finding_status=finding_status,
                lifecycle_state=lifecycle_state,
                rule_id=rule_id,
                q=q,
            ),
        }
    )


@router.get("/runs/{run_id}/assets", response_model=AssetInventoryResponse)
def get_assessment_run_assets(
    run_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> AssetInventoryResponse:
    get_allowed_scopes()
    run_record = db.get(AssessmentRunRecord, run_id)
    if run_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment run '{run_id}' not found.",
        )
    _validate_record_scope(run_record)

    snapshot_filter = ResourceSnapshotRecord.run_id == run_record.run_id
    total_assets = db.scalar(
        select(func.count(ResourceSnapshotRecord.id)).where(snapshot_filter)
    ) or 0
    snapshots = db.execute(
        select(ResourceSnapshotRecord)
        .where(snapshot_filter)
        .order_by(ResourceSnapshotRecord.resource_type, ResourceSnapshotRecord.resource_id)
        .offset(offset)
        .limit(limit)
    ).scalars().all()

    finding_map: dict[str, list[tuple[str, str, str]]] = {}
    resource_ids = {snapshot.resource_id for snapshot in snapshots}
    if resource_ids:
        findings = db.execute(
            select(
                FindingRecord.resource_id,
                FindingRecord.finding_id,
                FindingRecord.status,
                FindingRecord.lifecycle_state,
            ).where(
                FindingRecord.run_id == run_record.run_id,
                FindingRecord.resource_id.in_(resource_ids),
            )
        ).all()
        for finding in findings:
            finding_map.setdefault(finding.resource_id, []).append(
                (finding.finding_id, finding.status, finding.lifecycle_state)
            )

    assets: list[AssetInventoryItem] = []
    for snapshot in snapshots:
        linked_findings = finding_map.get(snapshot.resource_id, [])
        active_finding_count = sum(
            1
            for _, finding_status, lifecycle_state in linked_findings
            if finding_status in {AssessmentStatus.FAIL.value, AssessmentStatus.WARNING.value}
            and lifecycle_state in {LifecycleState.NEW.value, LifecycleState.RECURRING.value}
        )
        assets.append(
            AssetInventoryItem(
                resource_id=snapshot.resource_id,
                resource_type=snapshot.resource_type,
                region=snapshot.region,
                last_assessed_at=_ensure_utc(snapshot.captured_at) or datetime.now(UTC),
                finding_ids=[finding_id for finding_id, _, _ in linked_findings],
                active_finding_count=active_finding_count,
                assessment_state=(
                    "FINDINGS_REPORTED" if active_finding_count else "NO_FINDINGS_REPORTED"
                ),
            )
        )

    return AssetInventoryResponse(
        run_id=run_record.run_id,
        provider=run_record.provider,
        scope_id=run_record.scope_id,
        total_assets=total_assets,
        limit=limit,
        offset=offset,
        assets=assets,
    )


class PostureSummaryResponse(BaseModel):
    run_id: str
    provider: str
    scope_id: str
    overall_posture: str
    coverage_percentage: float
    lifecycle_counts: dict[str, int]
    severity_counts: dict[str, int]
    compliance_status_counts: dict[str, int]
    warnings: list[str] = Field(default_factory=list)


@router.get("/runs/{run_id}/summary", response_model=PostureSummaryResponse)
def get_assessment_run_summary(
    run_id: str,
    db: Session = Depends(get_db),
) -> PostureSummaryResponse:
    get_allowed_scopes()
    run_record = db.get(AssessmentRunRecord, run_id)
    if run_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment run '{run_id}' not found.",
        )
    _validate_record_scope(run_record)

    hydrated = _hydrate_run(run_record)
    sev_counts: dict[str, int] = {s.value: 0 for s in Severity}
    for item in hydrated.active_findings:
        if item.finding.status in {AssessmentStatus.FAIL, AssessmentStatus.WARNING}:
            sev_counts[item.finding.severity.value] += 1

    comp_counts: dict[str, int] = {st.value: 0 for st in AssessmentStatus}
    for ctrl in hydrated.compliance_results:
        comp_counts[ctrl.status.value] += 1

    if sev_counts["CRITICAL"] > 0:
        overall_posture = "CRITICAL_RISK"
    elif sev_counts["HIGH"] > 0:
        overall_posture = "HIGH_RISK"
    elif sev_counts["MEDIUM"] > 0:
        overall_posture = "MODERATE_RISK"
    elif sev_counts["LOW"] > 0:
        overall_posture = "LOW_RISK"
    else:
        overall_posture = "HEALTHY"

    return PostureSummaryResponse(
        run_id=hydrated.run_id,
        provider=hydrated.provider,
        scope_id=hydrated.scope_id,
        overall_posture=overall_posture,
        coverage_percentage=hydrated.coverage_percentage,
        lifecycle_counts=hydrated.lifecycle_counts,
        severity_counts=sev_counts,
        compliance_status_counts=comp_counts,
        warnings=hydrated.warnings,
    )

@router.get("/runs/{run_id}/export")
def export_assessment_run(
    run_id: str,
    export_format: Literal["json", "xlsx", "pdf", "csv"] = Query(default="json", alias="format"),
    db: Session = Depends(get_db),
) -> FileResponse:
    get_allowed_scopes()
    run_record = db.get(AssessmentRunRecord, run_id)
    if run_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment run '{run_id}' not found.",
        )
    _validate_record_scope(run_record)

    hydrated = _hydrate_run(run_record)
    dedup_summary = DeduplicationSummary(
        active_findings=hydrated.active_findings,
        resolved_findings=hydrated.resolved_findings,
        suppressed_findings=hydrated.suppressed_findings,
    )
    payload = build_report_payload(
        run_id=hydrated.run_id,
        provider=hydrated.provider,
        scope_id=hydrated.scope_id,
        dedup_summary=dedup_summary,
        compliance_results=hydrated.compliance_results,
        evaluated_rules=list(run_record.evaluated_rules),
        coverage_percentage=hydrated.coverage_percentage,
    )

    export_dir = Path(tempfile.gettempdir()) / "tircloud_exports"
    if export_format == "csv":
        out_path = export_report_csv(payload, export_dir / f"{run_id}.csv")
        media_type = "text/csv"
    elif export_format == "xlsx":
        out_path = export_report_excel(payload, export_dir / f"{run_id}.xlsx")
        media_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    elif export_format == "pdf":
        out_path = export_report_pdf(payload, export_dir / f"{run_id}.pdf")
        media_type = "application/pdf"
    else:
        out_path = export_report_json(payload, export_dir / f"{run_id}.json")
        media_type = "application/json"

    return FileResponse(path=out_path, filename=out_path.name, media_type=media_type)








