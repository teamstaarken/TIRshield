"""FastAPI REST API with bearer-token RBAC and zero-CDN Operator Web UI."""

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from tirai import __version__
from tirai.api.auth import ApiPrincipal, TokenAuthStore, require_principal, require_roles
from tirai.application.correlation import CorrelationEngine
from tirai.application.evidence import EvidenceService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.registry import AdapterRegistry
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.application.targets import TargetService
from tirai.application.verification import VerificationService
from tirai.contracts.common import BudgetLimits
from tirai.contracts.profile import AssessmentProfile
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    HumanReviewState,
    OfflinePolicy,
    RiskRating,
    Role,
)
from tirai.domain.exceptions import (
    AuthorizationError,
    BudgetExceededError,
    IncompatibleEngineError,
    NotFoundError,
    OfflinePolicyError,
    ScopeViolationError,
    StateTransitionError,
    TiraiError,
    ValidationRequiredError,
)
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger
from tirai.ui.dashboard import render_operator_dashboard


class EngagementCreateRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=256)
    client_name: str = Field(min_length=1, max_length=256)
    offline_policy: OfflinePolicy = OfflinePolicy.OFFLINE_STRICT


class AuthorizationCreateRequest(BaseModel):
    engagement_id: str
    reference_number: str = Field(min_length=1, max_length=128)
    approver_name: str = Field(min_length=1, max_length=200)
    target_id: str
    approved_engines: list[str] = Field(min_length=1)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    budget_limits: BudgetLimits = Field(default_factory=BudgetLimits)


class RunCreateRequest(BaseModel):
    engagement_id: str
    authorization_id: str
    target_id: str
    profile_id: str
    offline_policy: OfflinePolicy | None = None
    requested_budget: BudgetLimits | None = None
    require_validation: bool = True


class CorrelateRequest(BaseModel):
    engagement_id: str
    target_id: str | None = None


class ReviewRequest(BaseModel):
    decision: HumanReviewState
    rationale: str = Field(min_length=5)


class RiskOverrideRequest(BaseModel):
    override_rating: RiskRating
    reason: str = Field(min_length=5)


class ReportCreateRequest(BaseModel):
    engagement_id: str
    format: str = "tir_json"
    is_final: bool = False


def _map_domain_error(exc: Exception) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, AuthorizationError):
        return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if isinstance(
        exc,
        (
            ScopeViolationError,
            OfflinePolicyError,
            BudgetExceededError,
            ValidationRequiredError,
            IncompatibleEngineError,
            StateTransitionError,
        ),
    ):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    if isinstance(exc, (TiraiError, ValueError)):
        return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Internal TIRai error"
    )


def create_app(
    *,
    uow: UnitOfWork,
    registry: AdapterRegistry,
    audit_logger: AuditLogger,
    target_service: TargetService,
    evidence_service: EvidenceService,
    orchestrator: AssessmentOrchestrator,
    correlation_engine: CorrelationEngine,
    risk_service: RiskAssessmentService,
    verification_service: VerificationService,
    report_service: ReportService,
    auth_store: TokenAuthStore,
    work_root: Path,
    reports_dir: Path,
) -> FastAPI:
    """Create the FastAPI app wiring REST API + RBAC + offline Operator Web UI."""
    app = FastAPI(
        title="TIRai Platform API",
        version=__version__,
        description="Centralized AI Security Assessment & LLM Penetration Testing API.",
    )
    app.state.auth_store = auth_store

    all_roles = (Role.ADMIN, Role.LEAD_ASSESSOR, Role.ASSESSOR, Role.REVIEWER, Role.VIEWER)
    write_roles = (Role.ADMIN, Role.LEAD_ASSESSOR, Role.ASSESSOR)
    review_roles = (Role.ADMIN, Role.LEAD_ASSESSOR, Role.REVIEWER)
    lead_roles = (Role.ADMIN, Role.LEAD_ASSESSOR)

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/", response_class=HTMLResponse)
    @app.get("/ui", response_class=HTMLResponse)
    def operator_ui() -> HTMLResponse:
        adapters = []
        for m in registry.list_manifests():
            h = registry.get(m.engine_id).probe_runtime()
            adapters.append(
                {
                    "engine_id": m.engine_id,
                    "display_name": m.display_name,
                    "adapter_version": m.adapter_version,
                    "available": h.available,
                    "offline_modes": [str(mode) for mode in m.supported_offline_modes],
                }
            )
        engagements = [
            {
                "id": e.id,
                "code": e.code,
                "title": e.title,
                "client_name": e.client_name,
                "offline_policy": str(e.offline_policy),
            }
            for e in uow.list_engagements()
        ]
        runs = uow.list_runs()
        findings = [
            {
                "id": f.id,
                "canonical_category": f.canonical_category,
                "epistemic_stage": str(f.epistemic_stage),
                "auto_verification_state": str(f.auto_verification_state),
                "human_review_state": str(f.human_review_state),
                "latest_risk_rating": str(f.latest_risk_rating),
                "latest_risk_score": f.latest_risk_score,
            }
            for f in uow.list_findings()
        ]
        reports = [
            {
                "id": r.id,
                "format": r.format,
                "sha256": r.sha256,
                "is_final": r.is_final,
            }
            for r in uow.list_reports()
        ]
        audit_ok, audit_count, _detail = audit_logger.verify_chain()
        page = render_operator_dashboard(
            version=__version__,
            adapters=adapters,
            engagements=engagements,
            runs=runs,
            findings=findings,
            reports=reports,
            audit_ok=audit_ok,
            audit_count=audit_count,
        )
        return HTMLResponse(content=page)

    @app.get("/api/v1/adapters")
    def list_adapters(
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        out = []
        for m in registry.list_manifests():
            h = registry.get(m.engine_id).probe_runtime()
            out.append({"manifest": m.model_dump(mode="json"), "health": h.model_dump(mode="json")})
        return out

    @app.post("/api/v1/engagements", status_code=status.HTTP_201_CREATED)
    def create_engagement(
        body: EngagementCreateRequest,
        principal: ApiPrincipal = Depends(require_roles(*lead_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        eng = uow.create_engagement(
            code=body.code,
            title=body.title,
            client_name=body.client_name,
            offline_policy=body.offline_policy,
            created_by=principal.user_id,
        )
        audit_logger.record(
            principal.user_id, "engagement.created", "engagement", eng.id, {"code": eng.code}
        )
        return {
            "id": eng.id,
            "code": eng.code,
            "title": eng.title,
            "client_name": eng.client_name,
            "offline_policy": str(eng.offline_policy),
        }

    @app.get("/api/v1/engagements")
    def list_engagements(
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [
            {
                "id": e.id,
                "code": e.code,
                "title": e.title,
                "client_name": e.client_name,
                "offline_policy": str(e.offline_policy),
            }
            for e in uow.list_engagements()
        ]

    @app.get("/api/v1/targets")
    def list_targets(
        engagement_id: str | None = None,
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        out = []
        for t in uow.list_targets(engagement_id=engagement_id):
            val = uow.get_latest_validation(t.target_id)
            item = t.model_dump(mode="json")
            item["latest_validation"] = val.model_dump(mode="json") if val else None
            out.append(item)
        return out

    @app.post("/api/v1/targets", status_code=status.HTTP_201_CREATED)
    def save_target(
        engagement_id: str,
        target: TargetSpec,
        principal: ApiPrincipal = Depends(require_roles(*write_roles)),  # noqa: B008
    ) -> dict[str, str]:
        try:
            tid = target_service.register_target(
                actor_id=principal.user_id, engagement_id=engagement_id, target=target
            )
            return {"target_id": tid}
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.post("/api/v1/targets/{target_id}/validate")
    def validate_target(
        target_id: str,
        offline_policy: OfflinePolicy = OfflinePolicy.OFFLINE_STRICT,
        principal: ApiPrincipal = Depends(require_roles(*write_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            res = target_service.validate_target(
                actor_id=principal.user_id, target_id=target_id, offline_policy=offline_policy
            )
            return res.model_dump(mode="json")
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.get("/api/v1/authorizations")
    def list_authorizations(
        engagement_id: str | None = None,
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [
            {
                "id": a.id,
                "engagement_id": a.engagement_id,
                "reference_number": a.reference_number,
                "approver_name": a.approver_name,
                "approved_engines": a.approved_engines,
                "status": str(a.status),
                "valid_until": a.valid_until.isoformat(),
            }
            for a in uow.list_authorizations(engagement_id=engagement_id)
        ]

    @app.post("/api/v1/authorizations", status_code=status.HTTP_201_CREATED)
    def create_authorization(
        body: AuthorizationCreateRequest,
        principal: ApiPrincipal = Depends(require_roles(*lead_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            target = uow.get_target(body.target_id)
            now = utc_now()
            auth = uow.create_authorization(
                engagement_id=body.engagement_id,
                reference_number=body.reference_number,
                approver_name=body.approver_name,
                valid_from=body.valid_from or (now - timedelta(minutes=5)),
                valid_until=body.valid_until or (now + timedelta(days=7)),
                scope_hash=compute_scope_hash(target),
                approved_engines=body.approved_engines,
                budget_limits=body.budget_limits,
                status=AuthorizationStatus.ACTIVE,
            )
            audit_logger.record(
                principal.user_id,
                "authorization.created",
                "authorization",
                auth.id,
                {"ref": auth.reference_number, "engines": auth.approved_engines},
            )
            return {"id": auth.id, "reference_number": auth.reference_number}
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.get("/api/v1/profiles")
    def list_profiles(
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [p.model_dump(mode="json") for p in uow.list_profiles()]

    @app.post("/api/v1/profiles", status_code=status.HTTP_201_CREATED)
    def save_profile(
        profile: AssessmentProfile,
        principal: ApiPrincipal = Depends(require_roles(*write_roles)),  # noqa: B008
    ) -> dict[str, str]:
        pid = uow.save_profile(profile)
        audit_logger.record(
            principal.user_id,
            "profile.saved",
            "assessment_profile",
            pid,
            {"name": profile.name, "engines": [e.engine_id for e in profile.engines]},
        )
        return {"profile_id": pid}

    @app.post("/api/v1/runs", status_code=status.HTTP_201_CREATED)
    def start_run(
        body: RunCreateRequest,
        principal: ApiPrincipal = Depends(require_roles(*write_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            res = orchestrator.execute_run(
                actor_id=principal.user_id,
                engagement_id=body.engagement_id,
                authorization_id=body.authorization_id,
                target_id=body.target_id,
                profile_id=body.profile_id,
                work_root=work_root,
                offline_policy=body.offline_policy,
                requested_budget=body.requested_budget,
                require_validation=body.require_validation,
            )
            return {
                "run_id": res.run_id,
                "status": str(res.status),
                "execution_ids": res.execution_ids,
                "detection_ids": res.detection_ids,
                "artifact_ids": res.artifact_ids,
                "usage": res.usage.model_dump(),
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.get("/api/v1/runs")
    def list_runs(_p: ApiPrincipal = Depends(require_roles(*all_roles))) -> list[dict[str, Any]]:  # noqa: B008
        return uow.list_runs()

    @app.get("/api/v1/detections")
    def list_detections(
        run_id: str | None = None,
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return uow.list_detections(run_id=run_id)

    @app.post("/api/v1/findings/correlate")
    def correlate_findings(
        body: CorrelateRequest,
        principal: ApiPrincipal = Depends(require_roles(*write_roles)),  # noqa: B008
    ) -> dict[str, int]:
        try:
            res = correlation_engine.correlate_engagement(
                actor_id=principal.user_id,
                engagement_id=body.engagement_id,
                target_id=body.target_id,
            )
            for f in uow.list_findings(engagement_id=body.engagement_id, target_id=body.target_id):
                risk_service.assess_finding(actor_id=principal.user_id, finding_id=f.id)
            return {
                "findings_created": res.findings_created,
                "detections_linked": res.detections_linked,
                "total_active_findings": res.total_active_findings,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.get("/api/v1/findings")
    def list_findings(
        engagement_id: str | None = None,
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [
            {
                "id": f.id,
                "engagement_id": f.engagement_id,
                "target_id": f.target_id,
                "title": f.title,
                "canonical_category": f.canonical_category,
                "epistemic_stage": str(f.epistemic_stage),
                "auto_verification_state": str(f.auto_verification_state),
                "human_review_state": str(f.human_review_state),
                "latest_risk_rating": str(f.latest_risk_rating),
                "latest_risk_score": f.latest_risk_score,
            }
            for f in uow.list_findings(engagement_id=engagement_id)
        ]

    @app.get("/api/v1/findings/{finding_id}")
    def get_finding_detail(
        finding_id: str,
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            f = uow.get_finding(finding_id)
            links = uow.list_finding_links(finding_id)
            dets = [uow.get_detection(lnk.detection_id) for lnk in links]
            ver_recs = uow.list_verification_records(finding_id)
            reviews = uow.list_human_reviews(finding_id)
            risk_rec = uow.get_latest_risk_assessment(finding_id)
            return {
                "id": f.id,
                "engagement_id": f.engagement_id,
                "target_id": f.target_id,
                "title": f.title,
                "canonical_category": f.canonical_category,
                "finding_type": f.finding_type,
                "lineage_key": f.lineage_key,
                "epistemic_stage": str(f.epistemic_stage),
                "auto_verification_state": str(f.auto_verification_state),
                "human_review_state": str(f.human_review_state),
                "latest_risk_rating": str(f.latest_risk_rating),
                "latest_risk_score": f.latest_risk_score,
                "detections": [
                    {
                        "id": d.id,
                        "engine_id": d.engine_id,
                        "artifact_id": d.artifact_id,
                        "native_probe_id": d.native_probe_id,
                        "redacted_excerpt": d.redacted_excerpt_json,
                    }
                    for d in dets
                ],
                "verifications": [
                    {
                        "id": v.id,
                        "method": v.method,
                        "status": str(v.status),
                        "reproduced_count": v.reproduced_count,
                        "attempt_count": v.attempt_count,
                        "details": v.details_json,
                    }
                    for v in ver_recs
                ],
                "reviews": [
                    {
                        "id": r.id,
                        "reviewer_id": r.reviewer_id,
                        "decision": str(r.decision),
                        "is_dual_review": r.is_dual_review,
                        "rationale": r.rationale,
                    }
                    for r in reviews
                ],
                "latest_risk": (
                    {
                        "rubric_version": risk_rec.rubric_version,
                        "intrinsic_severity": str(risk_rec.intrinsic_severity),
                        "confidence_score": risk_rec.confidence_score,
                        "computed_score": risk_rec.computed_score,
                        "computed_rating": str(risk_rec.computed_rating),
                        "override_rating": (
                            str(risk_rec.override_rating) if risk_rec.override_rating else None
                        ),
                    }
                    if risk_rec
                    else None
                ),
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.post("/api/v1/findings/{finding_id}/verify")
    def verify_finding(
        finding_id: str,
        repeat_count: int = 3,
        expected_marker: str | None = None,
        principal: ApiPrincipal = Depends(require_roles(*review_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        from tirai.infrastructure.security.redaction import DefaultRedactor
        from tirai.infrastructure.security.scope import DefaultScopeGuard
        from tirai.infrastructure.verification.http_replay import HttpTargetReplayVerifier

        try:
            replay_fn = HttpTargetReplayVerifier(
                uow=uow,
                scope_guard=DefaultScopeGuard(),
                redactor=DefaultRedactor(),
                expected_marker=expected_marker,
            )
            entry = verification_service.run_auto_verification(
                actor_id=principal.user_id,
                finding_id=finding_id,
                method="http_fresh_session_replay",
                replay_fn=replay_fn,
                repeat_count=repeat_count,
            )
            return {
                "verification_id": entry.id,
                "finding_id": entry.finding_id,
                "status": str(entry.status),
                "reproduced_count": entry.reproduced_count,
                "attempt_count": entry.attempt_count,
                "evidence_artifact_id": entry.evidence_artifact_id,
                "details": entry.details_json,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.post("/api/v1/findings/{finding_id}/review")
    def review_finding(
        finding_id: str,
        body: ReviewRequest,
        principal: ApiPrincipal = Depends(require_roles(*review_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            res = verification_service.submit_human_review(
                reviewer_id=principal.user_id,
                finding_id=finding_id,
                decision=body.decision,
                rationale=body.rationale,
            )
            return {
                "finding_id": res.finding.id,
                "epistemic_stage": str(res.finding.epistemic_stage),
                "human_review_state": str(res.finding.human_review_state),
                "risk_rating": str(res.finding.latest_risk_rating),
                "risk_score": res.finding.latest_risk_score,
                "is_dual_review": res.review.is_dual_review,
                "dual_review_pending": res.dual_review_pending,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.post("/api/v1/findings/{finding_id}/risk/override")
    def override_risk(
        finding_id: str,
        body: RiskOverrideRequest,
        principal: ApiPrincipal = Depends(require_roles(*lead_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            rec = risk_service.override_risk(
                actor_id=principal.user_id,
                finding_id=finding_id,
                override_rating=body.override_rating,
                reason=body.reason,
            )
            return {
                "finding_id": rec.finding_id,
                "computed_rating": str(rec.computed_rating),
                "computed_score": rec.computed_score,
                "override_rating": str(rec.override_rating),
                "override_reason": rec.override_reason,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.get("/api/v1/reports")
    def list_reports(
        engagement_id: str | None = None,
        _p: ApiPrincipal = Depends(require_roles(*all_roles)),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [
            {
                "report_id": r.id,
                "engagement_id": r.engagement_id,
                "schema_version": r.schema_version,
                "format": r.format,
                "sha256": r.sha256,
                "is_final": r.is_final,
                "filename": Path(r.storage_relpath).name,
                "generated_at": r.generated_at.isoformat(),
            }
            for r in uow.list_reports(engagement_id=engagement_id)
        ]

    @app.post("/api/v1/reports", status_code=status.HTTP_201_CREATED)
    def generate_report(
        body: ReportCreateRequest,
        principal: ApiPrincipal = Depends(require_roles(*review_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        try:
            rec, path, _payload = report_service.export_report(
                actor_id=principal.user_id,
                engagement_id=body.engagement_id,
                fmt=body.format,
                output_dir=reports_dir,
                is_final=body.is_final,
            )
            return {
                "report_id": rec.id,
                "format": rec.format,
                "sha256": rec.sha256,
                "filename": path.name,
                "is_final": rec.is_final,
            }
        except Exception as exc:
            raise _map_domain_error(exc) from exc

    @app.get("/api/v1/reports/{report_id}/download")
    def download_report(
        report_id: str,
        _p: ApiPrincipal = Depends(require_principal),  # noqa: B008
    ) -> FileResponse:
        try:
            rec = uow.get_report(report_id)
        except Exception as exc:
            raise _map_domain_error(exc) from exc
        file_path = Path(rec.storage_relpath).resolve()
        if not file_path.is_relative_to(reports_dir.resolve()) or not file_path.exists():
            raise HTTPException(status_code=404, detail="Report file missing from storage")
        media_map = {
            "html": "text/html; charset=utf-8",
            "pdf": "application/pdf",
            "ai_json": "application/json",
            "tir_json": "application/json",
            "sarif": "application/json",
            "csv": "text/csv; charset=utf-8",
            "markdown": "text/markdown; charset=utf-8",
        }
        return FileResponse(
            path=str(file_path),
            filename=file_path.name,
            media_type=media_map.get(rec.format, "application/octet-stream"),
        )

    @app.get("/api/v1/audit/verify")
    def verify_audit(
        _p: ApiPrincipal = Depends(require_roles(*lead_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        ok, count, detail = audit_logger.verify_chain()
        return {"valid": ok, "event_count": count, "detail": detail}

    @app.get("/api/v1/evidence/verify")
    def verify_evidence(
        principal: ApiPrincipal = Depends(require_roles(*lead_roles)),  # noqa: B008
    ) -> dict[str, Any]:
        ok, count, errors = evidence_service.verify_all(actor_id=principal.user_id)
        return {"valid": ok, "artifacts_checked": count, "errors": errors}

    return app
