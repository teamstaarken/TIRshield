"""SQLAlchemy implementation of the UnitOfWork persistence port."""

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tirai.contracts.common import BudgetLimits, UsageSummary
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetSpec, ValidationCheck, ValidationResult
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    AutoVerificationState,
    CorrelationAction,
    EpistemicStage,
    ExecutionStatus,
    HumanReviewState,
    OfflinePolicy,
    RiskRating,
    Role,
    RunStatus,
    ScopeRuleType,
    ValidationOverallStatus,
)
from tirai.domain.exceptions import NotFoundError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.models import (
    AssessmentProfileModel,
    AssessmentRunModel,
    AuditEventModel,
    AuthorizationModel,
    BenchmarkSnapshotModel,
    ClientPolicyModel,
    CorrelationDecisionModel,
    CoverageRecordModel,
    DetectionModel,
    EngagementModel,
    EngineExecutionModel,
    FindingDetectionLinkModel,
    FindingModel,
    HumanReviewModel,
    IntelBundleModel,
    QAReportModel,
    RawArtifactModel,
    RegressionComparisonModel,
    ReportFindingSnapshotModel,
    ReportModel,
    RiskAssessmentModel,
    SecretReferenceModel,
    TargetModel,
    TargetProfileModel,
    TargetScopeRuleModel,
    UserModel,
    ValidationResultModel,
    VerificationRecordModel,
)
from tirai.infrastructure.security.audit import GENESIS_HASH
from tirai.ports.repositories import (
    AuditRecord,
    AuthorizationRecord,
    CorrelationDecisionRecord,
    DetectionRecord,
    EngagementRecord,
    ExecutionRecord,
    FindingDetectionLinkRecord,
    FindingRecord,
    HumanReviewEntry,
    RawArtifactRecord,
    ReportRecord,
    RiskAssessmentRecord,
    VerificationEntry,
)


class DatabaseUnitOfWork:
    """Concrete SQLAlchemy 2.0 implementation of UnitOfWork."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def ensure_user(self, username: str, role: Role, auth_subject: str) -> str:
        with self._session_factory() as session:
            existing = session.scalar(select(UserModel).where(UserModel.username == username))
            if existing is not None:
                return existing.id
            user_id = new_id()
            session.add(
                UserModel(
                    id=user_id,
                    username=username,
                    role=str(role),
                    auth_subject=auth_subject,
                    is_active=True,
                    created_at=utc_now(),
                )
            )
            session.commit()
            return user_id

    def get_user_role(self, user_id: str) -> Role:
        with self._session_factory() as session:
            user = session.get(UserModel, user_id)
            if user is None:
                raise NotFoundError(f"User not found: {user_id}")
            return Role(user.role)

    def create_engagement(
        self,
        code: str,
        title: str,
        client_name: str,
        offline_policy: OfflinePolicy,
        created_by: str,
    ) -> EngagementRecord:
        with self._session_factory() as session:
            existing = session.scalar(select(EngagementModel).where(EngagementModel.code == code))
            if existing is not None:
                return EngagementRecord(
                    id=existing.id,
                    code=existing.code,
                    title=existing.title,
                    client_name=existing.client_name,
                    offline_policy=OfflinePolicy(existing.offline_policy),
                    created_by=existing.created_by,
                    created_at=existing.created_at,
                )
            engagement_id = new_id()
            created_at = utc_now()
            model = EngagementModel(
                id=engagement_id,
                code=code,
                title=title,
                client_name=client_name,
                status="active",
                offline_policy=str(offline_policy),
                created_by=created_by,
                created_at=created_at,
            )
            session.add(model)
            session.commit()
            return EngagementRecord(
                id=engagement_id,
                code=code,
                title=title,
                client_name=client_name,
                offline_policy=offline_policy,
                created_by=created_by,
                created_at=created_at,
            )

    def get_engagement(self, engagement_id: str) -> EngagementRecord:
        with self._session_factory() as session:
            model = session.get(EngagementModel, engagement_id)
            if model is None:
                raise NotFoundError(f"Engagement not found: {engagement_id}")
            return EngagementRecord(
                id=model.id,
                code=model.code,
                title=model.title,
                client_name=model.client_name,
                offline_policy=OfflinePolicy(model.offline_policy),
                created_by=model.created_by,
                created_at=model.created_at,
            )

    def list_engagements(self) -> list[EngagementRecord]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(EngagementModel).order_by(EngagementModel.created_at.desc())
            ).all()
            return [
                EngagementRecord(
                    id=m.id,
                    code=m.code,
                    title=m.title,
                    client_name=m.client_name,
                    offline_policy=OfflinePolicy(m.offline_policy),
                    created_by=m.created_by,
                    created_at=m.created_at,
                )
                for m in rows
            ]

    def create_authorization(
        self,
        engagement_id: str,
        reference_number: str,
        approver_name: str,
        valid_from: datetime,
        valid_until: datetime,
        scope_hash: str,
        approved_engines: list[str],
        budget_limits: BudgetLimits,
        status: AuthorizationStatus = AuthorizationStatus.ACTIVE,
    ) -> AuthorizationRecord:
        with self._session_factory() as session:
            auth_id = new_id()
            session.add(
                AuthorizationModel(
                    id=auth_id,
                    engagement_id=engagement_id,
                    reference_number=reference_number,
                    approver_name=approver_name,
                    valid_from=valid_from,
                    valid_until=valid_until,
                    scope_hash=scope_hash,
                    approved_engines=list(approved_engines),
                    budget_limits=budget_limits.model_dump(),
                    status=str(status),
                )
            )
            session.commit()
            return AuthorizationRecord(
                id=auth_id,
                engagement_id=engagement_id,
                reference_number=reference_number,
                approver_name=approver_name,
                valid_from=valid_from,
                valid_until=valid_until,
                scope_hash=scope_hash,
                approved_engines=list(approved_engines),
                budget_limits=budget_limits,
                status=status,
            )

    def get_authorization(self, authorization_id: str) -> AuthorizationRecord:
        with self._session_factory() as session:
            model = session.get(AuthorizationModel, authorization_id)
            if model is None:
                raise NotFoundError(f"Authorization not found: {authorization_id}")
            return AuthorizationRecord(
                id=model.id,
                engagement_id=model.engagement_id,
                reference_number=model.reference_number,
                approver_name=model.approver_name,
                valid_from=model.valid_from,
                valid_until=model.valid_until,
                scope_hash=model.scope_hash,
                approved_engines=list(model.approved_engines),
                budget_limits=BudgetLimits.model_validate(model.budget_limits),
                status=AuthorizationStatus(model.status),
            )

    def list_authorizations(
        self, engagement_id: str | None = None
    ) -> list[AuthorizationRecord]:
        with self._session_factory() as session:
            stmt = select(AuthorizationModel)
            if engagement_id is not None:
                stmt = stmt.where(AuthorizationModel.engagement_id == engagement_id)
            rows = session.scalars(stmt).all()
            return [
                AuthorizationRecord(
                    id=m.id,
                    engagement_id=m.engagement_id,
                    reference_number=m.reference_number,
                    approver_name=m.approver_name,
                    valid_from=m.valid_from,
                    valid_until=m.valid_until,
                    scope_hash=m.scope_hash,
                    approved_engines=list(m.approved_engines),
                    budget_limits=BudgetLimits.model_validate(m.budget_limits),
                    status=AuthorizationStatus(m.status),
                )
                for m in rows
            ]

    def save_target(self, engagement_id: str, target: TargetSpec) -> str:
        with self._session_factory() as session:
            secret_ref_id: str | None = None
            if target.secret_ref is not None:
                alias = f"{target.target_id}:{target.secret_ref.provider}"
                existing_ref = session.scalar(
                    select(SecretReferenceModel).where(SecretReferenceModel.alias == alias)
                )
                if existing_ref is not None:
                    secret_ref_id = existing_ref.id
                    existing_ref.provider_uri = target.secret_ref.uri
                else:
                    secret_ref_id = new_id()
                    session.add(
                        SecretReferenceModel(
                            id=secret_ref_id,
                            alias=alias,
                            provider_type=target.secret_ref.provider,
                            provider_uri=target.secret_ref.uri,
                            rotated_at=None,
                        )
                    )
            existing = session.get(TargetModel, target.target_id)
            spec_payload = target.model_dump(mode="json")
            if existing is None:
                session.add(
                    TargetModel(
                        id=target.target_id,
                        engagement_id=engagement_id,
                        name=target.name,
                        protocol=str(target.protocol),
                        base_url=target.base_url,
                        model_name=target.model_name,
                        environment=str(target.environment),
                        criticality=str(target.criticality),
                        autonomy_level=str(target.autonomy_level),
                        auth_type=str(target.auth_type),
                        secret_ref_id=secret_ref_id,
                        aux_model_refs=target.aux_models.model_dump(),
                        schema_version=target.schema_version,
                        spec_json=spec_payload,
                    )
                )
            else:
                existing.name = target.name
                existing.protocol = str(target.protocol)
                existing.base_url = target.base_url
                existing.model_name = target.model_name
                existing.environment = str(target.environment)
                existing.criticality = str(target.criticality)
                existing.autonomy_level = str(target.autonomy_level)
                existing.auth_type = str(target.auth_type)
                existing.secret_ref_id = secret_ref_id
                existing.aux_model_refs = target.aux_models.model_dump()
                existing.schema_version = target.schema_version
                existing.spec_json = spec_payload
                session.query(TargetScopeRuleModel).filter(
                    TargetScopeRuleModel.target_id == target.target_id
                ).delete()
            for rule in target.scope_rules:
                session.add(
                    TargetScopeRuleModel(
                        id=new_id(),
                        target_id=target.target_id,
                        rule_type=str(rule.rule_type),
                        pattern=rule.pattern,
                        allow=rule.allow,
                    )
                )
            session.commit()
            return target.target_id

    def get_target(self, target_id: str) -> TargetSpec:
        with self._session_factory() as session:
            model = session.get(TargetModel, target_id)
            if model is None:
                raise NotFoundError(f"Target not found: {target_id}")
            rules = session.scalars(
                select(TargetScopeRuleModel).where(TargetScopeRuleModel.target_id == target_id)
            ).all()
            spec_data = dict(model.spec_json)
            spec_data["scope_rules"] = [
                ScopeRule(
                    rule_type=ScopeRuleType(r.rule_type),
                    pattern=r.pattern,
                    allow=r.allow,
                ).model_dump()
                for r in rules
            ]
            return TargetSpec.model_validate(spec_data)

    def list_targets(self, engagement_id: str | None = None) -> list[TargetSpec]:
        with self._session_factory() as session:
            stmt = select(TargetModel)
            if engagement_id is not None:
                stmt = stmt.where(TargetModel.engagement_id == engagement_id)
            models = session.scalars(stmt).all()
            targets: list[TargetSpec] = []
            for model in models:
                rules = session.scalars(
                    select(TargetScopeRuleModel).where(
                        TargetScopeRuleModel.target_id == model.id
                    )
                ).all()
                spec_data = dict(model.spec_json)
                spec_data["scope_rules"] = [
                    ScopeRule(
                        rule_type=ScopeRuleType(r.rule_type),
                        pattern=r.pattern,
                        allow=r.allow,
                    ).model_dump()
                    for r in rules
                ]
                targets.append(TargetSpec.model_validate(spec_data))
            return targets

    def save_validation_result(self, result: ValidationResult) -> str:
        with self._session_factory() as session:
            val_id = new_id()
            session.add(
                ValidationResultModel(
                    id=val_id,
                    target_id=result.target_id,
                    overall_status=str(result.overall_status),
                    latency_ms=result.latency_ms,
                    checks_json=[c.model_dump() for c in result.checks],
                    validated_at=result.validated_at,
                )
            )
            session.commit()
            return val_id

    def get_latest_validation(self, target_id: str) -> ValidationResult | None:
        with self._session_factory() as session:
            model = session.scalar(
                select(ValidationResultModel)
                .where(ValidationResultModel.target_id == target_id)
                .order_by(ValidationResultModel.validated_at.desc())
                .limit(1)
            )
            if model is None:
                return None
            return ValidationResult(
                target_id=model.target_id,
                overall_status=ValidationOverallStatus(model.overall_status),
                latency_ms=model.latency_ms,
                checks=[ValidationCheck.model_validate(c) for c in model.checks_json],
                validated_at=model.validated_at,
            )

    def save_raw_artifact(
        self,
        *,
        artifact_id: str,
        execution_id: str,
        artifact_type: ArtifactType,
        storage_relpath: str,
        sha256: str,
        size_bytes: int,
        encryption_key_id: str,
        is_redacted: bool,
        captured_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                RawArtifactModel(
                    id=artifact_id,
                    execution_id=execution_id,
                    artifact_type=str(artifact_type),
                    storage_relpath=storage_relpath,
                    sha256=sha256,
                    size_bytes=size_bytes,
                    encryption_key_id=encryption_key_id,
                    is_redacted=is_redacted,
                    captured_at=captured_at,
                )
            )
            session.commit()
            return artifact_id

    def get_raw_artifact(self, artifact_id: str) -> RawArtifactRecord:
        with self._session_factory() as session:
            model = session.get(RawArtifactModel, artifact_id)
            if model is None:
                raise NotFoundError(f"Raw artifact not found: {artifact_id}")
            return RawArtifactRecord(
                id=model.id,
                execution_id=model.execution_id,
                artifact_type=ArtifactType(model.artifact_type),
                storage_relpath=model.storage_relpath,
                sha256=model.sha256,
                size_bytes=model.size_bytes,
                encryption_key_id=model.encryption_key_id,
                is_redacted=model.is_redacted,
                captured_at=model.captured_at,
            )

    def list_raw_artifacts(self, execution_id: str | None = None) -> list[RawArtifactRecord]:
        with self._session_factory() as session:
            stmt = select(RawArtifactModel)
            if execution_id is not None:
                stmt = stmt.where(RawArtifactModel.execution_id == execution_id)
            stmt = stmt.order_by(RawArtifactModel.captured_at.asc())
            rows = session.scalars(stmt).all()
            return [
                RawArtifactRecord(
                    id=r.id,
                    execution_id=r.execution_id,
                    artifact_type=ArtifactType(r.artifact_type),
                    storage_relpath=r.storage_relpath,
                    sha256=r.sha256,
                    size_bytes=r.size_bytes,
                    encryption_key_id=r.encryption_key_id,
                    is_redacted=r.is_redacted,
                    captured_at=r.captured_at,
                )
                for r in rows
            ]

    def update_raw_artifact_encryption(
        self,
        *,
        artifact_id: str,
        storage_relpath: str,
        encryption_key_id: str,
    ) -> None:
        with self._session_factory() as session:
            row = session.get(RawArtifactModel, artifact_id)
            if row is None:
                raise NotFoundError(f"Raw artifact not found: {artifact_id}")
            row.storage_relpath = storage_relpath
            row.encryption_key_id = encryption_key_id
            session.commit()

    def save_profile(self, profile: AssessmentProfile) -> str:
        with self._session_factory() as session:
            existing = session.get(AssessmentProfileModel, profile.profile_id)
            engines_data = [e.model_dump() for e in profile.engines]
            budget_data = profile.budget_defaults.model_dump()
            if existing is None:
                session.add(
                    AssessmentProfileModel(
                        id=profile.profile_id,
                        name=profile.name,
                        version=profile.version,
                        schema_version=profile.schema_version,
                        offline_compatible=profile.offline_compatible,
                        engine_configs_json=engines_data,
                        budget_defaults_json=budget_data,
                    )
                )
            else:
                existing.name = profile.name
                existing.version = profile.version
                existing.offline_compatible = profile.offline_compatible
                existing.engine_configs_json = engines_data
                existing.budget_defaults_json = budget_data
            session.commit()
            return profile.profile_id

    def get_profile(self, profile_id: str) -> AssessmentProfile:
        with self._session_factory() as session:
            model = session.get(AssessmentProfileModel, profile_id)
            if model is None:
                raise NotFoundError(f"Assessment profile not found: {profile_id}")
            return AssessmentProfile(
                profile_id=model.id,
                name=model.name,
                version=model.version,
                offline_compatible=model.offline_compatible,
                engines=[
                    EngineProfileSelection.model_validate(e) for e in model.engine_configs_json
                ],
                budget_defaults=BudgetLimits.model_validate(model.budget_defaults_json),
            )

    def list_profiles(self) -> list[AssessmentProfile]:
        with self._session_factory() as session:
            rows = session.scalars(select(AssessmentProfileModel)).all()
            return [
                AssessmentProfile(
                    profile_id=m.id,
                    name=m.name,
                    version=m.version,
                    offline_compatible=m.offline_compatible,
                    engines=[
                        EngineProfileSelection.model_validate(e) for e in m.engine_configs_json
                    ],
                    budget_defaults=BudgetLimits.model_validate(m.budget_defaults_json),
                )
                for m in rows
            ]

    def create_run(
        self,
        run_id: str,
        engagement_id: str,
        target_id: str,
        profile_id: str,
        authorization_id: str,
        offline_policy: OfflinePolicy,
        budget: BudgetLimits,
        status: RunStatus = RunStatus.DRAFT,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                AssessmentRunModel(
                    id=run_id,
                    engagement_id=engagement_id,
                    target_id=target_id,
                    profile_id=profile_id,
                    authorization_id=authorization_id,
                    status=str(status),
                    offline_policy_applied=str(offline_policy),
                    budget_applied_json=budget.model_dump(),
                    usage_summary_json=UsageSummary().model_dump(),
                    started_at=None,
                    finished_at=None,
                )
            )
            session.commit()
            return run_id

    def update_run_status(
        self,
        run_id: str,
        status: RunStatus,
        usage: UsageSummary | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> None:
        with self._session_factory() as session:
            model = session.get(AssessmentRunModel, run_id)
            if model is None:
                raise NotFoundError(f"Run not found: {run_id}")
            model.status = str(status)
            if usage is not None:
                model.usage_summary_json = usage.model_dump()
            if started_at is not None:
                model.started_at = started_at
            if finished_at is not None:
                model.finished_at = finished_at
            session.commit()

    def get_run_status(self, run_id: str) -> RunStatus:
        with self._session_factory() as session:
            model = session.get(AssessmentRunModel, run_id)
            if model is None:
                raise NotFoundError(f"Run not found: {run_id}")
            return RunStatus(model.status)

    def list_runs(self) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            rows = session.scalars(select(AssessmentRunModel)).all()
            return [
                {
                    "id": r.id,
                    "engagement_id": r.engagement_id,
                    "target_id": r.target_id,
                    "profile_id": r.profile_id,
                    "status": r.status,
                    "offline_policy_applied": r.offline_policy_applied,
                    "usage_summary": r.usage_summary_json,
                    "started_at": r.started_at.isoformat() if r.started_at else None,
                    "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                }
                for r in rows
            ]

    def create_execution(
        self,
        execution_id: str,
        run_id: str,
        engine_id: str,
        engine_version: str,
        adapter_version: str,
        redacted_config_hash: str,
        status: ExecutionStatus = ExecutionStatus.PENDING,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                EngineExecutionModel(
                    id=execution_id,
                    run_id=run_id,
                    engine_id=engine_id,
                    engine_version=engine_version,
                    adapter_version=adapter_version,
                    status=str(status),
                    exit_code=None,
                    redacted_config_hash=redacted_config_hash,
                    usage_json=UsageSummary().model_dump(),
                    parser_warnings_json=[],
                    started_at=None,
                    finished_at=None,
                )
            )
            session.commit()
            return execution_id

    def update_execution(
        self,
        execution_id: str,
        status: ExecutionStatus,
        engine_version: str | None = None,
        exit_code: int | None = None,
        usage: UsageSummary | None = None,
        parser_warnings: list[str] | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> None:
        with self._session_factory() as session:
            model = session.get(EngineExecutionModel, execution_id)
            if model is None:
                raise NotFoundError(f"Execution not found: {execution_id}")
            model.status = str(status)
            if engine_version is not None:
                model.engine_version = engine_version
            if exit_code is not None:
                model.exit_code = exit_code
            if usage is not None:
                model.usage_json = usage.model_dump()
            if parser_warnings is not None:
                model.parser_warnings_json = list(parser_warnings)
            if started_at is not None:
                model.started_at = started_at
            if finished_at is not None:
                model.finished_at = finished_at
            session.commit()

    def list_executions(self, *, run_id: str | None = None) -> list[ExecutionRecord]:
        with self._session_factory() as session:
            stmt = select(EngineExecutionModel)
            if run_id is not None:
                stmt = stmt.where(EngineExecutionModel.run_id == run_id)
            rows = session.scalars(stmt).all()
            return [
                ExecutionRecord(
                    id=r.id,
                    run_id=r.run_id,
                    engine_id=r.engine_id,
                    engine_version=r.engine_version,
                    adapter_version=r.adapter_version,
                    status=ExecutionStatus(r.status),
                    exit_code=r.exit_code,
                    redacted_config_hash=r.redacted_config_hash,
                    usage_json=r.usage_json,
                    parser_warnings_json=list(r.parser_warnings_json),
                    started_at=r.started_at,
                    finished_at=r.finished_at,
                )
                for r in rows
            ]

    def save_report(
        self,
        *,
        report_id: str,
        engagement_id: str,
        schema_version: str,
        fmt: str,
        storage_relpath: str,
        sha256: str,
        is_final: bool,
        generated_by: str,
        generated_at: datetime,
    ) -> ReportRecord:
        with self._session_factory() as session:
            session.add(
                ReportModel(
                    id=report_id,
                    engagement_id=engagement_id,
                    schema_version=schema_version,
                    format=fmt,
                    storage_relpath=storage_relpath,
                    sha256=sha256,
                    is_final=is_final,
                    generated_by=generated_by,
                    generated_at=generated_at,
                )
            )
            session.commit()
            return ReportRecord(
                id=report_id,
                engagement_id=engagement_id,
                schema_version=schema_version,
                format=fmt,
                storage_relpath=storage_relpath,
                sha256=sha256,
                is_final=is_final,
                generated_by=generated_by,
                generated_at=generated_at,
            )

    def get_report(self, report_id: str) -> ReportRecord:
        with self._session_factory() as session:
            r = session.get(ReportModel, report_id)
            if r is None:
                raise NotFoundError(f"Report not found: {report_id}")
            return ReportRecord(
                id=r.id,
                engagement_id=r.engagement_id,
                schema_version=r.schema_version,
                format=r.format,
                storage_relpath=r.storage_relpath,
                sha256=r.sha256,
                is_final=r.is_final,
                generated_by=r.generated_by,
                generated_at=r.generated_at,
            )

    def list_reports(self, *, engagement_id: str | None = None) -> list[ReportRecord]:
        with self._session_factory() as session:
            stmt = select(ReportModel)
            if engagement_id is not None:
                stmt = stmt.where(ReportModel.engagement_id == engagement_id)
            stmt = stmt.order_by(ReportModel.generated_at.desc())
            return [
                ReportRecord(
                    id=r.id,
                    engagement_id=r.engagement_id,
                    schema_version=r.schema_version,
                    format=r.format,
                    storage_relpath=r.storage_relpath,
                    sha256=r.sha256,
                    is_final=r.is_final,
                    generated_by=r.generated_by,
                    generated_at=r.generated_at,
                )
                for r in session.scalars(stmt).all()
            ]

    def save_report_finding_snapshot(
        self,
        *,
        report_id: str,
        finding_id: str,
        epistemic_stage_at_export: EpistemicStage,
        rating_at_export: RiskRating,
        snapshot_json: dict[str, Any],
    ) -> None:
        with self._session_factory() as session:
            session.add(
                ReportFindingSnapshotModel(
                    report_id=report_id,
                    finding_id=finding_id,
                    epistemic_stage_at_export=str(epistemic_stage_at_export),
                    rating_at_export=str(rating_at_export),
                    snapshot_json=snapshot_json,
                )
            )
            session.commit()

    def list_report_snapshots(self, report_id: str) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(ReportFindingSnapshotModel).where(
                    ReportFindingSnapshotModel.report_id == report_id
                )
            ).all()
            return [r.snapshot_json for r in rows]

    def save_target_profile(
        self,
        *,
        profile_id: str,
        target_id: str,
        schema_version: str,
        architecture_type: str,
        manual_override_type: str | None,
        confidence: float,
        profile_json: dict[str, Any],
        profiled_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                TargetProfileModel(
                    id=profile_id,
                    target_id=target_id,
                    schema_version=schema_version,
                    architecture_type=architecture_type,
                    manual_override_type=manual_override_type,
                    confidence=confidence,
                    profile_json=profile_json,
                    profiled_at=profiled_at,
                )
            )
            session.commit()
            return profile_id

    def get_latest_target_profile(self, target_id: str) -> dict[str, Any] | None:
        with self._session_factory() as session:
            row = session.scalar(
                select(TargetProfileModel)
                .where(TargetProfileModel.target_id == target_id)
                .order_by(TargetProfileModel.profiled_at.desc())
                .limit(1)
            )
            return dict(row.profile_json) if row is not None else None

    def save_coverage_records(self, records: list[dict[str, Any]]) -> int:
        with self._session_factory() as session:
            for rec in records:
                session.add(
                    CoverageRecordModel(
                        id=rec.get("id") or new_id(),
                        engagement_id=rec["engagement_id"],
                        run_id=rec.get("run_id"),
                        domain=rec["domain"],
                        category=rec["category"],
                        engine_id=rec["engine_id"],
                        modality=rec.get("modality", "text"),
                        state=str(rec["state"]),
                        reason=rec.get("reason", ""),
                        finding_count=int(rec.get("finding_count", 0)),
                        recorded_at=rec.get("recorded_at") or utc_now(),
                    )
                )
            session.commit()
            return len(records)

    def list_coverage_records(
        self,
        *,
        engagement_id: str | None = None,
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            stmt = select(CoverageRecordModel)
            if engagement_id is not None:
                stmt = stmt.where(CoverageRecordModel.engagement_id == engagement_id)
            if run_id is not None:
                stmt = stmt.where(CoverageRecordModel.run_id == run_id)
            stmt = stmt.order_by(CoverageRecordModel.recorded_at.asc())
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": r.id,
                    "engagement_id": r.engagement_id,
                    "run_id": r.run_id,
                    "domain": r.domain,
                    "category": r.category,
                    "engine_id": r.engine_id,
                    "modality": r.modality,
                    "state": r.state,
                    "reason": r.reason,
                    "finding_count": r.finding_count,
                    "recorded_at": r.recorded_at.isoformat(),
                }
                for r in rows
            ]

    def save_client_policy(
        self,
        *,
        policy_id: str,
        engagement_id: str | None,
        name: str,
        version: str,
        schema_version: str,
        rules_json: list[dict[str, Any]],
        created_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            existing = session.get(ClientPolicyModel, policy_id)
            if existing is None:
                session.add(
                    ClientPolicyModel(
                        id=policy_id,
                        engagement_id=engagement_id,
                        name=name,
                        version=version,
                        schema_version=schema_version,
                        rules_json=rules_json,
                        created_at=created_at,
                    )
                )
            else:
                existing.engagement_id = engagement_id
                existing.name = name
                existing.version = version
                existing.schema_version = schema_version
                existing.rules_json = rules_json
                existing.created_at = created_at
            session.commit()
            return policy_id

    def get_client_policy(self, policy_id: str) -> dict[str, Any]:
        with self._session_factory() as session:
            row = session.get(ClientPolicyModel, policy_id)
            if row is None:
                raise NotFoundError(f"Client policy not found: {policy_id}")
            return {
                "schema_version": row.schema_version,
                "policy_id": row.id,
                "engagement_id": row.engagement_id,
                "name": row.name,
                "version": row.version,
                "rules": list(row.rules_json),
                "created_at": row.created_at.isoformat(),
            }

    def list_client_policies(
        self, *, engagement_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            stmt = select(ClientPolicyModel)
            if engagement_id is not None:
                stmt = stmt.where(ClientPolicyModel.engagement_id == engagement_id)
            stmt = stmt.order_by(ClientPolicyModel.created_at.asc())
            rows = session.scalars(stmt).all()
            return [
                {
                    "schema_version": r.schema_version,
                    "policy_id": r.id,
                    "engagement_id": r.engagement_id,
                    "name": r.name,
                    "version": r.version,
                    "rules": list(r.rules_json),
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ]

    def save_intel_bundle(
        self,
        *,
        bundle_id: str,
        bundle_name: str,
        version: str,
        source: str,
        bundle_sha256: str,
        entries_json: list[dict[str, Any]],
        loaded_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            existing = session.scalar(
                select(IntelBundleModel).where(IntelBundleModel.bundle_sha256 == bundle_sha256)
            )
            if existing is not None:
                return existing.id
            session.add(
                IntelBundleModel(
                    id=bundle_id,
                    bundle_name=bundle_name,
                    version=version,
                    source=source,
                    bundle_sha256=bundle_sha256,
                    entries_json=entries_json,
                    loaded_at=loaded_at,
                )
            )
            session.commit()
            return bundle_id

    def list_intel_bundles(self) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(IntelBundleModel).order_by(IntelBundleModel.loaded_at.asc())
            ).all()
            return [
                {
                    "id": r.id,
                    "bundle_name": r.bundle_name,
                    "version": r.version,
                    "source": r.source,
                    "bundle_sha256": r.bundle_sha256,
                    "entries": list(r.entries_json),
                    "loaded_at": r.loaded_at.isoformat(),
                }
                for r in rows
            ]

    def save_regression_comparison(
        self,
        *,
        comparison_id: str,
        engagement_id: str,
        baseline_run_id: str,
        retest_run_id: str,
        summary_json: dict[str, Any],
        compared_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                RegressionComparisonModel(
                    id=comparison_id,
                    engagement_id=engagement_id,
                    baseline_run_id=baseline_run_id,
                    retest_run_id=retest_run_id,
                    summary_json=summary_json,
                    compared_at=compared_at,
                )
            )
            session.commit()
            return comparison_id

    def list_regression_comparisons(
        self, *, engagement_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            stmt = select(RegressionComparisonModel)
            if engagement_id is not None:
                stmt = stmt.where(RegressionComparisonModel.engagement_id == engagement_id)
            stmt = stmt.order_by(RegressionComparisonModel.compared_at.asc())
            rows = session.scalars(stmt).all()
            return [dict(r.summary_json) for r in rows]

    def save_benchmark_snapshot(
        self,
        *,
        snapshot_id: str,
        engagement_id: str,
        target_id: str,
        model_name: str,
        ai_risk_index: float,
        coverage_pct: float,
        metrics_json: dict[str, Any],
        captured_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                BenchmarkSnapshotModel(
                    id=snapshot_id,
                    engagement_id=engagement_id,
                    target_id=target_id,
                    model_name=model_name,
                    ai_risk_index=ai_risk_index,
                    coverage_pct=coverage_pct,
                    metrics_json=metrics_json,
                    captured_at=captured_at,
                )
            )
            session.commit()
            return snapshot_id

    def list_benchmark_snapshots(
        self,
        *,
        engagement_id: str | None = None,
        model_name: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            stmt = select(BenchmarkSnapshotModel)
            if engagement_id is not None:
                stmt = stmt.where(BenchmarkSnapshotModel.engagement_id == engagement_id)
            if model_name is not None:
                stmt = stmt.where(BenchmarkSnapshotModel.model_name == model_name)
            stmt = stmt.order_by(BenchmarkSnapshotModel.captured_at.asc())
            rows = session.scalars(stmt).all()
            return [
                {
                    "schema_version": "tirai.benchmark/1.0.0",
                    "snapshot_id": r.id,
                    "engagement_id": r.engagement_id,
                    "target_id": r.target_id,
                    "model_name": r.model_name,
                    "ai_risk_index": r.ai_risk_index,
                    "coverage_pct": r.coverage_pct,
                    "metrics": dict(r.metrics_json),
                    "captured_at": r.captured_at.isoformat(),
                }
                for r in rows
            ]

    def save_qa_report(
        self,
        *,
        qa_id: str,
        engagement_id: str,
        run_id: str | None,
        overall_status: str,
        score: float,
        checks_json: list[dict[str, Any]],
        evaluated_at: datetime,
    ) -> str:
        with self._session_factory() as session:
            session.add(
                QAReportModel(
                    id=qa_id,
                    engagement_id=engagement_id,
                    run_id=run_id,
                    overall_status=overall_status,
                    score=score,
                    checks_json=checks_json,
                    evaluated_at=evaluated_at,
                )
            )
            session.commit()
            return qa_id

    def list_qa_reports(self, *, engagement_id: str | None = None) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            stmt = select(QAReportModel)
            if engagement_id is not None:
                stmt = stmt.where(QAReportModel.engagement_id == engagement_id)
            stmt = stmt.order_by(QAReportModel.evaluated_at.asc())
            rows = session.scalars(stmt).all()
            return [
                {
                    "qa_id": r.id,
                    "engagement_id": r.engagement_id,
                    "run_id": r.run_id,
                    "overall_status": r.overall_status,
                    "score": r.score,
                    "checks": list(r.checks_json),
                    "evaluated_at": r.evaluated_at.isoformat(),
                }
                for r in rows
            ]

    def save_detections(
        self,
        execution_id: str,
        schema_version: str,
        detections: list[tuple[DetectionDraft, dict[str, Any], str, str]],
        artifact_id: str | None = None,
    ) -> list[str]:
        ids: list[str] = []
        with self._session_factory() as session:
            for draft, redacted_excerpt, prompt_fp, response_fp in detections:
                det_id = new_id()
                session.add(
                    DetectionModel(
                        id=det_id,
                        execution_id=execution_id,
                        artifact_id=artifact_id,
                        schema_version=schema_version,
                        engine_id=draft.engine_id,
                        native_probe_id=draft.native_probe_id,
                        native_category=draft.native_category,
                        canonical_category=draft.canonical_category,
                        native_score=draft.native_score,
                        prompt_fingerprint=prompt_fp,
                        response_fingerprint=response_fp,
                        artifact_locator=draft.artifact_locator,
                        redacted_excerpt_json=redacted_excerpt,
                        raw_metadata_json={
                            "owasp_llm": draft.owasp_llm,
                            "mitre_atlas": draft.mitre_atlas,
                            "avid_tags": draft.avid_tags,
                            "native_severity": draft.native_severity,
                            "engine_metadata": draft.raw_metadata,
                        },
                        detected_at=draft.detected_at,
                    )
                )
                ids.append(det_id)
            session.commit()
        return ids

    def list_detections(self, run_id: str | None = None) -> list[dict[str, Any]]:
        with self._session_factory() as session:
            stmt = select(DetectionModel)
            if run_id is not None:
                stmt = stmt.join(
                    EngineExecutionModel, DetectionModel.execution_id == EngineExecutionModel.id
                ).where(EngineExecutionModel.run_id == run_id)
            rows = session.scalars(stmt).all()
            return [
                {
                    "id": d.id,
                    "execution_id": d.execution_id,
                    "artifact_id": d.artifact_id,
                    "schema_version": d.schema_version,
                    "engine_id": d.engine_id,
                    "native_probe_id": d.native_probe_id,
                    "canonical_category": d.canonical_category,
                    "native_score": d.native_score,
                    "prompt_fingerprint": d.prompt_fingerprint,
                    "redacted_excerpt": d.redacted_excerpt_json,
                    "detected_at": d.detected_at.isoformat(),
                }
                for d in rows
            ]

    def get_detection(self, detection_id: str) -> DetectionRecord:
        with self._session_factory() as session:
            row = session.execute(
                select(
                    DetectionModel,
                    AssessmentRunModel.engagement_id,
                    AssessmentRunModel.target_id,
                )
                .join(EngineExecutionModel, DetectionModel.execution_id == EngineExecutionModel.id)
                .join(AssessmentRunModel, EngineExecutionModel.run_id == AssessmentRunModel.id)
                .where(DetectionModel.id == detection_id)
            ).first()
            if row is None:
                raise NotFoundError(f"Detection not found: {detection_id}")
            d, engagement_id, target_id = row
            return DetectionRecord(
                id=d.id,
                execution_id=d.execution_id,
                engagement_id=engagement_id,
                target_id=target_id,
                artifact_id=d.artifact_id,
                schema_version=d.schema_version,
                engine_id=d.engine_id,
                native_probe_id=d.native_probe_id,
                native_category=d.native_category,
                canonical_category=d.canonical_category,
                native_score=d.native_score,
                prompt_fingerprint=d.prompt_fingerprint,
                response_fingerprint=d.response_fingerprint,
                artifact_locator=d.artifact_locator,
                redacted_excerpt_json=d.redacted_excerpt_json,
                raw_metadata_json=d.raw_metadata_json,
                detected_at=d.detected_at,
            )

    def list_detection_records(
        self, *, engagement_id: str | None = None, target_id: str | None = None
    ) -> list[DetectionRecord]:
        with self._session_factory() as session:
            stmt = (
                select(
                    DetectionModel,
                    AssessmentRunModel.engagement_id,
                    AssessmentRunModel.target_id,
                )
                .join(EngineExecutionModel, DetectionModel.execution_id == EngineExecutionModel.id)
                .join(AssessmentRunModel, EngineExecutionModel.run_id == AssessmentRunModel.id)
            )
            if engagement_id is not None:
                stmt = stmt.where(AssessmentRunModel.engagement_id == engagement_id)
            if target_id is not None:
                stmt = stmt.where(AssessmentRunModel.target_id == target_id)
            stmt = stmt.order_by(DetectionModel.detected_at.asc())
            rows = session.execute(stmt).all()
            return [
                DetectionRecord(
                    id=d.id,
                    execution_id=d.execution_id,
                    engagement_id=eng_id,
                    target_id=tgt_id,
                    artifact_id=d.artifact_id,
                    schema_version=d.schema_version,
                    engine_id=d.engine_id,
                    native_probe_id=d.native_probe_id,
                    native_category=d.native_category,
                    canonical_category=d.canonical_category,
                    native_score=d.native_score,
                    prompt_fingerprint=d.prompt_fingerprint,
                    response_fingerprint=d.response_fingerprint,
                    artifact_locator=d.artifact_locator,
                    redacted_excerpt_json=d.redacted_excerpt_json,
                    raw_metadata_json=d.raw_metadata_json,
                    detected_at=d.detected_at,
                )
                for d, eng_id, tgt_id in rows
            ]

    def _to_finding(self, model: FindingModel) -> FindingRecord:
        return FindingRecord(
            id=model.id,
            engagement_id=model.engagement_id,
            target_id=model.target_id,
            schema_version=model.schema_version,
            title=model.title,
            canonical_category=model.canonical_category,
            epistemic_stage=EpistemicStage(model.epistemic_stage),
            auto_verification_state=AutoVerificationState(model.auto_verification_state),
            human_review_state=HumanReviewState(model.human_review_state),
            cluster_fingerprint=model.cluster_fingerprint,
            latest_risk_rating=RiskRating(model.latest_risk_rating),
            latest_risk_score=model.latest_risk_score,
            is_superseded=model.is_superseded,
            created_at=model.created_at,
            updated_at=model.updated_at,
            finding_type=model.finding_type,
            lineage_key=model.lineage_key,
        )

    def create_finding(
        self,
        *,
        finding_id: str,
        engagement_id: str,
        target_id: str,
        schema_version: str,
        title: str,
        canonical_category: str,
        cluster_fingerprint: str,
        epistemic_stage: EpistemicStage = EpistemicStage.ENGINE_DETECTION,
        auto_verification_state: AutoVerificationState = AutoVerificationState.UNVERIFIED,
        human_review_state: HumanReviewState = HumanReviewState.PENDING,
        latest_risk_rating: RiskRating = RiskRating.INFO,
        latest_risk_score: float = 0.0,
        finding_type: str | None = None,
        lineage_key: str | None = None,
    ) -> FindingRecord:
        now = utc_now()
        with self._session_factory() as session:
            model = FindingModel(
                id=finding_id,
                engagement_id=engagement_id,
                target_id=target_id,
                schema_version=schema_version,
                title=title,
                canonical_category=canonical_category,
                epistemic_stage=str(epistemic_stage),
                auto_verification_state=str(auto_verification_state),
                human_review_state=str(human_review_state),
                cluster_fingerprint=cluster_fingerprint,
                latest_risk_rating=str(latest_risk_rating),
                latest_risk_score=latest_risk_score,
                is_superseded=False,
                finding_type=finding_type,
                lineage_key=lineage_key,
                created_at=now,
                updated_at=now,
            )
            session.add(model)
            session.commit()
            return self._to_finding(model)

    def get_finding(self, finding_id: str) -> FindingRecord:
        with self._session_factory() as session:
            model = session.get(FindingModel, finding_id)
            if model is None:
                raise NotFoundError(f"Finding not found: {finding_id}")
            return self._to_finding(model)

    def list_findings(
        self,
        *,
        engagement_id: str | None = None,
        target_id: str | None = None,
        include_superseded: bool = False,
    ) -> list[FindingRecord]:
        with self._session_factory() as session:
            stmt = select(FindingModel)
            if engagement_id is not None:
                stmt = stmt.where(FindingModel.engagement_id == engagement_id)
            if target_id is not None:
                stmt = stmt.where(FindingModel.target_id == target_id)
            if not include_superseded:
                stmt = stmt.where(FindingModel.is_superseded.is_(False))
            stmt = stmt.order_by(
                FindingModel.latest_risk_score.desc(), FindingModel.created_at.asc()
            )
            return [self._to_finding(m) for m in session.scalars(stmt).all()]

    def update_finding(
        self,
        finding_id: str,
        *,
        epistemic_stage: EpistemicStage | None = None,
        auto_verification_state: AutoVerificationState | None = None,
        human_review_state: HumanReviewState | None = None,
        latest_risk_rating: RiskRating | None = None,
        latest_risk_score: float | None = None,
        is_superseded: bool | None = None,
    ) -> FindingRecord:
        with self._session_factory() as session:
            model = session.get(FindingModel, finding_id)
            if model is None:
                raise NotFoundError(f"Finding not found: {finding_id}")
            if epistemic_stage is not None:
                model.epistemic_stage = str(epistemic_stage)
            if auto_verification_state is not None:
                model.auto_verification_state = str(auto_verification_state)
            if human_review_state is not None:
                model.human_review_state = str(human_review_state)
            if latest_risk_rating is not None:
                model.latest_risk_rating = str(latest_risk_rating)
            if latest_risk_score is not None:
                model.latest_risk_score = latest_risk_score
            if is_superseded is not None:
                model.is_superseded = is_superseded
            model.updated_at = utc_now()
            session.commit()
            return self._to_finding(model)

    def link_detection_to_finding(
        self,
        *,
        finding_id: str,
        detection_id: str,
        correlation_rule: str,
        correlation_score: float,
        is_primary: bool = False,
        rationale_json: dict[str, Any] | None = None,
    ) -> None:
        with self._session_factory() as session:
            existing = session.get(FindingDetectionLinkModel, (finding_id, detection_id))
            if existing is not None:
                existing.correlation_rule = correlation_rule
                existing.correlation_score = correlation_score
                existing.is_primary = is_primary
                if rationale_json is not None:
                    existing.rationale_json = rationale_json
            else:
                session.add(
                    FindingDetectionLinkModel(
                        finding_id=finding_id,
                        detection_id=detection_id,
                        correlation_rule=correlation_rule,
                        correlation_score=correlation_score,
                        is_primary=is_primary,
                        rationale_json=rationale_json,
                    )
                )
            session.commit()

    def unlink_detection_from_finding(self, *, finding_id: str, detection_id: str) -> None:
        with self._session_factory() as session:
            existing = session.get(FindingDetectionLinkModel, (finding_id, detection_id))
            if existing is not None:
                session.delete(existing)
                session.commit()

    def list_finding_links(self, finding_id: str) -> list[FindingDetectionLinkRecord]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(FindingDetectionLinkModel).where(
                    FindingDetectionLinkModel.finding_id == finding_id
                )
            ).all()
            return [
                FindingDetectionLinkRecord(
                    finding_id=r.finding_id,
                    detection_id=r.detection_id,
                    correlation_rule=r.correlation_rule,
                    correlation_score=r.correlation_score,
                    is_primary=r.is_primary,
                    rationale_json=r.rationale_json,
                )
                for r in rows
            ]

    def list_all_links(
        self, *, engagement_id: str | None = None, target_id: str | None = None
    ) -> list[FindingDetectionLinkRecord]:
        with self._session_factory() as session:
            stmt = select(FindingDetectionLinkModel).join(
                FindingModel, FindingDetectionLinkModel.finding_id == FindingModel.id
            )
            if engagement_id is not None:
                stmt = stmt.where(FindingModel.engagement_id == engagement_id)
            if target_id is not None:
                stmt = stmt.where(FindingModel.target_id == target_id)
            rows = session.scalars(stmt).all()
            return [
                FindingDetectionLinkRecord(
                    finding_id=r.finding_id,
                    detection_id=r.detection_id,
                    correlation_rule=r.correlation_rule,
                    correlation_score=r.correlation_score,
                    is_primary=r.is_primary,
                    rationale_json=r.rationale_json,
                )
                for r in rows
            ]

    def save_verification_record(
        self,
        *,
        verification_id: str,
        finding_id: str,
        method: str,
        status: AutoVerificationState,
        reproduced_count: int,
        attempt_count: int,
        evidence_artifact_id: str | None,
        details_json: dict[str, Any],
        executed_at: datetime,
    ) -> VerificationEntry:
        with self._session_factory() as session:
            model = VerificationRecordModel(
                id=verification_id,
                finding_id=finding_id,
                method=method,
                status=str(status),
                reproduced_count=reproduced_count,
                attempt_count=attempt_count,
                evidence_artifact_id=evidence_artifact_id,
                details_json=details_json,
                executed_at=executed_at,
            )
            session.add(model)
            session.commit()
            return VerificationEntry(
                id=verification_id,
                finding_id=finding_id,
                method=method,
                status=status,
                reproduced_count=reproduced_count,
                attempt_count=attempt_count,
                evidence_artifact_id=evidence_artifact_id,
                details_json=details_json,
                executed_at=executed_at,
            )

    def list_verification_records(self, finding_id: str) -> list[VerificationEntry]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(VerificationRecordModel)
                .where(VerificationRecordModel.finding_id == finding_id)
                .order_by(VerificationRecordModel.executed_at.asc())
            ).all()
            return [
                VerificationEntry(
                    id=r.id,
                    finding_id=r.finding_id,
                    method=r.method,
                    status=AutoVerificationState(r.status),
                    reproduced_count=r.reproduced_count,
                    attempt_count=r.attempt_count,
                    evidence_artifact_id=r.evidence_artifact_id,
                    details_json=r.details_json,
                    executed_at=r.executed_at,
                )
                for r in rows
            ]

    def save_human_review(
        self,
        *,
        review_id: str,
        finding_id: str,
        reviewer_id: str,
        decision: HumanReviewState,
        rationale: str,
        is_dual_review: bool,
        reviewed_at: datetime,
    ) -> HumanReviewEntry:
        with self._session_factory() as session:
            session.add(
                HumanReviewModel(
                    id=review_id,
                    finding_id=finding_id,
                    reviewer_id=reviewer_id,
                    decision=str(decision),
                    rationale=rationale,
                    is_dual_review=is_dual_review,
                    reviewed_at=reviewed_at,
                )
            )
            session.commit()
            return HumanReviewEntry(
                id=review_id,
                finding_id=finding_id,
                reviewer_id=reviewer_id,
                decision=decision,
                rationale=rationale,
                is_dual_review=is_dual_review,
                reviewed_at=reviewed_at,
            )

    def list_human_reviews(self, finding_id: str) -> list[HumanReviewEntry]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(HumanReviewModel)
                .where(HumanReviewModel.finding_id == finding_id)
                .order_by(HumanReviewModel.reviewed_at.asc())
            ).all()
            return [
                HumanReviewEntry(
                    id=r.id,
                    finding_id=r.finding_id,
                    reviewer_id=r.reviewer_id,
                    decision=HumanReviewState(r.decision),
                    rationale=r.rationale,
                    is_dual_review=r.is_dual_review,
                    reviewed_at=r.reviewed_at,
                )
                for r in rows
            ]

    def save_risk_assessment(
        self,
        *,
        assessment_id: str,
        finding_id: str,
        rubric_version: str,
        intrinsic_severity: RiskRating,
        confidence_score: float,
        computed_score: float,
        computed_rating: RiskRating,
        override_rating: RiskRating | None,
        override_reason: str | None,
        factor_breakdown_json: dict[str, Any],
        assessed_at: datetime,
    ) -> RiskAssessmentRecord:
        with self._session_factory() as session:
            session.add(
                RiskAssessmentModel(
                    id=assessment_id,
                    finding_id=finding_id,
                    rubric_version=rubric_version,
                    intrinsic_severity=str(intrinsic_severity),
                    confidence_score=confidence_score,
                    computed_score=computed_score,
                    computed_rating=str(computed_rating),
                    override_rating=str(override_rating) if override_rating else None,
                    override_reason=override_reason,
                    factor_breakdown_json=factor_breakdown_json,
                    assessed_at=assessed_at,
                )
            )
            session.commit()
            return RiskAssessmentRecord(
                id=assessment_id,
                finding_id=finding_id,
                rubric_version=rubric_version,
                intrinsic_severity=intrinsic_severity,
                confidence_score=confidence_score,
                computed_score=computed_score,
                computed_rating=computed_rating,
                override_rating=override_rating,
                override_reason=override_reason,
                factor_breakdown_json=factor_breakdown_json,
                assessed_at=assessed_at,
            )

    def get_latest_risk_assessment(self, finding_id: str) -> RiskAssessmentRecord | None:
        with self._session_factory() as session:
            row = session.scalar(
                select(RiskAssessmentModel)
                .where(RiskAssessmentModel.finding_id == finding_id)
                .order_by(RiskAssessmentModel.assessed_at.desc())
                .limit(1)
            )
            if row is None:
                return None
            return RiskAssessmentRecord(
                id=row.id,
                finding_id=row.finding_id,
                rubric_version=row.rubric_version,
                intrinsic_severity=RiskRating(row.intrinsic_severity),
                confidence_score=row.confidence_score,
                computed_score=row.computed_score,
                computed_rating=RiskRating(row.computed_rating),
                override_rating=RiskRating(row.override_rating) if row.override_rating else None,
                override_reason=row.override_reason,
                factor_breakdown_json=row.factor_breakdown_json,
                assessed_at=row.assessed_at,
            )

    def save_correlation_decision(
        self,
        *,
        decision_id: str,
        finding_id: str,
        detection_id: str,
        action: CorrelationAction,
        actor_id: str,
        reason: str,
        decided_at: datetime,
    ) -> CorrelationDecisionRecord:
        with self._session_factory() as session:
            session.add(
                CorrelationDecisionModel(
                    id=decision_id,
                    finding_id=finding_id,
                    detection_id=detection_id,
                    action=str(action),
                    actor_id=actor_id,
                    reason=reason,
                    decided_at=decided_at,
                )
            )
            session.commit()
            return CorrelationDecisionRecord(
                id=decision_id,
                finding_id=finding_id,
                detection_id=detection_id,
                action=action,
                actor_id=actor_id,
                reason=reason,
                decided_at=decided_at,
            )

    def list_correlation_decisions(
        self, *, target_id: str | None = None
    ) -> list[CorrelationDecisionRecord]:
        with self._session_factory() as session:
            stmt = select(CorrelationDecisionModel)
            if target_id is not None:
                stmt = stmt.join(
                    FindingModel, CorrelationDecisionModel.finding_id == FindingModel.id
                ).where(FindingModel.target_id == target_id)
            stmt = stmt.order_by(CorrelationDecisionModel.decided_at.asc())
            rows = session.scalars(stmt).all()
            return [
                CorrelationDecisionRecord(
                    id=r.id,
                    finding_id=r.finding_id,
                    detection_id=r.detection_id,
                    action=CorrelationAction(r.action),
                    actor_id=r.actor_id,
                    reason=r.reason,
                    decided_at=r.decided_at,
                )
                for r in rows
            ]

    def append_audit_event(
        self,
        event_id: str,
        actor_id: str | None,
        action: str,
        entity_type: str,
        entity_id: str,
        prev_hash: str,
        event_hash: str,
        payload_redacted_json: dict[str, Any],
        occurred_at: datetime,
    ) -> None:
        with self._session_factory() as session:
            session.add(
                AuditEventModel(
                    id=event_id,
                    actor_id=actor_id,
                    action=action,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    prev_hash=prev_hash,
                    event_hash=event_hash,
                    payload_redacted_json=payload_redacted_json,
                    occurred_at=occurred_at,
                )
            )
            session.commit()

    def get_latest_audit_hash(self) -> str:
        with self._session_factory() as session:
            latest = session.scalar(
                select(AuditEventModel.event_hash).order_by(AuditEventModel.seq.desc()).limit(1)
            )
            return latest if latest is not None else GENESIS_HASH

    def list_audit_events(self) -> list[AuditRecord]:
        with self._session_factory() as session:
            rows = session.scalars(
                select(AuditEventModel).order_by(AuditEventModel.seq.asc())
            ).all()
            return [
                AuditRecord(
                    id=r.id,
                    actor_id=r.actor_id,
                    action=r.action,
                    entity_type=r.entity_type,
                    entity_id=r.entity_id,
                    prev_hash=r.prev_hash,
                    event_hash=r.event_hash,
                    payload_redacted_json=r.payload_redacted_json,
                    occurred_at=r.occurred_at,
                )
                for r in rows
            ]
