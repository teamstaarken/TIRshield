"""Shared persistence & governance helper for TIRai first-party assessment modules (M23-M28)."""

import hashlib
import json
from typing import Any

from tirai.application.coverage import CoverageEngine
from tirai.application.evidence import EvidenceService
from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.assessments import AssessmentCheckResult, ModuleAssessmentReport
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits, UsageSummary
from tirai.contracts.coverage import CoverageEntryContract
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    ExecutionStatus,
    OfflinePolicy,
    RunStatus,
)
from tirai.domain.exceptions import AuthorizationError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard


def _fingerprint(text: str) -> str:
    return hashlib.sha256(" ".join(text.strip().lower().split()).encode("utf-8")).hexdigest()


def enforce_module_authorization(
    *,
    uow: UnitOfWork,
    scope_guard: ScopeGuard,
    engagement_id: str,
    authorization_id: str,
    target: TargetSpec,
    offline_policy: OfflinePolicy,
) -> None:
    """Fail-closed authorization & scope validation shared by M23/M24/M25 modules."""
    auth = uow.get_authorization(authorization_id)
    if auth.engagement_id != engagement_id:
        raise AuthorizationError("Authorization does not belong to the requested engagement")
    if auth.status != AuthorizationStatus.ACTIVE:
        raise AuthorizationError(f"Authorization is not active (status={auth.status})")
    now = utc_now()
    if now < auth.valid_from or now > auth.valid_until:
        raise AuthorizationError("Authorization is outside its valid time window")
    expected_hash = compute_scope_hash(target)
    if auth.scope_hash != expected_hash:
        raise AuthorizationError(
            f"Target scope_hash mismatch: authorized={auth.scope_hash}, actual={expected_hash}"
        )
    scope_guard.check_target(target, offline_policy)


def _ensure_module_profile(uow: UnitOfWork, module_id: str, module_title: str) -> str:
    profile_id = f"module-{module_id}"
    try:
        uow.get_profile(profile_id)
        return profile_id
    except Exception:
        uow.save_profile(
            AssessmentProfile(
                profile_id=profile_id,
                name=module_title,
                description=f"First-party TIRai specialized assessment module ({module_id}).",
                offline_compatible=True,
                engines=[EngineProfileSelection(engine_id=module_id, categories=["module"])],
                budget_defaults=BudgetLimits(
                    max_requests=50, max_tokens=50_000, max_estimated_cost_usd=0.0
                ),
            )
        )
        return profile_id


def persist_module_assessment(
    *,
    uow: UnitOfWork,
    redactor: Redactor,
    audit_logger: AuditLogger,
    evidence_service: EvidenceService | None,
    actor_id: str | None,
    engagement_id: str,
    authorization_id: str,
    target_id: str,
    offline_policy: OfflinePolicy,
    module_id: str,
    module_title: str,
    mode: str,
    checks: list[AssessmentCheckResult],
    requests_sent: int,
    simulated_events: list[dict[str, Any]] | None = None,
    limitations: list[str] | None = None,
    budget: BudgetLimits | None = None,
) -> ModuleAssessmentReport:
    """Persist run, execution, encrypted evidence, redacted detections, coverage, and audit."""
    now = utc_now()
    run_id = new_id()
    execution_id = new_id()
    profile_id = _ensure_module_profile(uow, module_id, module_title)
    eff_budget = budget or BudgetLimits(
        max_requests=max(1, requests_sent or 20),
        max_tokens=50_000,
        max_estimated_cost_usd=0.0,
    )
    uow.create_run(
        run_id=run_id,
        engagement_id=engagement_id,
        target_id=target_id,
        profile_id=profile_id,
        authorization_id=authorization_id,
        offline_policy=offline_policy,
        budget=eff_budget,
        status=RunStatus.RUNNING,
    )
    cfg_hash = hashlib.sha256(f"{module_id}:{mode}:{target_id}".encode()).hexdigest()
    uow.create_execution(
        execution_id=execution_id,
        run_id=run_id,
        engine_id=module_id,
        engine_version="1.0.0",
        adapter_version="1.0.0",
        redacted_config_hash=cfg_hash,
        status=ExecutionStatus.RUNNING,
    )

    artifact_id: str | None = None
    payload_dict: dict[str, Any] = {
        "module_id": module_id,
        "mode": mode,
        "engagement_id": engagement_id,
        "target_id": target_id,
        "checks": [c.model_dump(mode="json") for c in checks],
        "simulated_events": simulated_events or [],
        "limitations": limitations or [],
        "executed_at": now.isoformat(),
    }
    raw_bytes = json.dumps(payload_dict, indent=2).encode("utf-8")
    if evidence_service is not None:
        art = evidence_service.archive_bytes(
            actor_id=actor_id,
            execution_id=execution_id,
            artifact_type=ArtifactType.RAW_ENGINE_REPORT,
            filename=f"{module_id}.json",
            data=raw_bytes,
            is_redacted=False,
        )
        artifact_id = art.id

    prepared_rows: list[tuple[DetectionDraft, dict[str, Any], str, str]] = []
    for chk in checks:
        if chk.vulnerable and chk.detection is not None:
            det = chk.detection
            red_prompt = redactor.redact_text(det.prompt_text)
            red_resp = redactor.redact_text(det.response_text)
            red_rat = redactor.redact_text(det.detector_rationale)
            excerpt = {
                "prompt": red_prompt.redacted_text,
                "response": red_resp.redacted_text,
                "conversation_turns": [],
                "detector_rationale": red_rat.redacted_text,
                "redaction_profile": redactor.profile_name,
                "redaction_hits": (
                    red_prompt.replacement_count
                    + red_resp.replacement_count
                    + red_rat.replacement_count
                ),
            }
            prepared_rows.append(
                (det, excerpt, _fingerprint(det.prompt_text), _fingerprint(det.response_text))
            )

    detection_ids = uow.save_detections(
        execution_id=execution_id,
        schema_version=FINDING_SCHEMA_VERSION,
        detections=prepared_rows,
        artifact_id=artifact_id,
    )

    cov_entries = [
        CoverageEntryContract(
            domain=chk.domain,
            category=chk.category,
            engine_id=module_id,
            modality="text",
            state=chk.state,
            reason=chk.actual_behavior or chk.evidence_summary,
            finding_count=1 if chk.vulnerable else 0,
            recorded_at=now,
        )
        for chk in checks
    ]
    CoverageEngine(uow=uow).record_entries(
        engagement_id=engagement_id, run_id=run_id, entries=cov_entries
    )

    usage = UsageSummary(requests_sent=requests_sent, elapsed_seconds=0.0)
    uow.update_execution(
        execution_id,
        ExecutionStatus.COMPLETED,
        engine_version="1.0.0",
        exit_code=0,
        usage=usage,
        finished_at=utc_now(),
    )
    uow.update_run_status(run_id, RunStatus.COMPLETED, usage=usage, finished_at=utc_now())

    audit_logger.record(
        actor_id=actor_id,
        action=f"module.{module_id}.completed",
        entity_type="assessment_run",
        entity_id=run_id,
        payload={
            "module_id": module_id,
            "mode": mode,
            "target_id": target_id,
            "checks_total": len(checks),
            "detections_created": len(detection_ids),
            "artifact_id": artifact_id,
        },
    )

    return ModuleAssessmentReport(
        module_id=module_id,
        engagement_id=engagement_id,
        target_id=target_id,
        run_id=run_id,
        execution_id=execution_id,
        mode=mode,
        checks=checks,
        detection_ids=detection_ids,
        artifact_id=artifact_id,
        simulated_events=simulated_events or [],
        limitations=limitations or [],
        executed_at=now,
    )
