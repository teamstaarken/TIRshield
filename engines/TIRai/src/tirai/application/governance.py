"""Pre-flight governance gate enforcing authorization, scope, budgets, and offline policy."""

from datetime import datetime

from tirai.application.scope_utils import compute_scope_hash
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import EngineCapabilityManifest
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import AuthorizationStatus, OfflinePolicy
from tirai.domain.exceptions import (
    AuthorizationError,
    BudgetExceededError,
    IncompatibleEngineError,
    OfflinePolicyError,
)
from tirai.domain.time import ensure_utc, utc_now
from tirai.ports.repositories import AuthorizationRecord
from tirai.ports.security import AuditLogger, ScopeGuard


class GovernanceService:
    """Fail-closed gate executed prior to every assessment run."""

    def __init__(self, scope_guard: ScopeGuard, audit_logger: AuditLogger) -> None:
        self._scope_guard = scope_guard
        self._audit = audit_logger

    def enforce_preflight(
        self,
        *,
        actor_id: str | None,
        run_id: str,
        engagement_id: str,
        authorization: AuthorizationRecord,
        target: TargetSpec,
        profile: AssessmentProfile,
        offline_policy: OfflinePolicy,
        requested_budget: BudgetLimits,
        selected_manifests: list[tuple[EngineProfileSelection, EngineCapabilityManifest]],
        now: datetime | None = None,
    ) -> list[str]:
        """Validate authorization, budget, scope/SSRF, offline policy, and engine compatibility.

        Returns resolved target IPs checked for audit traceability.
        """
        check_time = ensure_utc(now or utc_now())
        try:
            self._check_authorization(
                authorization=authorization,
                engagement_id=engagement_id,
                target=target,
                check_time=check_time,
                selected_engine_ids=[sel.engine_id for sel, _ in selected_manifests],
            )
            budget_violations = requested_budget.exceeds(authorization.budget_limits)
            if budget_violations:
                raise BudgetExceededError(
                    "Requested execution budget exceeds authorization ceiling: "
                    + "; ".join(budget_violations)
                )
            resolved_ips = self._scope_guard.check_target(target, offline_policy)
            self._check_engine_compatibility(
                target=target,
                offline_policy=offline_policy,
                profile=profile,
                selected_manifests=selected_manifests,
            )
        except Exception as exc:
            self._audit.record(
                actor_id=actor_id,
                action="preflight.blocked",
                entity_type="assessment_run",
                entity_id=run_id,
                payload={
                    "engagement_id": engagement_id,
                    "target_id": target.target_id,
                    "authorization_id": authorization.id,
                    "offline_policy": str(offline_policy),
                    "reason": str(exc),
                    "error_type": type(exc).__name__,
                },
            )
            raise

        self._audit.record(
            actor_id=actor_id,
            action="preflight.approved",
            entity_type="assessment_run",
            entity_id=run_id,
            payload={
                "engagement_id": engagement_id,
                "target_id": target.target_id,
                "authorization_id": authorization.id,
                "offline_policy": str(offline_policy),
                "resolved_ips": resolved_ips,
                "engines": [sel.engine_id for sel, _ in selected_manifests],
                "budget": requested_budget.model_dump(),
            },
        )
        return resolved_ips

    def _check_authorization(
        self,
        *,
        authorization: AuthorizationRecord,
        engagement_id: str,
        target: TargetSpec,
        check_time: datetime,
        selected_engine_ids: list[str],
    ) -> None:
        if authorization.engagement_id != engagement_id:
            raise AuthorizationError("Authorization record does not belong to this engagement")
        if authorization.status != AuthorizationStatus.ACTIVE:
            raise AuthorizationError(
                f"Authorization {authorization.reference_number!r} is not active "
                f"(status={authorization.status})"
            )
        valid_from = ensure_utc(authorization.valid_from)
        valid_until = ensure_utc(authorization.valid_until)
        if check_time < valid_from or check_time > valid_until:
            raise AuthorizationError(
                f"Authorization {authorization.reference_number!r} is outside validity window "
                f"[{valid_from.isoformat()}, {valid_until.isoformat()}]"
            )
        # D1 fix: enforce cryptographic binding between Authorization and TargetSpec scope.
        expected_scope_hash = compute_scope_hash(target)
        if authorization.scope_hash != expected_scope_hash:
            raise AuthorizationError(
                f"Target scope drift detected: authorization {authorization.reference_number!r} "
                f"scope_hash ({authorization.scope_hash[:12]}...) does not match current target "
                f"({expected_scope_hash[:12]}...)"
            )
        if not selected_engine_ids:
            raise IncompatibleEngineError("Assessment profile enables zero engines")
        approved = set(authorization.approved_engines)
        unapproved = sorted(eid for eid in selected_engine_ids if eid not in approved)
        if unapproved:
            raise AuthorizationError(
                f"Engine(s) not approved by authorization {authorization.reference_number!r}: "
                f"{unapproved}"
            )

    def _check_engine_compatibility(
        self,
        *,
        target: TargetSpec,
        offline_policy: OfflinePolicy,
        profile: AssessmentProfile,
        selected_manifests: list[tuple[EngineProfileSelection, EngineCapabilityManifest]],
    ) -> None:
        if offline_policy == OfflinePolicy.OFFLINE_STRICT and not profile.offline_compatible:
            raise OfflinePolicyError(
                f"Profile {profile.name!r} is not marked offline_compatible under offline_strict"
            )
        for selection, manifest in selected_manifests:
            if target.protocol not in manifest.supported_protocols:
                raise IncompatibleEngineError(
                    f"Engine {manifest.engine_id!r} does not support protocol {target.protocol}"
                )
            if offline_policy not in manifest.supported_offline_modes:
                raise OfflinePolicyError(
                    f"Engine {manifest.engine_id!r} does not support policy {offline_policy}"
                )
            if offline_policy == OfflinePolicy.OFFLINE_STRICT:
                if selection.requires_remote_inference:
                    raise OfflinePolicyError(
                        f"Engine selection {manifest.engine_id!r} requires remote inference, "
                        "which is blocked under offline_strict"
                    )
                remote_cats = sorted(
                    cat for cat in selection.categories if cat in manifest.remote_only_categories
                )
                if remote_cats:
                    raise OfflinePolicyError(
                        f"Engine {manifest.engine_id!r} category/categories {remote_cats} require "
                        "remote inference and are blocked under offline_strict"
                    )
