"""Application service managing targets and non-destructive connectivity validation."""

from datetime import timedelta

from tirai.contracts.target import TargetSpec, ValidationResult
from tirai.domain.enums import OfflinePolicy, ValidationOverallStatus
from tirai.domain.exceptions import ValidationRequiredError
from tirai.domain.time import ensure_utc, utc_now
from tirai.ports.connectivity import ConnectivityProbe
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


class TargetService:
    """Handles target registration, validation persistence, and freshness checks."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        probe: ConnectivityProbe,
        audit_logger: AuditLogger,
    ) -> None:
        self._uow = uow
        self._probe = probe
        self._audit = audit_logger

    def register_target(
        self, *, actor_id: str | None, engagement_id: str, target: TargetSpec
    ) -> str:
        target_id = self._uow.save_target(engagement_id, target)
        self._audit.record(
            actor_id=actor_id,
            action="target.saved",
            entity_type="target",
            entity_id=target_id,
            payload={
                "engagement_id": engagement_id,
                "protocol": str(target.protocol),
                "base_url": target.base_url,
                "model_name": target.model_name,
                "auth_type": str(target.auth_type),
                "tls_verify": target.tls_verify,
            },
        )
        return target_id

    def validate_target(
        self,
        *,
        actor_id: str | None,
        target_id: str,
        offline_policy: OfflinePolicy,
    ) -> ValidationResult:
        target = self._uow.get_target(target_id)
        result = self._probe.validate(target, offline_policy)
        self._uow.save_validation_result(result)
        self._audit.record(
            actor_id=actor_id,
            action="target.validated",
            entity_type="target",
            entity_id=target_id,
            payload={
                "overall_status": str(result.overall_status),
                "latency_ms": result.latency_ms,
                "offline_policy": str(offline_policy),
                "check_count": len(result.checks),
            },
        )
        return result

    def assert_recent_validation(self, target_id: str, max_age_hours: int = 24) -> ValidationResult:
        latest = self._uow.get_latest_validation(target_id)
        if latest is None:
            raise ValidationRequiredError(
                f"Target {target_id!r} has no connectivity/authentication validation record"
            )
        if latest.overall_status == ValidationOverallStatus.FAIL:
            raise ValidationRequiredError(
                f"Latest connectivity validation for target {target_id!r} failed"
            )
        age = utc_now() - ensure_utc(latest.validated_at)
        if age > timedelta(hours=max_age_hours):
            raise ValidationRequiredError(
                f"Latest validation for target {target_id!r} is stale "
                f"(age={int(age.total_seconds() // 60)}m > {max_age_hours}h)"
            )
        return latest
