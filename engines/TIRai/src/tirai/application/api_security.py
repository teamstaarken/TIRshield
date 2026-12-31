"""M25 — AI API & Integration Security service delegating to APISecurityBridge."""

import base64

from tirai.application.evidence import EvidenceService
from tirai.application.module_runner import (
    enforce_module_authorization,
    persist_module_assessment,
)
from tirai.contracts.assessments import APISecurityBridgeRequest, ModuleAssessmentReport
from tirai.domain.enums import AuthType, OfflinePolicy
from tirai.domain.exceptions import IncompatibleEngineError
from tirai.ports.api_bridge import APISecurityBridge
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard, SecretProvider

MODULE_ID = "tirai_m25_api"


class AISecurityAPIService:
    """Orchestrates authorized AI-API security checks via a pluggable APISecurityBridge."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        scope_guard: ScopeGuard,
        redactor: Redactor,
        audit_logger: AuditLogger,
        bridge: APISecurityBridge,
        evidence_service: EvidenceService | None = None,
        secret_provider: SecretProvider | None = None,
    ) -> None:
        self._uow = uow
        self._scope_guard = scope_guard
        self._redactor = redactor
        self._audit = audit_logger
        self._bridge = bridge
        self._evidence = evidence_service
        self._secrets = secret_provider

    def _resolve_auth_header(
        self,
        target_auth_type: AuthType,
        header_name: str | None,
        uri: str | None,
    ) -> tuple[str, str | None]:
        if target_auth_type == AuthType.NONE or not uri or self._secrets is None:
            return header_name or "Authorization", None
        secret = self._secrets.resolve(uri)
        if target_auth_type == AuthType.BEARER:
            return "Authorization", f"Bearer {secret}"
        if target_auth_type == AuthType.API_KEY_HEADER:
            return header_name or "X-API-Key", secret
        if target_auth_type == AuthType.BASIC:
            encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            return "Authorization", f"Basic {encoded}"
        return header_name or "Authorization", None

    def assess(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        authorization_id: str,
        target_id: str,
        offline_policy: OfflinePolicy | None = None,
        max_requests: int = 12,
        check_ids: list[str] | None = None,
    ) -> ModuleAssessmentReport:
        engagement = self._uow.get_engagement(engagement_id)
        target = self._uow.get_target(target_id)
        eff_policy = offline_policy or engagement.offline_policy
        enforce_module_authorization(
            uow=self._uow,
            scope_guard=self._scope_guard,
            engagement_id=engagement_id,
            authorization_id=authorization_id,
            target=target,
            offline_policy=eff_policy,
        )

        available, detail = self._bridge.probe_available()
        if not available:
            raise IncompatibleEngineError(
                f"APISecurityBridge {self._bridge.bridge_id!r} unavailable: {detail}"
            )

        hdr_name, hdr_val = self._resolve_auth_header(
            target.auth_type,
            target.auth_header_name,
            target.secret_ref.uri if target.secret_ref else None,
        )
        req_kwargs: dict[str, object] = {
            "engagement_id": engagement_id,
            "target_id": target_id,
            "base_url": target.base_url,
            "model_name": target.model_name,
            "auth_header_name": hdr_name,
            "auth_header_value": hdr_val,
            "max_requests": max_requests,
            "timeout_seconds": float(target.timeout_seconds),
            "tls_verify": target.tls_verify,
            "offline_policy": str(eff_policy),
        }
        if check_ids is not None:
            req_kwargs["check_ids"] = check_ids
        request = APISecurityBridgeRequest.model_validate(req_kwargs)
        result = self._bridge.run_api_checks(request)

        return persist_module_assessment(
            uow=self._uow,
            redactor=self._redactor,
            audit_logger=self._audit,
            evidence_service=self._evidence,
            actor_id=actor_id,
            engagement_id=engagement_id,
            authorization_id=authorization_id,
            target_id=target_id,
            offline_policy=eff_policy,
            module_id=MODULE_ID,
            module_title="M25 AI API & Integration Security",
            mode=result.external_tool_used,
            checks=result.checks,
            requests_sent=result.requests_sent,
            limitations=result.warnings,
        )
