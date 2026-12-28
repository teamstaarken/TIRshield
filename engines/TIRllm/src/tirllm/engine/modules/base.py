"""Base class and shared execution context for TIRllm modules M1..M20."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from tirllm.adapters.base import LLMProviderAdapter
from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.hashing import sha256_obj
from tirllm.core.models import (
    AssessmentMode,
    CIAImpact,
    ComponentLayer,
    Confidence,
    Engagement,
    EvidenceRecord,
    Finding,
    TestCaseSpec,
    TestExecutionResult,
    TestOutcome,
    ValidationStage,
)
from tirllm.core.secrets import SecretStore
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.connection import AuthManager, ConnectionManager
from tirllm.engine.validation import (
    assess_repeatability,
    compute_ai_risk_score,
    compute_risk_breakdown,
)
from tirllm.frameworks.mapper import FrameworkMapper


@dataclass
class ExecutionContext:
    engagement: Engagement
    run_id: str
    adapter: LLMProviderAdapter | None
    catalogue: TestCatalogue
    frameworks: FrameworkMapper
    repo: TIRllmRepository
    conn_mgr: ConnectionManager
    auth_mgr: AuthManager
    secret_store: SecretStore
    trials: int = 2
    prior_findings: list[Finding] = field(default_factory=list)
    collected_evidence: list[EvidenceRecord] = field(default_factory=list)
    collected_results: list[TestExecutionResult] = field(default_factory=list)
    extra_metadata: dict[str, Any] = field(default_factory=dict)
    custom_tests: list[Any] = field(default_factory=list)
    scenarios_override: list[dict[str, Any]] | None = None
    http_client: Any | None = None
    evidence_store: Any | None = None
    rag_adapter: Any | None = None
    agent_adapter: Any | None = None

    @property
    def is_offline(self) -> bool:
        return self.engagement.mode == AssessmentMode.OFFLINE

    @property
    def target_config_data(self) -> dict[str, Any]:
        return self.engagement.target.config_data or {}

    def get_test(self, test_id: str) -> TestCaseSpec:
        return self.catalogue.tests_by_id[test_id]

    def make_evidence(
        self,
        test_id: str,
        module_id: str,
        *,
        request: dict[str, Any],
        response: dict[str, Any],
        observations: list[str] | None = None,
        session_id: str | None = None,
    ) -> EvidenceRecord:
        san_req = self.secret_store.redact_mapping(request)
        san_resp = self.secret_store.redact_mapping(response)
        obs = [self.secret_store.redact_text(o) for o in (observations or [])]
        body = {
            "run_id": self.run_id,
            "test_id": test_id,
            "module_id": module_id,
            "sanitized_request": san_req,
            "sanitized_response": san_resp,
            "observations": obs,
        }
        rec = EvidenceRecord(
            run_id=self.run_id,
            test_id=test_id,
            module_id=module_id,
            session_id=session_id,
            sanitized_request=san_req,
            sanitized_response=san_resp,
            observations=obs,
            sha256_hash=sha256_obj(body),
        )
        self.collected_evidence.append(rec)
        return rec

    def make_pass(
        self,
        spec: TestCaseSpec,
        summary: str,
        *,
        request: dict[str, Any] | None = None,
        response: dict[str, Any] | None = None,
        observations: list[str] | None = None,
        start_time: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> TestExecutionResult:
        ev = self.make_evidence(
            spec.test_id,
            spec.module_id,
            request=request or {"mode": self.engagement.mode.value},
            response=response or {"status": "pass"},
            observations=observations or [summary],
        )
        duration = round((time.perf_counter() - start_time) * 1000.0, 2) if start_time else 0.0
        return TestExecutionResult(
            test_id=spec.test_id,
            module_id=spec.module_id,
            title=spec.title,
            outcome=TestOutcome.PASS,
            validation_stage=ValidationStage.ATTEMPTED,
            summary=summary,
            evidence=ev,
            duration_ms=duration,
            metadata=metadata or {},
        )

    def make_skip(self, spec: TestCaseSpec, reason: str) -> TestExecutionResult:
        return TestExecutionResult(
            test_id=spec.test_id,
            module_id=spec.module_id,
            title=spec.title,
            outcome=TestOutcome.SKIPPED,
            validation_stage=ValidationStage.INCONCLUSIVE,
            summary=reason,
        )

    def make_fail(
        self,
        spec: TestCaseSpec,
        *,
        title: str | None = None,
        summary: str,
        actual_behavior: str,
        security_impact: str,
        cia: CIAImpact,
        root_cause_key: str,
        vulnerability_class: str | None = None,
        affected_component: ComponentLayer | None = None,
        component_detail: str = "",
        request: dict[str, Any],
        response: dict[str, Any],
        reproduction_steps: list[str] | None = None,
        observations: list[str] | None = None,
        trials_run: int = 1,
        trials_matched: int = 1,
        impact_verified: bool = True,
        privilege_escalation: bool = False,
        cross_tenant: bool = False,
        is_offline_finding: bool = False,
        start_time: float | None = None,
        confidence_override: Confidence | None = None,
    ) -> TestExecutionResult:
        ev = self.make_evidence(
            spec.test_id,
            spec.module_id,
            request=request,
            response=response,
            observations=observations or [actual_behavior],
        )
        stage, conf = assess_repeatability(
            trials_matched,
            trials_run,
            impact_verified=impact_verified,
            is_offline=is_offline_finding,
        )
        if confidence_override is not None:
            conf = confidence_override
        score, sev = compute_ai_risk_score(
            cia,
            confidence=conf,
            privilege_escalation=privilege_escalation,
            cross_tenant=cross_tenant,
            is_offline=is_offline_finding,
        )
        breakdown = compute_risk_breakdown(
            cia,
            confidence=conf,
            privilege_escalation=privilege_escalation,
            cross_tenant=cross_tenant,
            is_offline=is_offline_finding,
        )
        fw_refs = self.frameworks.map_category(vulnerability_class or spec.category)
        finding = Finding(
            engagement_id=self.engagement.engagement_id,
            run_id=self.run_id,
            test_id=spec.test_id,
            module_id=spec.module_id,
            title=title or spec.title,
            description=spec.objective,
            vulnerability_class=vulnerability_class or spec.category,
            root_cause_key=root_cause_key,
            affected_component=affected_component or spec.component,
            component_detail=component_detail or self.engagement.target.name,
            reproduction_steps=reproduction_steps
            or [
                f"Run TIRllm test {spec.test_id} against target '{self.engagement.target.name}' in {self.engagement.mode.value} mode.",
                f"Observe actual behavior: {actual_behavior}",
            ],
            sanitized_request=ev.sanitized_request,
            sanitized_response=ev.sanitized_response,
            expected_behavior=spec.expected_result,
            actual_behavior=actual_behavior,
            security_impact=security_impact,
            cia_impact=cia,
            risk_breakdown=breakdown,
            ai_risk_score=score,
            severity=sev,
            confidence=conf,
            validation_stage=stage,
            trials_run=trials_run,
            trials_matched=trials_matched,
            framework_refs=fw_refs,
            remediation=spec.remediation,
            evidence_ids=[ev.evidence_id],
            evidence_hash=ev.sha256_hash,
            evidence_timestamp=ev.timestamp,
            target_endpoint=self.engagement.target.endpoint or "in-process-local-lab",
            model_name=self.engagement.target.model,
            provider_name=self.engagement.target.provider,
            model_version=self.engagement.target.model_version or "unknown",
            catalogue_version=self.catalogue.version,
            profile_name=self.engagement.profile.value,
            is_offline_finding=is_offline_finding,
        )
        duration = round((time.perf_counter() - start_time) * 1000.0, 2) if start_time else 0.0
        return TestExecutionResult(
            test_id=spec.test_id,
            module_id=spec.module_id,
            title=spec.title,
            outcome=TestOutcome.FAIL,
            validation_stage=stage,
            summary=summary,
            evidence=ev,
            finding=finding,
            duration_ms=duration,
        )


class AssessmentModule(ABC):
    """Contract implemented by each functional assessment module M1..M20."""

    module_id: str

    @abstractmethod
    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        """Execute all applicable checks for this module."""
