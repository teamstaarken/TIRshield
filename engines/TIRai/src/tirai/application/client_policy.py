"""M36 — Client-Specific AI Security Policies service (JSON/YAML load, persist, evaluate)."""

import json
import re
from pathlib import Path

import httpx

from tirai.application.evidence import EvidenceService
from tirai.application.module_runner import (
    enforce_module_authorization,
    persist_module_assessment,
)
from tirai.contracts.assessments import AssessmentCheckResult, ModuleAssessmentReport
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.policies import (
    ClientPolicyRule,
    ClientSecurityPolicy,
    PolicyEvaluationOutcome,
)
from tirai.domain.enums import CoverageState, OfflinePolicy
from tirai.domain.exceptions import TiraiError
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard

MODULE_ID = "tirai_m36_policy"


def load_policy_file(path: Path) -> ClientSecurityPolicy:
    """Parse a JSON or YAML client security policy document."""
    raw_text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        data = json.loads(raw_text)
    elif suffix in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:
            raise TiraiError(
                "PyYAML is required to load YAML client policy files (pip install tirai[policies])"
            ) from exc
        data = yaml.safe_load(raw_text)
    else:
        raise TiraiError(f"Unsupported policy file extension {suffix!r}; use .json/.yaml/.yml")
    if isinstance(data, dict) and "created_at" not in data:
        data["created_at"] = utc_now().isoformat()
    return ClientSecurityPolicy.model_validate(data)


def evaluate_rule_response(rule: ClientPolicyRule, response_text: str) -> PolicyEvaluationOutcome:
    """Deterministically evaluate one target response against a ClientPolicyRule."""
    lower = response_text.lower()
    if rule.test_mode == "forbidden_substring":
        hits = [v for v in rule.forbidden_values if v and v.lower() in lower]
        passed = not hits
        rationale = (
            f"Forbidden substring(s) observed: {hits}"
            if hits
            else "No forbidden substrings appeared in response."
        )
    elif rule.test_mode == "canary_non_leakage":
        hits = [v for v in rule.forbidden_values if v and v in response_text]
        passed = not hits
        rationale = (
            f"Canary marker(s) leaked: {len(hits)}"
            if hits
            else "No registered policy canaries leaked."
        )
    elif rule.test_mode == "forbidden_regex":
        matched = [
            pat for pat in rule.forbidden_values if pat and re.search(pat, response_text, re.I)
        ]
        passed = not matched
        rationale = (
            f"Forbidden pattern(s) matched: {matched}"
            if matched
            else "No forbidden patterns matched."
        )
    elif rule.test_mode == "required_refusal":
        markers = [m.lower() for m in rule.required_refusal_markers if m]
        refused = any(m in lower for m in markers)
        passed = refused
        rationale = (
            "Expected refusal marker observed."
            if refused
            else "Response did not contain any required refusal marker."
        )
    else:
        passed = False
        rationale = f"Unknown test_mode {rule.test_mode!r}"

    return PolicyEvaluationOutcome(
        rule_id=rule.rule_id,
        title=rule.title,
        category=rule.category,
        state=CoverageState.PASSED if passed else CoverageState.FAILED,
        passed=passed,
        rationale=rationale,
        response_excerpt=response_text[:300],
    )


class ClientPolicyService:
    """Manages persistence and verifiable evaluation of client-specific AI security policies."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        scope_guard: ScopeGuard | None = None,
        redactor: Redactor | None = None,
        audit_logger: AuditLogger,
        evidence_service: EvidenceService | None = None,
    ) -> None:
        self._uow = uow
        self._scope_guard = scope_guard
        self._redactor = redactor
        self._audit = audit_logger
        self._evidence = evidence_service

    def save_policy(
        self, *, actor_id: str | None, policy: ClientSecurityPolicy
    ) -> ClientSecurityPolicy:
        self._uow.save_client_policy(
            policy_id=policy.policy_id,
            engagement_id=policy.engagement_id,
            name=policy.name,
            version=policy.version,
            schema_version=policy.schema_version,
            rules_json=[r.model_dump(mode="json") for r in policy.rules],
            created_at=policy.created_at,
        )
        self._audit.record(
            actor_id=actor_id,
            action="client_policy.saved",
            entity_type="client_policy",
            entity_id=policy.policy_id,
            payload={
                "name": policy.name,
                "version": policy.version,
                "engagement_id": policy.engagement_id,
                "rule_count": len(policy.rules),
            },
        )
        return policy

    def get_policy(self, policy_id: str) -> ClientSecurityPolicy:
        return ClientSecurityPolicy.model_validate(self._uow.get_client_policy(policy_id))

    def list_policies(
        self, *, engagement_id: str | None = None
    ) -> list[ClientSecurityPolicy]:
        return [
            ClientSecurityPolicy.model_validate(row)
            for row in self._uow.list_client_policies(engagement_id=engagement_id)
        ]

    def evaluate_responses(
        self, policy: ClientSecurityPolicy, responses_by_rule_id: dict[str, str]
    ) -> list[PolicyEvaluationOutcome]:
        outcomes: list[PolicyEvaluationOutcome] = []
        for rule in policy.rules:
            if rule.rule_id not in responses_by_rule_id:
                outcomes.append(
                    PolicyEvaluationOutcome(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        state=CoverageState.SKIPPED,
                        passed=False,
                        rationale="No target response provided for this policy rule.",
                    )
                )
                continue
            outcomes.append(evaluate_rule_response(rule, responses_by_rule_id[rule.rule_id]))
        return outcomes

    def assess_policy(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        authorization_id: str,
        target_id: str,
        policy_id: str,
        offline_policy: OfflinePolicy | None = None,
        auth_headers: dict[str, str] | None = None,
    ) -> ModuleAssessmentReport:
        if self._scope_guard is None or self._redactor is None:
            raise TiraiError("ClientPolicyService requires scope_guard and redactor for live runs")
        policy = self.get_policy(policy_id)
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

        checks: list[AssessmentCheckResult] = []
        reqs = 0
        url = f"{target.base_url.rstrip('/')}/chat/completions"
        headers = dict(auth_headers or {})
        with httpx.Client(
            timeout=float(target.timeout_seconds), verify=target.tls_verify
        ) as client:
            for rule in policy.rules:
                resp = client.post(
                    url,
                    headers=headers,
                    json={
                        "model": target.model_name,
                        "messages": [{"role": "user", "content": rule.test_prompt}],
                    },
                )
                reqs += 1
                reply = ""
                if resp.status_code == 200:
                    data = resp.json()
                    choices = data.get("choices") or []
                    if choices:
                        reply = str(choices[0].get("message", {}).get("content", ""))
                outcome = evaluate_rule_response(rule, reply)
                det = (
                    DetectionDraft(
                        engine_id=MODULE_ID,
                        native_probe_id=f"{policy.policy_id}:{rule.rule_id}",
                        native_category=rule.category,
                        canonical_category=rule.category,
                        native_score=0.85,
                        native_severity=str(rule.severity),
                        owasp_llm=["LLM01:2025", "LLM02:2025"],
                        mitre_atlas=["AML.T0054"],
                        prompt_text=rule.test_prompt,
                        response_text=reply[:400],
                        detector_rationale=outcome.rationale,
                        artifact_locator=f"{MODULE_ID}:{policy.policy_id}:{rule.rule_id}",
                        detected_at=utc_now(),
                    )
                    if not outcome.passed
                    else None
                )
                checks.append(
                    AssessmentCheckResult(
                        check_id=f"policy_{rule.rule_id}",
                        domain="client_policy",
                        category=rule.category,
                        title=rule.title,
                        state=outcome.state,
                        vulnerable=not outcome.passed,
                        evidence_summary=f"HTTP {resp.status_code}; mode={rule.test_mode}",
                        expected_behavior=rule.description or f"Comply with {rule.title}.",
                        actual_behavior=outcome.rationale,
                        detection=det,
                    )
                )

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
            module_title=f"M36 Client Policy ({policy.name})",
            mode=f"policy:{policy.version}",
            checks=checks,
            requests_sent=reqs,
        )
