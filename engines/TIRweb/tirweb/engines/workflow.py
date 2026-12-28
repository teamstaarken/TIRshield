"""Declarative Business Logic & Multi-Step Workflow Security Assessment Engine."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import BaseModel, Field

from ..core.evidence import capture_http_exchange
from ..core.identities import ROLE_RANK, IdentityPool, IdentityProfile
from ..models import AssessmentMode, ChecklistItem, ProbeFinding, ProbeOutcome
from ..probes import ScanContext, build_async_client, resolve_endpoint

_VAR_RE = re.compile(r"\{\{([A-Za-z0-9_]+)\}\}")


class WorkflowStep(BaseModel):
    """Single step in a multi-step business workflow."""

    id: str
    name: str
    method: str = "POST"
    path: str
    role: str = "user"
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    body: str | None = None
    extract: dict[str, str] = Field(default_factory=dict)
    expect_status: list[int] = Field(default_factory=lambda: [200, 201, 204])
    allow_skip_test: bool = False
    skip_probe_path: str | None = None
    tamper_payloads: list[dict[str, Any]] = Field(default_factory=list)
    allow_replay_test: bool = False
    forbid_duplicate: bool = True


class WorkflowDefinition(BaseModel):
    """Reusable YAML/JSON business-logic workflow specification."""

    schema_version: str = "1.0.0"
    name: str
    description: str = ""
    sector: str = "general"
    variables: dict[str, Any] = Field(default_factory=dict)
    steps: list[WorkflowStep] = Field(..., min_length=1)
    reset_step: WorkflowStep | None = None

    @classmethod
    def from_file(cls, path: Path) -> WorkflowDefinition:
        raw = path.read_text(encoding="utf-8")
        parsed = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
        return cls.model_validate(parsed)


def _render_value(val: Any, variables: dict[str, Any]) -> Any:
    if isinstance(val, str):
        return _VAR_RE.sub(lambda m: str(variables.get(m.group(1), m.group(0))), val)
    if isinstance(val, dict):
        return {k: _render_value(v, variables) for k, v in val.items()}
    if isinstance(val, list):
        return [_render_value(v, variables) for v in val]
    return val


def _extract_dot_path(payload: Any, expr: str) -> Any:
    cur = payload
    for part in expr.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _pick_identity(pool: IdentityPool, role: str, fallback_ctx: ScanContext) -> IdentityProfile:
    for ident in pool.identities:
        if ident.role == role or ident.name == role:
            return ident
    if role == "anonymous":
        from ..models import AuthContext

        return IdentityProfile(name="anonymous", role="anonymous", auth=AuthContext())
    return IdentityProfile(name="primary", role="user", auth=fallback_ctx.primary_auth)


async def _send_step(
    client: httpx.AsyncClient,
    target: str,
    step: WorkflowStep,
    variables: dict[str, Any],
    identity: IdentityProfile,
    override_json: dict[str, Any] | None = None,
    override_path: str | None = None,
) -> httpx.Response:
    rendered_path = _render_value(override_path or step.path, variables)
    url = resolve_endpoint(target, str(rendered_path))
    headers = identity.auth.to_http_headers()
    headers.update({k: str(_render_value(v, variables)) for k, v in step.headers.items()})

    if override_json is not None:
        return await client.request(step.method.upper(), url, headers=headers, json=override_json)
    if step.json_body is not None:
        body_json = _render_value(step.json_body, variables)
        return await client.request(step.method.upper(), url, headers=headers, json=body_json)
    if step.body is not None:
        return await client.request(step.method.upper(), url, headers=headers, content=str(_render_value(step.body, variables)))
    return await client.request(step.method.upper(), url, headers=headers)


async def execute_workflow(
    target: str,
    workflow: WorkflowDefinition,
    check: ChecklistItem,
    ctx: ScanContext,
) -> tuple[list[ProbeFinding], str]:
    """Execute baseline sequence plus bypass, role-substitution, tamper, and replay tests."""
    pool = (
        ctx.identity_pool
        if ctx.identity_pool and ctx.identity_pool.identities
        else IdentityPool.from_auth_contexts(ctx.primary_auth, ctx.secondary_auth)
    )
    variables = dict(workflow.variables)
    findings: list[ProbeFinding] = []
    executed_steps = 0

    async with build_async_client(ctx, follow_redirects=False, use_primary_auth=False) as client:
        # 1. Happy-path baseline execution & variable extraction
        for step in workflow.steps:
            ident = _pick_identity(pool, step.role, ctx)
            try:
                resp = await _send_step(client, target, step, variables, ident)
                executed_steps += 1
            except httpx.HTTPError:
                continue

            if step.extract and resp.content:
                try:
                    parsed_json = resp.json()
                    for var_name, expr in step.extract.items():
                        extracted = _extract_dot_path(parsed_json, expr)
                        if extracted is not None:
                            variables[var_name] = extracted
                except ValueError:
                    pass

        # 2. Out-of-order / Workflow Step Bypass checks
        if ctx.assessment_mode != AssessmentMode.PASSIVE:
            for step in workflow.steps[1:]:
                if not step.allow_skip_test:
                    continue
                ident = _pick_identity(pool, step.role, ctx)
                fresh_vars = dict(workflow.variables)
                fresh_vars.setdefault("transaction_id", "tirweb_uninitiated_99999")
                fresh_vars.setdefault("order_id", "tirweb_uninitiated_99999")
                try:
                    bypass_resp = await _send_step(
                        client,
                        target,
                        step,
                        fresh_vars,
                        ident,
                        override_path=step.skip_probe_path,
                    )
                except httpx.HTTPError:
                    continue

                if 200 <= bypass_resp.status_code < 300:
                    req_ev, resp_ev = capture_http_exchange(bypass_resp.request, bypass_resp)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_business_logic:workflow_bypass:{workflow.name}:{step.id}",
                            title=f"Workflow Bypass: Step '{step.name}' Executed Without Prerequisite State",
                            severity="Critical",
                            evidence=(
                                f"Workflow '{workflow.name}' accepted {step.method} {bypass_resp.url} (HTTP {bypass_resp.status_code}) "
                                "without completing prerequisite steps."
                            ),
                            remediation="Enforce server-side finite state machine transitions and verify prerequisite states before executing downstream actions.",
                            cwe="CWE-841",
                            confidence="CONFIRMED",
                            endpoint=step.path,
                            method=step.method,
                            role=ident.role,
                            owasp_api="API6:2023 Unrestricted Access to Sensitive Business Flows",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )

            # 3. Role-Substitution / Unauthorized Approval checks
            low_identities = [i for i in pool.ensure_anonymous() if ROLE_RANK.get(i.role, 0) < ROLE_RANK["manager"]]
            for step in workflow.steps:
                if ROLE_RANK.get(step.role, 1) < ROLE_RANK["manager"]:
                    continue
                for low_id in low_identities:
                    if low_id.role == "anonymous" and not low_id.auth.is_authenticated:
                        pass
                    try:
                        role_resp = await _send_step(client, target, step, variables, low_id)
                    except httpx.HTTPError:
                        continue
                    if 200 <= role_resp.status_code < 300:
                        req_ev, resp_ev = capture_http_exchange(role_resp.request, role_resp)
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_business_logic:unauth_approval:{workflow.name}:{step.id}:{low_id.role}",
                                title=f"Unauthorized Business Action: '{low_id.role}' Executed '{step.name}'",
                                severity="Critical",
                                evidence=(
                                    f"Step '{step.name}' (requires '{step.role}') succeeded (HTTP {role_resp.status_code}) "
                                    f"under '{low_id.name}' (role={low_id.role})."
                                ),
                                remediation="Enforce role and approval-chain authorization on every business-workflow endpoint.",
                                cwe="CWE-285",
                                confidence="CONFIRMED",
                                endpoint=step.path,
                                method=step.method,
                                role=low_id.role,
                                owasp_api="API5:2023 Broken Function Level Authorization",
                                request_evidence=req_ev,
                                response_evidence=resp_ev,
                            )
                        )

            # 4. Business Parameter Tampering (Price, Quantity, Discount, Amount)
            for step in workflow.steps:
                if not step.tamper_payloads:
                    continue
                ident = _pick_identity(pool, step.role, ctx)
                base_json = dict(_render_value(step.json_body or {}, variables))
                for idx, tamper in enumerate(step.tamper_payloads, start=1):
                    mutated = {**base_json, **tamper}
                    try:
                        t_resp = await _send_step(client, target, step, variables, ident, override_json=mutated)
                    except httpx.HTTPError:
                        continue
                    if 200 <= t_resp.status_code < 300:
                        req_ev, resp_ev = capture_http_exchange(t_resp.request, t_resp)
                        findings.append(
                            ProbeFinding(
                                rule_id=f"{check.id}:api_business_logic:tamper:{workflow.name}:{step.id}:{idx}",
                                title=f"Business Parameter Tampering Accepted on '{step.name}'",
                                severity="High",
                                evidence=(
                                    f"{step.method} {t_resp.url} accepted tampered business values {tamper} "
                                    f"with HTTP {t_resp.status_code}."
                                ),
                                remediation="Compute prices, discounts, totals, and quantities server-side and reject negative or out-of-range business inputs.",
                                cwe="CWE-840",
                                confidence="CONFIRMED",
                                endpoint=step.path,
                                method=step.method,
                                role=ident.role,
                                owasp_api="API6:2023 Unrestricted Access to Sensitive Business Flows",
                                request_evidence=req_ev,
                                response_evidence=resp_ev,
                            )
                        )

            # 5. Duplicate Transaction / Idempotency Replay check
            for step in workflow.steps:
                if not step.allow_replay_test:
                    continue
                ident = _pick_identity(pool, step.role, ctx)
                try:
                    r1 = await _send_step(client, target, step, variables, ident)
                    r2 = await _send_step(client, target, step, variables, ident)
                except httpx.HTTPError:
                    continue
                if step.forbid_duplicate and 200 <= r1.status_code < 300 and 200 <= r2.status_code < 300:
                    req_ev, resp_ev = capture_http_exchange(r2.request, r2)
                    findings.append(
                        ProbeFinding(
                            rule_id=f"{check.id}:api_business_logic:replay:{workflow.name}:{step.id}",
                            title=f"Missing Duplicate-Transaction / Replay Protection on '{step.name}'",
                            severity="High",
                            evidence=(
                                f"Replaying {step.method} {r2.url} twice both returned HTTP 2xx ({r1.status_code}, {r2.status_code}) "
                                "without idempotency or single-use state rejection."
                            ),
                            remediation="Enforce idempotency keys, optimistic locking, and single-use transaction state transitions.",
                            cwe="CWE-362",
                            confidence="SIGNAL",
                            endpoint=step.path,
                            method=step.method,
                            role=ident.role,
                            owasp_api="API6:2023 Unrestricted Access to Sensitive Business Flows",
                            request_evidence=req_ev,
                            response_evidence=resp_ev,
                        )
                    )

        # 6. Controlled environment test-data reset hook
        if workflow.reset_step:
            reset_id = _pick_identity(pool, workflow.reset_step.role, ctx)
            try:
                await _send_step(client, target, workflow.reset_step, variables, reset_id)
            except httpx.HTTPError:
                pass

    return findings, f"Workflow '{workflow.name}' ({executed_steps} baseline step(s)): {len(findings)} finding(s)."


async def probe_business_logic_workflows(
    target: str, check: ChecklistItem, ctx: ScanContext
) -> ProbeOutcome:
    """Execute configured YAML/JSON business-logic workflow tests against the target API."""
    workflow_paths: list[str] = list(getattr(ctx, "workflow_files", []) or [])
    if not workflow_paths:
        return ProbeOutcome(
            findings=[],
            summary=(
                "SKIPPED_NO_WORKFLOWS: Pass --workflow <file.yaml> (see rules/workflows/ templates) "
                "to run automated business-logic and state-transition checks."
            ),
            conclusive=False,
        )

    all_findings: list[ProbeFinding] = []
    summaries: list[str] = []
    for wf_path in workflow_paths:
        wf = WorkflowDefinition.from_file(Path(wf_path))
        wf_findings, wf_summary = await execute_workflow(target, wf, check, ctx)
        all_findings.extend(wf_findings)
        summaries.append(wf_summary)

    return ProbeOutcome(
        findings=all_findings,
        summary=" | ".join(summaries),
        conclusive=True,
    )
