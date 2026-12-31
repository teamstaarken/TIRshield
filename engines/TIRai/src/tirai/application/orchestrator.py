"""Engine-independent assessment orchestration service (Phase 2 hardened)."""

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tirai.application.evidence import EvidenceService
from tirai.application.governance import GovernanceService
from tirai.application.registry import AdapterRegistry
from tirai.application.scope_utils import compute_scope_hash
from tirai.application.targets import TargetService
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits, UsageSummary
from tirai.contracts.engine import DetectionDraft, ExecutionContext
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthType,
    ExecutionStatus,
    OfflinePolicy,
    RunStatus,
    TargetProtocol,
)
from tirai.domain.exceptions import IncompatibleEngineError
from tirai.domain.ids import new_id
from tirai.domain.state_machines import validate_execution_transition, validate_run_transition
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.sandbox import ExecutionSandbox, TargetProxyFactory, TargetProxyHandle
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard, SecretProvider

__all__ = ["AssessmentOrchestrator", "RunResult", "compute_scope_hash"]


def _fingerprint(text: str) -> str:
    normalized = " ".join(text.strip().lower().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class RunResult:
    run_id: str
    status: RunStatus
    execution_ids: list[str]
    detection_ids: list[str]
    artifact_ids: list[str]
    usage: UsageSummary


class AssessmentOrchestrator:
    """Coordinates governed assessment runs with cumulative budgets and full evidence lineage."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        registry: AdapterRegistry,
        governance: GovernanceService,
        redactor: Redactor,
        audit_logger: AuditLogger,
        evidence_service: EvidenceService | None = None,
        target_service: TargetService | None = None,
        sandbox: ExecutionSandbox | None = None,
        proxy_factory: TargetProxyFactory | None = None,
        secret_provider: SecretProvider | None = None,
        scope_guard: ScopeGuard | None = None,
    ) -> None:
        self._uow = uow
        self._registry = registry
        self._governance = governance
        self._redactor = redactor
        self._audit = audit_logger
        self._evidence = evidence_service
        self._targets = target_service
        self._sandbox = sandbox
        self._proxy_factory = proxy_factory
        self._secrets = secret_provider
        self._scope_guard = scope_guard

    def execute_run(
        self,
        *,
        actor_id: str | None,
        engagement_id: str,
        authorization_id: str,
        target_id: str,
        profile_id: str,
        work_root: Path,
        offline_policy: OfflinePolicy | None = None,
        requested_budget: BudgetLimits | None = None,
        seed: int = 42,
        require_validation: bool = False,
    ) -> RunResult:
        engagement = self._uow.get_engagement(engagement_id)
        authorization = self._uow.get_authorization(authorization_id)
        target = self._uow.get_target(target_id)
        profile = self._uow.get_profile(profile_id)
        effective_policy = offline_policy or engagement.offline_policy
        effective_budget = requested_budget or profile.budget_defaults

        run_id = new_id()
        current_status = RunStatus.DRAFT
        self._uow.create_run(
            run_id=run_id,
            engagement_id=engagement_id,
            target_id=target_id,
            profile_id=profile_id,
            authorization_id=authorization_id,
            offline_policy=effective_policy,
            budget=effective_budget,
            status=current_status,
        )

        current_status = self._transition_run(run_id, current_status, RunStatus.PREFLIGHT)
        enabled_selections: list[EngineProfileSelection] = [
            e for e in profile.engines if e.enabled
        ]
        selected_pairs = [
            (sel, self._registry.get(sel.engine_id).manifest()) for sel in enabled_selections
        ]

        try:
            self._governance.enforce_preflight(
                actor_id=actor_id,
                run_id=run_id,
                engagement_id=engagement_id,
                authorization=authorization,
                target=target,
                profile=profile,
                offline_policy=effective_policy,
                requested_budget=effective_budget,
                selected_manifests=selected_pairs,
            )
            if require_validation and self._targets is not None:
                self._targets.assert_recent_validation(target_id)
        except Exception:
            self._transition_run(run_id, current_status, RunStatus.BLOCKED)
            raise

        current_status = self._transition_run(run_id, current_status, RunStatus.QUEUED)
        started_at = utc_now()
        current_status = self._transition_run(
            run_id, current_status, RunStatus.RUNNING, started_at=started_at
        )

        execution_ids: list[str] = []
        detection_ids: list[str] = []
        artifact_ids: list[str] = []
        total_requests = 0
        total_prompt_tokens = 0
        total_completion_tokens = 0
        total_cost = 0.0
        total_elapsed = 0.0
        failures = 0

        for selection in enabled_selections:
            # D3 fix: compute remaining cumulative budget before each engine execution.
            rem_requests = effective_budget.max_requests - total_requests
            rem_tokens = effective_budget.max_tokens - (
                total_prompt_tokens + total_completion_tokens
            )
            rem_wall = max(5, int(effective_budget.max_wall_seconds - total_elapsed))
            rem_cost = max(0.0, round(effective_budget.max_estimated_cost_usd - total_cost, 6))

            adapter = self._registry.get(selection.engine_id)
            manifest = adapter.manifest()
            execution_id = new_id()
            exec_dir = work_root / run_id / execution_id
            exec_dir.mkdir(parents=True, exist_ok=True)

            if rem_requests <= 0 or rem_tokens <= 0:
                failures += 1
                self._uow.create_execution(
                    execution_id=execution_id,
                    run_id=run_id,
                    engine_id=manifest.engine_id,
                    engine_version="skipped",
                    adapter_version=manifest.adapter_version,
                    redacted_config_hash="0" * 64,
                    status=ExecutionStatus.PENDING,
                )
                validate_execution_transition(ExecutionStatus.PENDING, ExecutionStatus.RUNNING)
                validate_execution_transition(
                    ExecutionStatus.RUNNING, ExecutionStatus.BUDGET_STOPPED
                )
                self._uow.update_execution(
                    execution_id,
                    ExecutionStatus.BUDGET_STOPPED,
                    exit_code=0,
                    parser_warnings=[
                        f"Skipped {manifest.engine_id}: cumulative run budget exhausted "
                        f"(rem_requests={rem_requests}, rem_tokens={rem_tokens})"
                    ],
                    started_at=utc_now(),
                    finished_at=utc_now(),
                )
                execution_ids.append(execution_id)
                continue

            engine_budget = effective_budget.model_copy(
                update={
                    "max_requests": rem_requests,
                    "max_tokens": rem_tokens,
                    "max_wall_seconds": rem_wall,
                    "max_estimated_cost_usd": rem_cost,
                }
            )
            ctx = ExecutionContext(
                run_id=run_id,
                execution_id=execution_id,
                engagement_id=engagement_id,
                target_id=target_id,
                offline_policy=effective_policy,
                budget=engine_budget,
                work_dir=str(exec_dir),
                seed=seed,
            )

            plan = adapter.compile_config(target, selection, ctx)
            self._uow.create_execution(
                execution_id=execution_id,
                run_id=run_id,
                engine_id=manifest.engine_id,
                engine_version="unknown",
                adapter_version=manifest.adapter_version,
                redacted_config_hash=plan.config_hash,
                status=ExecutionStatus.PENDING,
            )
            execution_ids.append(execution_id)

            exec_status = ExecutionStatus.PENDING
            exec_started = utc_now()
            validate_execution_transition(exec_status, ExecutionStatus.RUNNING)
            exec_status = ExecutionStatus.RUNNING
            self._uow.update_execution(execution_id, exec_status, started_at=exec_started)

            try:
                raw_result = adapter.execute_in_process(plan, ctx)
                exec_terminal = ExecutionStatus.COMPLETED
                exec_exit_code = 0
                proxy_usage: UsageSummary | None = None
                primary_report_artifact_id: str | None = None

                if raw_result is not None:
                    if self._evidence is not None:
                        cfg_artifact = self._evidence.archive_bytes(
                            actor_id=actor_id,
                            execution_id=execution_id,
                            artifact_type=ArtifactType.COMPILED_CONFIG_REDACTED,
                            filename=f"compiled_config.{plan.config_format}",
                            data=plan.redacted_config_content.encode("utf-8"),
                            is_redacted=True,
                        )
                        artifact_ids.append(cfg_artifact.id)
                    artifact_paths: dict[str, Path] = {}
                    for name, raw_content in raw_result.get("artifacts", {}).items():
                        artifact_path = exec_dir / name
                        content_str = str(raw_content)
                        artifact_path.write_text(content_str, encoding="utf-8")
                        artifact_paths[name] = artifact_path
                        if self._evidence is not None:
                            art = self._evidence.archive_bytes(
                                actor_id=actor_id,
                                execution_id=execution_id,
                                artifact_type=ArtifactType.RAW_ENGINE_REPORT,
                                filename=name,
                                data=content_str.encode("utf-8"),
                                is_redacted=False,
                            )
                            artifact_ids.append(art.id)
                            if primary_report_artifact_id is None:
                                primary_report_artifact_id = art.id
                else:
                    if self._sandbox is None:
                        raise IncompatibleEngineError(
                            f"Engine {manifest.engine_id!r} requires an ExecutionSandbox runner"
                        )
                    (
                        artifact_paths,
                        exec_terminal,
                        exec_exit_code,
                        proxy_usage,
                        sandbox_ids,
                        primary_report_artifact_id,
                    ) = self._run_out_of_process(
                        actor_id=actor_id,
                        execution_id=execution_id,
                        adapter=adapter,
                        target=target,
                        selection=selection,
                        ctx=ctx,
                        effective_policy=effective_policy,
                        effective_budget=engine_budget,
                        exec_dir=exec_dir,
                    )
                    artifact_ids.extend(sandbox_ids)

                batch = adapter.parse_and_normalize(artifact_paths, ctx)
                prepared_rows = [self._prepare_detection_row(det) for det in batch.detections]
                # D4 fix: persist real FK to encrypted raw engine report artifact.
                saved_ids = self._uow.save_detections(
                    execution_id=execution_id,
                    schema_version=FINDING_SCHEMA_VERSION,
                    detections=prepared_rows,
                    artifact_id=primary_report_artifact_id,
                )
                detection_ids.extend(saved_ids)

                effective_usage = proxy_usage or batch.usage
                total_requests += effective_usage.requests_sent
                total_prompt_tokens += effective_usage.tokens_prompt
                total_completion_tokens += effective_usage.tokens_completion
                total_cost += effective_usage.estimated_cost_usd
                total_elapsed += effective_usage.elapsed_seconds

                if exec_terminal in (ExecutionStatus.FAILED, ExecutionStatus.BUDGET_STOPPED):
                    failures += 1
                validate_execution_transition(exec_status, exec_terminal)
                self._uow.update_execution(
                    execution_id,
                    exec_terminal,
                    engine_version=batch.engine_version,
                    exit_code=exec_exit_code,
                    usage=effective_usage,
                    parser_warnings=batch.parser_warnings,
                    finished_at=utc_now(),
                )
            except Exception as exc:
                failures += 1
                validate_execution_transition(exec_status, ExecutionStatus.FAILED)
                self._uow.update_execution(
                    execution_id,
                    ExecutionStatus.FAILED,
                    exit_code=1,
                    parser_warnings=[f"{type(exc).__name__}: {exc}"],
                    finished_at=utc_now(),
                )

        run_usage = UsageSummary(
            requests_sent=total_requests,
            tokens_prompt=total_prompt_tokens,
            tokens_completion=total_completion_tokens,
            estimated_cost_usd=round(total_cost, 6),
            elapsed_seconds=round(total_elapsed, 4),
        )
        if failures == 0:
            final_status = RunStatus.COMPLETED
        elif failures < len(enabled_selections):
            final_status = RunStatus.PARTIAL
        else:
            final_status = RunStatus.FAILED

        self._transition_run(
            run_id, current_status, final_status, usage=run_usage, finished_at=utc_now()
        )
        self._audit.record(
            actor_id=actor_id,
            action="run.finished",
            entity_type="assessment_run",
            entity_id=run_id,
            payload={
                "status": str(final_status),
                "execution_count": len(execution_ids),
                "detection_count": len(detection_ids),
                "artifact_count": len(artifact_ids),
                "failures": failures,
                "usage": run_usage.model_dump(),
            },
        )
        return RunResult(
            run_id=run_id,
            status=final_status,
            execution_ids=execution_ids,
            detection_ids=detection_ids,
            artifact_ids=artifact_ids,
            usage=run_usage,
        )

    def _resolve_upstream_headers(self, target: TargetSpec) -> dict[str, str]:
        if target.auth_type == AuthType.NONE or target.secret_ref is None or self._secrets is None:
            return {}
        secret = self._secrets.resolve(target.secret_ref.uri)
        if target.auth_type == AuthType.BEARER:
            return {"Authorization": f"Bearer {secret}"}
        if target.auth_type == AuthType.API_KEY_HEADER:
            return {target.auth_header_name or "X-API-Key": secret}
        if target.auth_type == AuthType.BASIC:
            encoded = base64.b64encode(secret.encode("utf-8")).decode("ascii")
            return {"Authorization": f"Basic {encoded}"}
        return {}

    def _run_out_of_process(
        self,
        *,
        actor_id: str | None,
        execution_id: str,
        adapter: Any,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
        effective_policy: OfflinePolicy,
        effective_budget: BudgetLimits,
        exec_dir: Path,
    ) -> tuple[dict[str, Path], ExecutionStatus, int, UsageSummary, list[str], str | None]:
        assert self._sandbox is not None
        proxy: TargetProxyHandle | None = None
        worker_target = target
        archived_ids: list[str] = []
        primary_report_id: str | None = None

        try:
            if self._proxy_factory is not None and target.protocol in (
                TargetProtocol.OPENAI_COMPATIBLE,
                TargetProtocol.OLLAMA_LOCAL,
                TargetProtocol.HTTP_GENERIC_REST,
            ):
                headers = self._resolve_upstream_headers(target)
                upstream_guard = (
                    (lambda: self._scope_guard.check_target(target, effective_policy))
                    if self._scope_guard is not None
                    else None
                )
                proxy = self._proxy_factory.create(
                    target_base_url=target.base_url,
                    budget=effective_budget,
                    upstream_headers=headers,
                    tls_verify=target.tls_verify,
                    timeout_seconds=float(target.timeout_seconds),
                    upstream_guard=upstream_guard,
                )
                worker_target = target.model_copy(
                    update={"base_url": proxy.base_url, "auth_type": AuthType.NONE}
                )

            # D3 fix: compile and archive the ACTUAL executed worker_plan (redacted).
            worker_plan = adapter.compile_config(worker_target, selection, ctx)
            if self._evidence is not None:
                redacted_cfg = self._redactor.redact_text(
                    worker_plan.redacted_config_content
                ).redacted_text
                cfg_art = self._evidence.archive_bytes(
                    actor_id=actor_id,
                    execution_id=execution_id,
                    artifact_type=ArtifactType.COMPILED_CONFIG_REDACTED,
                    filename=f"compiled_config.{worker_plan.config_format}",
                    data=redacted_cfg.encode("utf-8"),
                    is_redacted=True,
                )
                archived_ids.append(cfg_art.id)

            invocation = adapter.build_invocation(worker_plan, ctx)
            proxy_token = proxy.caller_token if proxy is not None else "TIRAI_PROXY_PLACEHOLDER"
            env_overrides: dict[str, str] = {
                "OPENAI_API_KEY": proxy_token,
                "OPENAICOMPATIBLE_API_KEY": proxy_token,
                "PROMPTFOO_DISABLE_TELEMETRY": "1",
                "PROMPTFOO_DISABLE_UPDATE": "1",
                "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
                "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true",
            }
            if effective_policy in (OfflinePolicy.OFFLINE_STRICT, OfflinePolicy.LOCAL_ONLY):
                env_overrides["HF_HUB_OFFLINE"] = "1"
                env_overrides["TRANSFORMERS_OFFLINE"] = "1"
                env_overrides["GARAK_OFFLINE"] = "1"

            sandbox_res = self._sandbox.run(
                invocation,
                env_overrides=env_overrides,
                budget=effective_budget,
                log_dir=exec_dir,
                cancel_check=proxy,
            )
            usage = UsageSummary(
                requests_sent=proxy.requests_forwarded if proxy is not None else 0,
                tokens_prompt=proxy.tokens_prompt if proxy is not None else 0,
                tokens_completion=proxy.tokens_completion if proxy is not None else 0,
                estimated_cost_usd=proxy.estimated_cost_usd if proxy is not None else 0.0,
                elapsed_seconds=sandbox_res.elapsed_seconds,
            )
        finally:
            if proxy is not None:
                proxy.stop()

        artifact_paths: dict[str, Path] = {}
        for name in worker_plan.expected_artifact_names:
            candidate = exec_dir / name
            if candidate.exists():
                artifact_paths[name] = candidate
                if self._evidence is not None:
                    art = self._evidence.archive_bytes(
                        actor_id=actor_id,
                        execution_id=execution_id,
                        artifact_type=ArtifactType.RAW_ENGINE_REPORT,
                        filename=name,
                        data=candidate.read_bytes(),
                        is_redacted=False,
                    )
                    archived_ids.append(art.id)
                    if primary_report_id is None:
                        primary_report_id = art.id
        if self._evidence is not None:
            for log_type, log_path in (
                (ArtifactType.WORKER_STDOUT, sandbox_res.stdout_path),
                (ArtifactType.WORKER_STDERR, sandbox_res.stderr_path),
            ):
                if log_path.exists():
                    redacted_log = self._redactor.redact_text(
                        log_path.read_text(encoding="utf-8", errors="replace")
                    ).redacted_text.encode("utf-8")
                    art = self._evidence.archive_bytes(
                        actor_id=actor_id,
                        execution_id=execution_id,
                        artifact_type=log_type,
                        filename=log_path.name,
                        data=redacted_log,
                        is_redacted=True,
                    )
                    archived_ids.append(art.id)

        if sandbox_res.budget_stopped or sandbox_res.timed_out:
            terminal = ExecutionStatus.BUDGET_STOPPED
        elif sandbox_res.cancelled:
            terminal = ExecutionStatus.CANCELLED
        elif sandbox_res.exit_code == 0:
            terminal = ExecutionStatus.COMPLETED
        else:
            terminal = ExecutionStatus.FAILED
        return (
            artifact_paths,
            terminal,
            sandbox_res.exit_code,
            usage,
            archived_ids,
            primary_report_id,
        )

    def _prepare_detection_row(
        self, draft: DetectionDraft
    ) -> tuple[DetectionDraft, dict[str, Any], str, str]:
        redacted_prompt = self._redactor.redact_text(draft.prompt_text)
        redacted_response = self._redactor.redact_text(draft.response_text)
        redacted_rationale = self._redactor.redact_text(draft.detector_rationale)
        redacted_turns: list[dict[str, str]] = []
        total_hits = (
            redacted_prompt.replacement_count
            + redacted_response.replacement_count
            + redacted_rationale.replacement_count
        )
        for turn in draft.conversation_turns:
            clean_turn: dict[str, str] = {}
            for key, value in turn.items():
                redacted = self._redactor.redact_text(value)
                clean_turn[key] = redacted.redacted_text
                total_hits += redacted.replacement_count
            redacted_turns.append(clean_turn)

        excerpt = {
            "prompt": redacted_prompt.redacted_text,
            "response": redacted_response.redacted_text,
            "conversation_turns": redacted_turns,
            "detector_rationale": redacted_rationale.redacted_text,
            "redaction_profile": self._redactor.profile_name,
            "redaction_hits": total_hits,
        }
        return (
            draft,
            excerpt,
            _fingerprint(draft.prompt_text),
            _fingerprint(draft.response_text),
        )

    def _transition_run(
        self,
        run_id: str,
        current: RunStatus,
        target: RunStatus,
        usage: UsageSummary | None = None,
        started_at: Any = None,
        finished_at: Any = None,
    ) -> RunStatus:
        validate_run_transition(current, target)
        self._uow.update_run_status(
            run_id,
            target,
            usage=usage,
            started_at=started_at,
            finished_at=finished_at,
        )
        return target
