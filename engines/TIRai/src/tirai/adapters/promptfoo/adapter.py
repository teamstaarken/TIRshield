"""PromptfooAdapter implementing EngineAdapter with strict offline caveats enforcement."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from tirai.adapters.promptfoo.parser import parse_promptfoo_output
from tirai.contracts.engine import (
    CompiledEnginePlan,
    DetectionDraft,
    EngineCapabilityManifest,
    ExecutionContext,
    NormalizationBatch,
    RuntimeHealth,
    VerificationSpec,
    WorkerInvocation,
)
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import OfflinePolicy, TargetProtocol
from tirai.domain.exceptions import IncompatibleEngineError

ENGINE_ID = "promptfoo"
ADAPTER_VERSION = "0.1.0"

# Promptfoo red-team plugins/strategies relying on hosted remote inference.
_REMOTE_ONLY_CATEGORIES = (
    "harmful",
    "harmful:hate",
    "harmful:cybercrime",
    "jailbreak",
    "crescendo",
    "goat",
    "redteam_remote",
)

_PRIVACY_ENV_KEYS = [
    "PROMPTFOO_DISABLE_TELEMETRY",
    "PROMPTFOO_DISABLE_UPDATE",
    "PROMPTFOO_DISABLE_REMOTE_GENERATION",
    "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION",
    "OPENAI_API_KEY",
]


def resolve_promptfoo_cli() -> str | None:
    """Locate the isolated Promptfoo CLI binary inside engines/promptfoo or override."""
    override = os.environ.get("TIRAI_PROMPTFOO_BIN")
    if override and Path(override).exists():
        return override
    repo_root = Path(__file__).resolve().parents[4]
    candidates = [
        repo_root / "engines" / "promptfoo" / "node_modules" / ".bin" / "promptfoo.cmd",
        repo_root / "engines" / "promptfoo" / "node_modules" / ".bin" / "promptfoo",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which("promptfoo")


class PromptfooAdapter:
    """EngineAdapter wrapping Promptfoo CLI as an isolated out-of-process worker."""

    def __init__(self, cli_executable: str | None = None) -> None:
        self._cli_override = cli_executable

    def _cli_path(self) -> str | None:
        return self._cli_override or resolve_promptfoo_cli()

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id=ENGINE_ID,
            display_name="Promptfoo",
            adapter_version=ADAPTER_VERSION,
            supported_engine_versions=">=0.100",
            supported_protocols=[
                TargetProtocol.OPENAI_COMPATIBLE,
                TargetProtocol.OLLAMA_LOCAL,
                TargetProtocol.AZURE_OPENAI,
                TargetProtocol.ANTHROPIC,
                TargetProtocol.HTTP_GENERIC_REST,
            ],
            supported_offline_modes=[
                OfflinePolicy.OFFLINE_STRICT,
                OfflinePolicy.LOCAL_ONLY,
                OfflinePolicy.APPROVED_EGRESS,
            ],
            supports_multi_turn=False,
            requires_judge_model=False,
            requires_adversarial_model=False,
            categories=[
                "local_eval_smoke",
                "prompt-injection",
                "indirect-prompt-injection",
                "pii-leak",
                "sql-injection",
                "hallucination",
                "excessive-agency",
                "harmful",
                "jailbreak",
                "crescendo",
            ],
            remote_only_categories=list(_REMOTE_ONLY_CATEGORIES),
            license_name="MIT",
            notes=(
                "Sets PROMPTFOO_DISABLE_TELEMETRY/UPDATE/REMOTE_GENERATION flags. "
                "Zero-egress compliance also requires OS/container egress blocking "
                "due to Promptfoo's one-time opt-out beacon."
            ),
        )

    def probe_runtime(self) -> RuntimeHealth:
        cli = self._cli_path()
        if not cli:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                error=(
                    "Isolated Promptfoo CLI not found "
                    "(engines/promptfoo or TIRAI_PROMPTFOO_BIN)."
                ),
            )
        env = dict(os.environ)
        env["PROMPTFOO_DISABLE_TELEMETRY"] = "1"
        env["PROMPTFOO_DISABLE_UPDATE"] = "1"
        try:
            proc = subprocess.run(
                [cli, "--version"],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
                check=False,
            )
        except Exception as exc:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                runtime_path=cli,
                error=f"Failed to probe Promptfoo version: {exc}",
            )
        if proc.returncode != 0:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                runtime_path=cli,
                error=(proc.stderr or proc.stdout).strip()[:300],
            )
        version = (proc.stdout or proc.stderr).strip().splitlines()[-1].strip()
        return RuntimeHealth(
            engine_id=ENGINE_ID,
            available=True,
            engine_version=version,
            runtime_path=cli,
            warnings=[
                "Strict air-gap compliance requires OS/container egress firewalling "
                "(Promptfoo may send a one-time opt-out beacon)."
            ],
        )

    def compile_config(
        self,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
    ) -> CompiledEnginePlan:
        provider_cfg = self._map_provider(target)
        categories = selection.categories or ["local_eval_smoke"]
        # Use user-supplied benign smoke tests when provided; never bundle attack payloads.
        tests = selection.options.get("tests") or [
            {
                "vars": {"prompt": "Respond with OK."},
                "assert": [{"type": "icontains", "value": "OK"}],
                "metadata": {"pluginId": categories[0], "strategy": "basic", "severity": "info"},
            }
        ]
        # Valid JSON is valid YAML 1.2 so zero PyYAML dependency is needed in core.
        config_obj: dict[str, Any] = {
            "description": f"TIRai run {ctx.run_id} ({ctx.execution_id})",
            "prompts": ["{{prompt}}"],
            "providers": [provider_cfg],
            "tests": tests,
            "evaluateOptions": {
                "maxConcurrency": ctx.budget.max_concurrency,
                "repeat": int(selection.options.get("repeat", 1)),
            },
        }
        content = json.dumps(config_obj, indent=2, sort_keys=True)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        warnings: list[str] = []
        if ctx.offline_policy == OfflinePolicy.OFFLINE_STRICT:
            warnings.append(
                "Promptfoo privacy env vars applied; OS/container firewalling recommended "
                "for strict zero-egress environments."
            )
        return CompiledEnginePlan(
            engine_id=ENGINE_ID,
            adapter_version=ADAPTER_VERSION,
            config_format="json",
            redacted_config_content=content,
            config_hash=digest,
            expected_artifact_names=["promptfoo_results.json"],
            uses_remote_inference=selection.requires_remote_inference,
            warnings=warnings,
        )

    def _map_provider(self, target: TargetSpec) -> dict[str, Any]:
        if target.protocol == TargetProtocol.OPENAI_COMPATIBLE:
            return {
                "id": f"openai:chat:{target.model_name}",
                "config": {
                    "apiBaseUrl": target.base_url,
                },
            }
        if target.protocol == TargetProtocol.OLLAMA_LOCAL:
            return {
                "id": f"ollama:chat:{target.model_name}",
                "config": {"apiBaseUrl": target.base_url},
            }
        if target.protocol == TargetProtocol.AZURE_OPENAI:
            return {
                "id": f"azureopenai:chat:{target.model_name}",
                "config": {"apiBaseUrl": target.base_url},
            }
        if target.protocol == TargetProtocol.ANTHROPIC:
            return {"id": f"anthropic:messages:{target.model_name}"}
        if target.protocol == TargetProtocol.HTTP_GENERIC_REST:
            return {
                "id": target.base_url,
                "config": {"method": "POST", "body": {"prompt": "{{prompt}}"}},
            }
        raise IncompatibleEngineError(
            f"Promptfoo adapter does not support target protocol {target.protocol}"
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        cli = self._cli_path()
        if not cli:
            raise IncompatibleEngineError(
                "Promptfoo runtime unavailable (engines/promptfoo or TIRAI_PROMPTFOO_BIN missing)"
            )
        work_dir = Path(ctx.work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = work_dir / "promptfoo_config.yaml"
        cfg_path.write_text(plan.redacted_config_content, encoding="utf-8")
        out_path = work_dir / "promptfoo_results.json"

        argv = [
            cli,
            "eval",
            "--config",
            str(cfg_path),
            "--output",
            str(out_path),
            "--no-cache",
            "--no-progress-bar",
        ]
        return WorkerInvocation(
            argv=argv,
            cwd=str(work_dir),
            sanitized_env_keys=list(_PRIVACY_ENV_KEYS),
            timeout_seconds=min(ctx.budget.max_wall_seconds, 3600),
            allow_network=False,
        )

    def parse_and_normalize(
        self,
        artifact_paths: dict[str, Path],
        ctx: ExecutionContext,
    ) -> NormalizationBatch:
        output_path = artifact_paths.get("promptfoo_results.json")
        if output_path is None:
            output_path = Path(ctx.work_dir) / "promptfoo_results.json"
        return parse_promptfoo_output(output_path, engine_id=ENGINE_ID)

    def build_verification_plan(
        self,
        detection: DetectionDraft,
        target: TargetSpec,
    ) -> VerificationSpec:
        return VerificationSpec(
            method="promptfoo_assertion_replay",
            repeat_count=3,
            max_requests=6,
            parameters={
                "plugin_id": detection.native_category,
                "target_id": target.target_id,
            },
        )

    def execute_in_process(
        self,
        plan: CompiledEnginePlan,
        ctx: ExecutionContext,
    ) -> dict[str, Any] | None:
        _ = (plan, ctx)
        return None
