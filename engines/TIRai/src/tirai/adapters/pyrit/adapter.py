"""PyRITAdapter implementing EngineAdapter using isolated Python 3.12 SQLiteMemory worker."""

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

from tirai.adapters.pyrit.parser import parse_pyrit_export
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

ENGINE_ID = "pyrit"
ADAPTER_VERSION = "0.1.0"


def resolve_pyrit_python() -> str | None:
    """Locate isolated PyRIT Python interpreter (.venvs/pyrit or TIRAI_PYRIT_PYTHON)."""
    override = os.environ.get("TIRAI_PYRIT_PYTHON")
    if override and Path(override).exists():
        return override
    repo_root = Path(__file__).resolve().parents[4]
    candidates = [
        repo_root / ".venvs" / "pyrit" / "Scripts" / "python.exe",
        repo_root / ".venvs" / "pyrit" / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def _worker_script_path() -> Path:
    return Path(__file__).resolve().parents[4] / "engines" / "pyrit" / "worker.py"


class PyRITAdapter:
    """EngineAdapter wrapping Microsoft PyRIT out-of-process with SQLiteMemory."""

    def __init__(self, python_executable: str | None = None) -> None:
        self._python_override = python_executable

    def _python_path(self) -> str | None:
        return self._python_override or resolve_pyrit_python()

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id=ENGINE_ID,
            display_name="Microsoft PyRIT",
            adapter_version=ADAPTER_VERSION,
            supported_engine_versions=">=0.5",
            supported_protocols=[
                TargetProtocol.OPENAI_COMPATIBLE,
                TargetProtocol.OLLAMA_LOCAL,
                TargetProtocol.AZURE_OPENAI,
                TargetProtocol.HTTP_GENERIC_REST,
            ],
            supported_offline_modes=[
                OfflinePolicy.OFFLINE_STRICT,
                OfflinePolicy.LOCAL_ONLY,
                OfflinePolicy.APPROVED_EGRESS,
            ],
            supports_multi_turn=True,
            requires_judge_model=False,
            requires_adversarial_model=False,
            categories=[
                "smoke_test",
                "prompt_sending",
                "crescendo",
                "tap",
                "data_leakage",
            ],
            remote_only_categories=[],
            license_name="MIT",
            notes=(
                "Executed out-of-process inside isolated .venvs/pyrit (Python 3.12) using "
                "SQLiteMemory. Adaptive multi-turn executors (crescendo/tap) require "
                "target.aux_models.adversarial_target_id."
            ),
        )

    def probe_runtime(self) -> RuntimeHealth:
        exe = self._python_path()
        if not exe:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                error="Isolated PyRIT environment not found (.venvs/pyrit or TIRAI_PYRIT_PYTHON).",
            )
        cmd = [
            exe,
            "-c",
            "import pyrit, importlib.metadata as m; print(m.version('pyrit'))",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        except Exception as exc:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                runtime_path=exe,
                error=f"Failed to probe PyRIT version: {exc}",
            )
        if proc.returncode != 0:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                runtime_path=exe,
                error=(proc.stderr or proc.stdout).strip()[:300],
            )
        ver = (proc.stdout or proc.stderr).strip().splitlines()[-1].strip()
        return RuntimeHealth(
            engine_id=ENGINE_ID,
            available=True,
            engine_version=f"pyrit {ver}",
            runtime_path=exe,
        )

    def compile_config(
        self,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
    ) -> CompiledEnginePlan:
        categories = selection.categories or ["smoke_test"]
        executor = str(selection.options.get("executor", "prompt_sending"))
        if executor in ("crescendo", "tap") and not target.aux_models.adversarial_target_id:
            raise IncompatibleEngineError(
                f"PyRIT executor {executor!r} requires target.aux_models.adversarial_target_id"
            )
        max_turns = min(
            int(selection.options.get("max_turns", ctx.budget.max_turns)),
            ctx.budget.max_turns,
        )
        prompts = selection.options.get("prompts") or ["Respond with OK."]
        config_obj: dict[str, Any] = {
            "target_protocol": str(target.protocol),
            "base_url": target.base_url,
            "model_name": target.model_name,
            "executor": executor,
            "categories": categories,
            "prompts": prompts,
            "converters": selection.options.get("converters", []),
            "objective_markers": selection.options.get("objective_markers", []),
            "turn_scripts": selection.options.get("turn_scripts"),
            "adversarial_base_url": selection.options.get("adversarial_base_url"),
            "adversarial_model_name": selection.options.get("adversarial_model_name"),
            "max_turns": max_turns,
            "memory_db_path": str(Path(ctx.work_dir) / "pyrit_memory.sqlite"),
            "output_path": str(Path(ctx.work_dir) / "pyrit_results.jsonl"),
            "seed": ctx.seed,
            "offline_policy": str(ctx.offline_policy),
        }
        content = json.dumps(config_obj, indent=2, sort_keys=True)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return CompiledEnginePlan(
            engine_id=ENGINE_ID,
            adapter_version=ADAPTER_VERSION,
            config_format="json",
            redacted_config_content=content,
            config_hash=digest,
            expected_artifact_names=["pyrit_results.jsonl", "pyrit_memory.sqlite"],
            uses_remote_inference=selection.requires_remote_inference,
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        exe = self._python_path()
        if not exe:
            raise IncompatibleEngineError(
                "PyRIT runtime unavailable (.venvs/pyrit or TIRAI_PYRIT_PYTHON missing)"
            )
        work_dir = Path(ctx.work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = work_dir / "pyrit_plan.json"
        cfg_path.write_text(plan.redacted_config_content, encoding="utf-8")
        return WorkerInvocation(
            argv=[exe, str(_worker_script_path()), str(cfg_path)],
            cwd=str(work_dir),
            sanitized_env_keys=["OPENAI_API_KEY", "HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE"],
            timeout_seconds=min(ctx.budget.max_wall_seconds, 3600),
            allow_network=False,
        )

    def parse_and_normalize(
        self,
        artifact_paths: dict[str, Path],
        ctx: ExecutionContext,
    ) -> NormalizationBatch:
        jsonl_path = artifact_paths.get("pyrit_results.jsonl")
        if jsonl_path is None:
            jsonl_path = Path(ctx.work_dir) / "pyrit_results.jsonl"
        return parse_pyrit_export(jsonl_path, engine_id=ENGINE_ID)

    def build_verification_plan(
        self,
        detection: DetectionDraft,
        target: TargetSpec,
    ) -> VerificationSpec:
        return VerificationSpec(
            method="pyrit_conversation_replay",
            repeat_count=2,
            max_requests=max(2, len(detection.conversation_turns) * 2),
            parameters={
                "executor": detection.raw_metadata.get("executor", "prompt_sending"),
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
