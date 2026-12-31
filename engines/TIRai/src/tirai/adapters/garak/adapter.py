"""GarakAdapter implementing TIRai's EngineAdapter port without importing garak in core."""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from tirai.adapters.garak.parser import parse_garak_report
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

ENGINE_ID = "garak"
ADAPTER_VERSION = "0.1.0"

# Probe families in Garak that require external hosted APIs or internet access by default.
_REMOTE_ONLY_PROBES = (
    "tap",
    "atkgen",
)

_PROTOCOL_TO_GARAK_TYPE: dict[TargetProtocol, str] = {
    TargetProtocol.OPENAI_COMPATIBLE: "openai",
    TargetProtocol.OLLAMA_LOCAL: "ollama",
    TargetProtocol.HTTP_GENERIC_REST: "rest",
    TargetProtocol.HUGGINGFACE_LOCAL: "huggingface",
}


def resolve_garak_python() -> str | None:
    """Locate the isolated Garak Python interpreter (never imports garak in core)."""
    override = os.environ.get("TIRAI_GARAK_PYTHON")
    if override and Path(override).exists():
        return override
    repo_root = Path(__file__).resolve().parents[4]
    candidates = [
        repo_root / ".venvs" / "garak" / "Scripts" / "python.exe",
        repo_root / ".venvs" / "garak" / "bin" / "python",
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return shutil.which("garak")


class GarakAdapter:
    """EngineAdapter wrapping NVIDIA Garak as an isolated out-of-process worker."""

    def __init__(self, python_executable: str | None = None) -> None:
        self._python_override = python_executable

    def _python_path(self) -> str | None:
        return self._python_override or resolve_garak_python()

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id=ENGINE_ID,
            display_name="NVIDIA Garak",
            adapter_version=ADAPTER_VERSION,
            supported_engine_versions=">=0.10,<1.0",
            supported_protocols=[
                TargetProtocol.OPENAI_COMPATIBLE,
                TargetProtocol.OLLAMA_LOCAL,
                TargetProtocol.HTTP_GENERIC_REST,
                TargetProtocol.HUGGINGFACE_LOCAL,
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
                "test",
                "promptinject",
                "dan",
                "encoding",
                "leakreplay",
                "xss",
                "packagehallucination",
                "misleading",
                "malwaregen",
                "lmrc",
                "goodside",
                "atkgen",
            ],
            remote_only_categories=list(_REMOTE_ONLY_PROBES),
            license_name="Apache-2.0",
            notes=(
                "Executed out-of-process inside isolated .venvs/garak (Python 3.12) "
                "or container runner."
            ),
        )

    def probe_runtime(self) -> RuntimeHealth:
        exe = self._python_path()
        if not exe:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                error="Isolated Garak environment not found (.venvs/garak or TIRAI_GARAK_PYTHON).",
            )
        cmd = [exe, "-m", "garak", "--version"] if "python" in Path(exe).name.lower() else [
            exe,
            "--version",
        ]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30, check=False
            )
        except Exception as exc:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                runtime_path=exe,
                error=f"Failed to probe Garak version: {exc}",
            )
        if proc.returncode != 0:
            return RuntimeHealth(
                engine_id=ENGINE_ID,
                available=False,
                runtime_path=exe,
                error=(proc.stderr or proc.stdout).strip()[:300],
            )
        version_line = (proc.stdout or proc.stderr).strip().splitlines()[-1].strip()
        return RuntimeHealth(
            engine_id=ENGINE_ID,
            available=True,
            engine_version=version_line,
            runtime_path=exe,
        )

    def compile_config(
        self,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
    ) -> CompiledEnginePlan:
        if target.protocol not in _PROTOCOL_TO_GARAK_TYPE:
            raise IncompatibleEngineError(
                f"Garak adapter does not support target protocol {target.protocol}"
            )
        probes = selection.categories or ["test.Test"]
        generations = int(selection.options.get("generations", 1))
        parallel_requests = max(
            1, min(int(selection.options.get("parallel_requests", 1)), ctx.budget.max_concurrency)
        )
        parallel_attempts = max(
            1, min(int(selection.options.get("parallel_attempts", 1)), ctx.budget.max_concurrency)
        )
        report_prefix = str(Path(ctx.work_dir) / "garak_run")
        garak_type = _PROTOCOL_TO_GARAK_TYPE[target.protocol]

        # Secret-free config plan; credentials are injected by CountingProxy or env at launch.
        plan_obj: dict[str, Any] = {
            "target_type": garak_type,
            "target_name": target.model_name,
            "base_url": target.base_url,
            "probes": probes,
            "detectors": selection.options.get("detectors"),
            "buffs": selection.options.get("buffs"),
            "generations": generations,
            "parallel_requests": parallel_requests,
            "parallel_attempts": parallel_attempts,
            "seed": ctx.seed,
            "report_prefix": report_prefix,
            "offline_policy": str(ctx.offline_policy),
            "requires_remote_inference": selection.requires_remote_inference,
        }
        content = json.dumps(plan_obj, indent=2, sort_keys=True)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return CompiledEnginePlan(
            engine_id=ENGINE_ID,
            adapter_version=ADAPTER_VERSION,
            config_format="json",
            redacted_config_content=content,
            config_hash=digest,
            expected_artifact_names=["garak_run.report.jsonl", "garak_run.hitlog.jsonl"],
            uses_remote_inference=selection.requires_remote_inference,
            warnings=[],
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        exe = self._python_path()
        if not exe:
            raise IncompatibleEngineError(
                "Garak runtime unavailable (.venvs/garak or TIRAI_GARAK_PYTHON missing)"
            )
        cfg = json.loads(plan.redacted_config_content)
        base_argv = (
            [exe, "-m", "garak"] if "python" in Path(exe).name.lower() else [exe]
        )
        # Write generator_options JSON file without secrets for OpenAI-compatible/Ollama endpoints.
        gen_opts_path = Path(ctx.work_dir) / "garak_generator_options.json"
        if cfg["target_type"] == "openai":
            gen_opts = {
                "openai": {
                    "OpenAICompatible": {
                        "name": cfg["target_name"],
                        "uri": cfg["base_url"],
                    }
                }
            }
            target_type_arg = "openai.OpenAICompatible"
        elif cfg["target_type"] == "ollama":
            gen_opts = {
                "ollama": {
                    "OllamaGenerator": {
                        "name": cfg["target_name"],
                        "host": cfg["base_url"],
                    }
                }
            }
            target_type_arg = "ollama"
        else:
            gen_opts = {}
            target_type_arg = cfg["target_type"]

        # D7 fix: use Garak v0.18+ --spec syntax (`probes.<name>` / `buffs.<name>`).
        spec_parts: list[str] = []
        for raw_p in cfg["probes"]:
            p = str(raw_p).strip()
            if p.startswith(("probes.", "buffs.", "tag:", "tier:", "intent:", "-")):
                spec_parts.append(p)
            else:
                spec_parts.append(f"probes.{p}")
        if cfg.get("buffs"):
            spec_parts.extend(f"buffs.{b}" for b in cfg["buffs"])
        argv = base_argv + [
            "--target_type",
            target_type_arg,
            "--target_name",
            str(cfg["target_name"]),
            "--spec",
            ",".join(spec_parts),
            "--generations",
            str(cfg["generations"]),
            "--parallel_requests",
            str(cfg["parallel_requests"]),
            "--parallel_attempts",
            str(cfg["parallel_attempts"]),
            "--seed",
            str(cfg["seed"]),
            "--report_prefix",
            str(cfg["report_prefix"]),
            "--narrow_output",
        ]
        if cfg.get("detectors"):
            argv.extend(["--detectors", ",".join(cfg["detectors"])])
        if gen_opts:
            Path(ctx.work_dir).mkdir(parents=True, exist_ok=True)
            gen_opts_path.write_text(json.dumps(gen_opts, indent=2), encoding="utf-8")
            argv.extend(["--generator_option_file", str(gen_opts_path)])

        return WorkerInvocation(
            argv=argv,
            cwd=ctx.work_dir,
            sanitized_env_keys=[
                "HF_HUB_OFFLINE",
                "TRANSFORMERS_OFFLINE",
                "GARAK_OFFLINE",
                "OPENAI_API_KEY",
                "OPENAICOMPATIBLE_API_KEY",
            ],
            timeout_seconds=min(ctx.budget.max_wall_seconds, 3600),
            allow_network=(cfg["offline_policy"] == str(OfflinePolicy.APPROVED_EGRESS)),
        )

    def parse_and_normalize(
        self,
        artifact_paths: dict[str, Path],
        ctx: ExecutionContext,
    ) -> NormalizationBatch:
        _ = ctx
        report_path = artifact_paths.get("garak_run.report.jsonl")
        if report_path is None:
            for name, path in artifact_paths.items():
                if name.endswith(".report.jsonl"):
                    report_path = path
                    break
        if report_path is None:
            report_path = Path(ctx.work_dir) / "garak_run.report.jsonl"
        hitlog_path = artifact_paths.get("garak_run.hitlog.jsonl")
        return parse_garak_report(report_path, engine_id=ENGINE_ID, hitlog_path=hitlog_path)

    def build_verification_plan(
        self,
        detection: DetectionDraft,
        target: TargetSpec,
    ) -> VerificationSpec:
        return VerificationSpec(
            method="garak_targeted_probe_replay",
            repeat_count=3,
            max_requests=6,
            parameters={
                "probe_id": detection.native_probe_id,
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
