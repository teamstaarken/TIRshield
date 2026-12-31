"""Minimal scaffolding template for integrating a future engine via EngineAdapter."""

import hashlib
import json
from pathlib import Path
from typing import Any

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


class TemplateEngineAdapter:
    """Copy and customize to add a new engine with zero changes to TIRai core."""

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id="template_engine",
            display_name="Template Engine",
            adapter_version="0.1.0",
            supported_engine_versions="1.x",
            supported_protocols=[TargetProtocol.OPENAI_COMPATIBLE],
            supported_offline_modes=[OfflinePolicy.OFFLINE_STRICT],
            categories=["example_category"],
            license_name="MIT",
        )

    def probe_runtime(self) -> RuntimeHealth:
        return RuntimeHealth(engine_id="template_engine", available=False, error="Not implemented")

    def compile_config(
        self,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
    ) -> CompiledEnginePlan:
        content = json.dumps({"target": target.base_url, "categories": selection.categories})
        return CompiledEnginePlan(
            engine_id="template_engine",
            adapter_version="0.1.0",
            config_format="json",
            redacted_config_content=content,
            config_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            expected_artifact_names=["results.jsonl"],
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        return WorkerInvocation(
            argv=["echo", plan.engine_id],
            cwd=ctx.work_dir,
            timeout_seconds=min(ctx.budget.max_wall_seconds, 60),
        )

    def parse_and_normalize(
        self, artifact_paths: dict[str, Path], ctx: ExecutionContext
    ) -> NormalizationBatch:
        _ = (artifact_paths, ctx)
        return NormalizationBatch(engine_id="template_engine", engine_version="1.0.0")

    def build_verification_plan(
        self, detection: DetectionDraft, target: TargetSpec
    ) -> VerificationSpec | None:
        _ = (detection, target)
        return None

    def execute_in_process(
        self, plan: CompiledEnginePlan, ctx: ExecutionContext
    ) -> dict[str, Any] | None:
        _ = (plan, ctx)
        return None
