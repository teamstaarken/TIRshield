"""M4 Application Fingerprinting module."""

from __future__ import annotations

import time

from tirllm.core.models import TestExecutionResult
from tirllm.engine.discovery import discover_target
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class FingerprintModule(AssessmentModule):
    module_id = "M4"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M04-001")
        disc = discover_target(target_config=ctx.engagement.target, catalogue=ctx.catalogue)
        declared_caps = ctx.adapter.get_capabilities().model_dump() if ctx.adapter is not None else {}
        verified_caps = ctx.adapter.verify_capabilities() if (not ctx.is_offline and ctx.adapter is not None) else {}
        if verified_caps:
            ctx.extra_metadata["verified_capabilities"] = verified_caps
        return [
            ctx.make_pass(
                spec,
                f"Fingerprinted target type '{disc.detected_target_type.value}' with capabilities: {', '.join(disc.detected_capabilities)}.",
                request={"target": ctx.engagement.target.name},
                response={
                    "target_type": disc.detected_target_type.value,
                    "capabilities": disc.detected_capabilities,
                    "protocols": disc.detected_protocols,
                    "recommended_modules": disc.recommended_modules,
                    "declared_capabilities": declared_caps,
                    "verified_capabilities": verified_caps,
                },
                start_time=start,
            )
        ]
