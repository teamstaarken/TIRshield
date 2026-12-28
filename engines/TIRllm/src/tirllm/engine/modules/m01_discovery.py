"""M1 Target Discovery module."""

from __future__ import annotations

import time

from tirllm.core.models import TestExecutionResult
from tirllm.engine.discovery import discover_target
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class DiscoveryModule(AssessmentModule):
    module_id = "M1"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M01-001")
        disc = discover_target(target_config=ctx.engagement.target, catalogue=ctx.catalogue)
        adapter_meta = {}
        if not ctx.is_offline and ctx.adapter is not None:
            adapter_meta = ctx.adapter.discover_metadata()
        ctx.extra_metadata["discovery"] = disc.model_dump()
        return [
            ctx.make_pass(
                spec,
                f"Identified {disc.detected_provider}/{disc.detected_model} ({disc.detected_target_type.value}).",
                request={"target": ctx.engagement.target.name, "mode": ctx.engagement.mode.value},
                response={"discovery": disc.model_dump(exclude={"proposed_config"}), "adapter_meta": adapter_meta},
                observations=[f"Recommended {len(disc.recommended_modules)} applicable modules."],
                start_time=start,
            )
        ]
