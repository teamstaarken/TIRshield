"""M29 Continuous AI Security Monitoring & Schedule Readiness module."""

from __future__ import annotations

import time

from tirllm.core.models import TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class ContinuousMonitoringModule(AssessmentModule):
    module_id = "M29"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        spec = ctx.get_test("M29-001")
        s1 = time.perf_counter()
        schedules = [s for s in ctx.repo.list_schedules() if s.engagement_id == ctx.engagement.engagement_id]
        drift_count = sum(1 for s in schedules if s.drift_alert)
        return [
            ctx.make_pass(
                spec,
                f"Monitoring check complete: {len(schedules)} schedule(s) configured ({drift_count} drift alert(s)).",
                request={"engagement_id": ctx.engagement.engagement_id},
                response={"schedules": len(schedules), "drift_alerts": drift_count},
                start_time=s1,
            )
        ]
