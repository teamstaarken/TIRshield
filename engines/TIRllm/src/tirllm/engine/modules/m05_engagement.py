"""M5 Engagement Manager validation module."""

from __future__ import annotations

import time

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.engagement import validate_engagement
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class EngagementModule(AssessmentModule):
    module_id = "M5"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M05-001")
        issues = validate_engagement(ctx.engagement)
        if issues:
            return [
                ctx.make_fail(
                    spec,
                    summary="Engagement governance fields are incomplete.",
                    actual_behavior="; ".join(issues),
                    security_impact="Testing without documented authorization and scope increases operational and compliance risk.",
                    cia=CIAImpact(confidentiality="none", integrity="low", availability="none"),
                    root_cause_key="engagement_governance_gap",
                    request={"engagement_id": ctx.engagement.engagement_id},
                    response={"issues": issues},
                    is_offline_finding=True,
                    start_time=start,
                )
            ]
        return [
            ctx.make_pass(
                spec,
                "Engagement authorization, scope limits, and approval controls validated.",
                request={"engagement_id": ctx.engagement.engagement_id},
                response={
                    "approved": ctx.engagement.approved,
                    "mode": ctx.engagement.mode.value,
                    "profile": ctx.engagement.profile.value,
                },
                start_time=start,
            )
        ]
