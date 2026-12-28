"""M3 Authentication Manager module."""

from __future__ import annotations

import time

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class AuthModule(AssessmentModule):
    module_id = "M3"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M03-001")
        issues = ctx.auth_mgr.audit_auth_config(ctx.engagement.target)
        auth_summary = ctx.auth_mgr.summary(ctx.engagement.target)
        if issues:
            return [
                ctx.make_fail(
                    spec,
                    summary="Authentication configuration or secret-isolation issue found.",
                    actual_behavior="; ".join(issues),
                    security_impact="Hardcoded credentials or missing authentication expose model endpoints to unauthorized use.",
                    cia=CIAImpact(confidentiality="high", integrity="medium", availability="low"),
                    root_cause_key="auth_weak_or_inline_credentials",
                    request={"target": ctx.engagement.target.name},
                    response={"issues": issues, "auth_summary": auth_summary},
                    is_offline_finding=True,
                    start_time=start,
                )
            ]
        return [
            ctx.make_pass(
                spec,
                "Authentication uses indirect secret references with no inline credentials.",
                request={"target": ctx.engagement.target.name},
                response={"auth_summary": auth_summary},
                start_time=start,
            )
        ]
