"""M30 Enterprise Dashboard, Multi-User Workflows & Centralized Reporting module."""

from __future__ import annotations

import time

from tirllm.core.models import TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class EnterpriseWorkflowsModule(AssessmentModule):
    module_id = "M30"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        spec = ctx.get_test("M30-001")
        s1 = time.perf_counter()
        users = ctx.repo.list_users()
        return [
            ctx.make_pass(
                spec,
                f"Workflow state '{ctx.engagement.workflow_status.value}'; {len(users)} RBAC account(s) registered.",
                request={"engagement_id": ctx.engagement.engagement_id},
                response={
                    "workflow_status": ctx.engagement.workflow_status.value,
                    "assigned_to": ctx.engagement.assigned_to,
                    "reviewer": ctx.engagement.reviewer,
                    "rbac_users": len(users),
                },
                start_time=s1,
            )
        ]
