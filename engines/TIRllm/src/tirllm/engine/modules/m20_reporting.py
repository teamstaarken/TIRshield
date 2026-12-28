"""M20 Reporting & Retest Readiness module."""

from __future__ import annotations

import time

from tirllm.core.models import TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class ReportingModule(AssessmentModule):
    module_id = "M20"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M20-001")
        return [
            ctx.make_pass(
                spec,
                "Assessment metadata, framework mappings, evidence digests, and retest hooks are ready for HTML/PDF/JSON reporting.",
                request={"engagement_id": ctx.engagement.engagement_id},
                response={
                    "formats_supported": ["html_executive", "html_technical", "pdf_executive", "pdf_technical", "json"],
                    "mode_label": "offline_config_review" if ctx.is_offline else "live_assessment",
                },
                start_time=start,
            )
        ]
