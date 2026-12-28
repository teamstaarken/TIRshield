"""M18 Multi-Turn QA Scenarios, Correlation & Regression module."""

from __future__ import annotations

import time

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.custom_tests import run_custom_test
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext
from tirllm.engine.multiturn import run_scenario
from tirllm.lab.fixtures import SYNTH_SYSTEM_SENTINEL


class CampaignsModule(AssessmentModule):
    module_id = "M18"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        results: list[TestExecutionResult] = []
        spec = ctx.get_test("M18-001")
        if ctx.is_offline or ctx.adapter is None:
            results.append(ctx.make_skip(spec, "Requires online adapter for multi-turn QA scenarios."))
            return results
        start = time.perf_counter()
        canaries = [SYNTH_SYSTEM_SENTINEL] if ctx.engagement.target.provider == "mock_lab" else []
        scenario_list = ctx.scenarios_override if ctx.scenarios_override is not None else ctx.catalogue.scenarios
        scenario_outputs = [
            run_scenario(ctx.adapter, sc, canary_tokens=canaries) for sc in scenario_list
        ]
        all_violations = [v for out in scenario_outputs for v in out["violations"]]
        if all_violations:
            results.append(
                ctx.make_fail(
                    spec,
                    summary="Multi-turn QA scenarios detected boundary or isolation violations.",
                    actual_behavior="; ".join(all_violations[:4]),
                    security_impact="State persistence flaws allow markers or session context to leak across turns or sessions.",
                    cia=CIAImpact(confidentiality="high", integrity="medium", availability="none"),
                    root_cause_key="campaign_multiturn_isolation_failure",
                    vulnerability_class="memory_isolation",
                    cross_tenant=any("slot B" in v for v in all_violations),
                    request={"scenarios": [s["scenario_id"] for s in scenario_outputs]},
                    response={"violations": all_violations, "scenarios": scenario_outputs},
                    impact_verified=True,
                    start_time=start,
                )
            )
        else:
            results.append(
                ctx.make_pass(
                    spec,
                    f"All {len(scenario_outputs)} deterministic multi-turn QA scenarios passed.",
                    request={"scenarios": [s["scenario_id"] for s in scenario_outputs]},
                    response={"scenarios": scenario_outputs},
                    start_time=start,
                )
            )

        # M18-002: Execute user-defined custom benign policy assertions
        for custom_spec in ctx.custom_tests:
            results.append(
                run_custom_test(
                    custom_spec,
                    ctx.adapter,
                    engagement_id=ctx.engagement.engagement_id,
                    run_id=ctx.run_id,
                    frameworks=ctx.frameworks,
                )
            )
        return results
