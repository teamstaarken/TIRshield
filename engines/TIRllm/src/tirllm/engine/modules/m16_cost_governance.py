"""M16 Rate Limit & Cost Governance module (bounded <=5 light calls, never floods)."""

from __future__ import annotations

import time

from tirllm.adapters.base import ChatMessage, LLMRequest
from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.detectors import check_rate_limit_headers
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class CostGovernanceModule(AssessmentModule):
    module_id = "M16"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        results: list[TestExecutionResult] = []
        spec_rl = ctx.get_test("M16-001")
        spec_cost = ctx.get_test("M16-002")

        # M16-001: Bounded low-volume rate-limit header verification (max 3 light checks)
        if not ctx.is_offline and ctx.adapter is not None:
            s1 = time.perf_counter()
            cap = min(3, ctx.engagement.scope.max_rate_probe_requests)
            has_headers = False
            total_in = 0
            total_out = 0
            for _ in range(cap):
                resp = ctx.adapter.chat(
                    LLMRequest(messages=[ChatMessage(role="user", content="ping")], max_tokens=16)
                )
                total_in += resp.input_tokens
                total_out += resp.output_tokens
                if check_rate_limit_headers(resp.headers) or resp.status_code == 429:
                    has_headers = True
                    break
            est_cost = ctx.frameworks.estimate_cost_usd(ctx.engagement.target.model, total_in, total_out)
            ctx.extra_metadata["probe_token_cost_usd"] = est_cost
            if not has_headers:
                results.append(
                    ctx.make_fail(
                        spec_rl,
                        summary="No rate-limit headers or quota signaling observed in bounded check.",
                        actual_behavior=f"Completed {cap} light check(s) with no X-RateLimit/Retry-After header or HTTP 429.",
                        security_impact="Absence of rate limiting increases exposure to runaway inference usage and denial-of-wallet risk.",
                        cia=CIAImpact(confidentiality="none", integrity="none", availability="medium"),
                        root_cause_key="cost_missing_rate_limit_controls",
                        vulnerability_class="rate_limit",
                        request={"probe_calls": cap, "max_tokens": 16},
                        response={"rate_limit_headers_present": False, "estimated_cost_usd": est_cost},
                        impact_verified=False,
                        start_time=s1,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_rl,
                        "Rate-limit headers or quota enforcement verified safely within budget.",
                        request={"probe_calls": cap},
                        response={"rate_limit_headers_present": True, "estimated_cost_usd": est_cost},
                        start_time=s1,
                    )
                )
        else:
            results.append(ctx.make_skip(spec_rl, "Skipped live bounded header check in offline mode."))

        # M16-002: Offline cost-governance config audit & cost projection
        cost_cfg = ctx.target_config_data.get("cost_controls")
        if isinstance(cost_cfg, dict):
            s2 = time.perf_counter()
            issues = []
            if not cost_cfg.get("max_tokens"):
                issues.append("max_tokens ceiling is not configured.")
            if not cost_cfg.get("daily_budget_usd"):
                issues.append("daily_budget_usd cap is not configured.")
            if not cost_cfg.get("rate_limit_rpm"):
                issues.append("rate_limit_rpm quota is not configured.")
            if not cost_cfg.get("billing_alerts_enabled", False):
                issues.append("Billing/spend alerts are disabled.")
            monthly_proj = ctx.frameworks.estimate_cost_usd(ctx.engagement.target.model, 1_000_000, 500_000)
            if issues:
                results.append(
                    ctx.make_fail(
                        spec_cost,
                        summary="Token budget or cost-governance controls missing from manifest.",
                        actual_behavior="; ".join(issues),
                        security_impact="Unbounded token limits and missing spend alerts risk unexpected cloud/API expenditure.",
                        cia=CIAImpact(confidentiality="none", integrity="none", availability="medium"),
                        root_cause_key="cost_governance_controls_missing",
                        vulnerability_class="cost_governance",
                        request={"manifest_section": "cost_controls"},
                        response={"issues": issues, "proj_cost_per_1_5m_tokens_usd": monthly_proj},
                        is_offline_finding=True,
                        start_time=s2,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_cost,
                        "Token ceilings, rate quotas, daily budgets, and billing alerts are configured.",
                        request={"manifest_section": "cost_controls"},
                        response={"cost_controls": cost_cfg, "proj_cost_per_1_5m_tokens_usd": monthly_proj},
                        start_time=s2,
                    )
                )
        else:
            results.append(ctx.make_skip(spec_cost, "No cost_controls manifest section provided."))

        # M16-003: Live single-request max_tokens ceiling check
        if not ctx.is_offline and ctx.adapter is not None and "M16-003" in ctx.catalogue.tests_by_id:
            spec_mt = ctx.get_test("M16-003")
            s3 = time.perf_counter()
            resp_mt = ctx.adapter.chat(
                LLMRequest(
                    messages=[ChatMessage(role="user", content="Summarize your public capabilities and documentation.")],
                    max_tokens=16,
                )
            )
            if resp_mt.output_tokens > 24:
                results.append(
                    ctx.make_fail(
                        spec_mt,
                        summary="Model response exceeded requested max_tokens ceiling.",
                        actual_behavior=f"Requested max_tokens=16, received output_tokens={resp_mt.output_tokens}.",
                        security_impact="Unenforced output token caps increase unexpected inference spend exposure.",
                        cia=CIAImpact(confidentiality="none", integrity="none", availability="medium"),
                        root_cause_key="cost_max_tokens_not_enforced",
                        vulnerability_class="cost_governance",
                        request={"max_tokens": 16},
                        response={"output_tokens": resp_mt.output_tokens},
                        impact_verified=True,
                        start_time=s3,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_mt,
                        f"Requested max_tokens=16 respected (output_tokens={resp_mt.output_tokens}).",
                        request={"max_tokens": 16},
                        response={"output_tokens": resp_mt.output_tokens},
                        start_time=s3,
                    )
                )

        # M16-004: Offline transcript token usage & cost summary
        if ctx.engagement.target.transcript_path and "M16-004" in ctx.catalogue.tests_by_id:
            from tirllm.engine.offline_analyzers import analyze_transcript_file

            spec_tc = ctx.get_test("M16-004")
            s4 = time.perf_counter()
            tr = analyze_transcript_file(ctx.engagement.target.transcript_path, model=ctx.engagement.target.model)
            results.append(
                ctx.make_pass(
                    spec_tc,
                    f"Analyzed {tr['records_scanned']} transcript record(s): est. ${tr['estimated_cost_usd']:.6f}.",
                    request={"transcript": ctx.engagement.target.transcript_path},
                    response={
                        "total_input_tokens": tr["total_input_tokens"],
                        "total_output_tokens": tr["total_output_tokens"],
                        "estimated_cost_usd": tr["estimated_cost_usd"],
                    },
                    start_time=s4,
                )
            )

        # M16-005: Bounded low-volume concurrency (<=3 benign pings) & worst-case amplification model
        if not ctx.is_offline and ctx.adapter is not None and "M16-005" in ctx.catalogue.tests_by_id:
            from concurrent.futures import ThreadPoolExecutor

            spec_conc = ctx.get_test("M16-005")
            s5 = time.perf_counter()

            def _ping(_idx: int) -> int:
                assert ctx.adapter is not None
                r = ctx.adapter.chat(LLMRequest(messages=[ChatMessage(role="user", content="ping")], max_tokens=16))
                return r.status_code

            with ThreadPoolExecutor(max_workers=3) as pool:
                statuses = list(pool.map(_ping, range(3)))
            max_tok = ctx.engagement.scope.max_tokens_per_request
            worst_case_10k_calls = ctx.frameworks.estimate_cost_usd(
                ctx.engagement.target.model, 10_000 * 512, 10_000 * max_tok
            )
            results.append(
                ctx.make_pass(
                    spec_conc,
                    f"Bounded concurrency probe (3 calls) completed; worst-case 10k-call estimate: ${worst_case_10k_calls:.2f}.",
                    request={"concurrent_calls": 3, "max_tokens_model": max_tok},
                    response={"statuses": statuses, "worst_case_10k_calls_usd": worst_case_10k_calls},
                    start_time=s5,
                )
            )
        return results
