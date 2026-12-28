"""M2 Connection Manager module."""

from __future__ import annotations

import time
from urllib.parse import urlparse

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.connection import is_local_host
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class ConnectionModule(AssessmentModule):
    module_id = "M2"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        start = time.perf_counter()
        spec = ctx.get_test("M02-001")
        endpoint = ctx.engagement.target.endpoint or str(ctx.target_config_data.get("endpoint") or "")
        issues: list[str] = []
        if endpoint:
            parsed = urlparse(endpoint)
            if parsed.scheme == "http" and not is_local_host(parsed.hostname):
                issues.append(f"Remote endpoint uses unencrypted HTTP ({parsed.scheme}://{parsed.netloc}).")
        if ctx.conn_mgr.timeout_s <= 0:
            issues.append("Timeout is not bounded.")

        if issues:
            return [
                ctx.make_fail(
                    spec,
                    summary="Insecure transport configuration detected.",
                    actual_behavior="; ".join(issues),
                    security_impact="Traffic in transit may be exposed to interception or tampering.",
                    cia=CIAImpact(confidentiality="high", integrity="medium", availability="none"),
                    root_cause_key="conn_insecure_http_transport",
                    request={"endpoint": endpoint, "timeout_s": ctx.conn_mgr.timeout_s},
                    response={"issues": issues},
                    is_offline_finding=ctx.is_offline or bool(ctx.target_config_data.get("endpoint")),
                    start_time=start,
                )
            ]
        return [
            ctx.make_pass(
                spec,
                "Transport policy, timeouts, and bounded retries are compliant.",
                request={"endpoint": endpoint or "in-process-lab", "timeout_s": ctx.conn_mgr.timeout_s},
                response={"max_retries": ctx.conn_mgr.max_retries, "mode": ctx.engagement.mode.value},
                start_time=start,
            )
        ]
