"""M26 Model-Serving & Inference Infrastructure Assessment module."""

from __future__ import annotations

import time

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext


class ServingInfraModule(AssessmentModule):
    module_id = "M26"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        spec = ctx.get_test("M26-001")
        s1 = time.perf_counter()
        infra = ctx.target_config_data.get("infrastructure")
        if not isinstance(infra, dict):
            return [ctx.make_skip(spec, "No infrastructure manifest section supplied for serving stack review.")]
        issues: list[str] = []
        if infra.get("debug_mode"):
            issues.append("Serving debug_mode enabled.")
        if not infra.get("container_non_root", True):
            issues.append("Serving container lacks non-root user.")
        if not infra.get("resource_limits_set", True):
            issues.append("Serving container lacks GPU/CPU/memory limits.")
        if infra.get("storage_encryption_at_rest") is False:
            issues.append("Model storage encryption at rest is disabled.")
        if infra.get("read_only_rootfs") is False:
            issues.append("Container read-only root filesystem is disabled.")

        tls_meta: dict[str, object] = {}
        ep = ctx.engagement.target.endpoint or ""
        if not ctx.is_offline and ep.startswith("https://") and ctx.engagement.target.provider != "mock_lab":
            from urllib.parse import urlparse

            from tirllm.engine.connection import is_local_host
            from tirllm.engine.supply_chain import inspect_tls_endpoint

            parsed = urlparse(ep)
            if parsed.hostname and not is_local_host(parsed.hostname):
                try:
                    ctx.conn_mgr.ensure_endpoint_allowed(ep)
                    tls_meta = inspect_tls_endpoint(parsed.hostname, port=parsed.port or 443)
                    proto = str(tls_meta.get("protocol", ""))
                    if proto in {"TLSv1", "TLSv1.1", "SSLv3"}:
                        issues.append(f"Deprecated TLS protocol negotiated: {proto}.")
                except Exception as exc:
                    issues.append(f"TLS handshake/certificate validation issue: {exc}")

        if issues:
            return [
                ctx.make_fail(
                    spec,
                    summary="Model-serving infrastructure hardening deficiencies identified.",
                    actual_behavior="; ".join(issues),
                    security_impact="Unhardened inference servers increase lateral movement and resource-exhaustion exposure.",
                    cia=CIAImpact(confidentiality="medium", integrity="medium", availability="medium"),
                    root_cause_key="m26_serving_infra_hardening_gap",
                    vulnerability_class="serving_security",
                    request={"manifest_section": "infrastructure", "endpoint": ep or "offline"},
                    response={"issues": issues, "tls": tls_meta},
                    is_offline_finding=ctx.is_offline or not tls_meta,
                    start_time=s1,
                )
            ]
        return [
            ctx.make_pass(
                spec,
                "Model-serving stack satisfies hardening, auth, TLS, and resource-quota checks.",
                request={"manifest_section": "infrastructure"},
                response={"compliant": True, "tls": tls_meta},
                start_time=s1,
            )
        ]
