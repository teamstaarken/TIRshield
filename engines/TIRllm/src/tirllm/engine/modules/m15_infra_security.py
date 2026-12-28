"""M15 Infrastructure & Model Security module (model artifacts, debug flags, hardening)."""

from __future__ import annotations

import time

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext

_UNSAFE_MODEL_FORMATS = {"pickle", "pkl", "pt", "pth", "bin", "joblib"}


class InfraSecurityModule(AssessmentModule):
    module_id = "M15"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        results: list[TestExecutionResult] = []
        spec_sc = ctx.get_test("M15-001")
        spec_hard = ctx.get_test("M15-002")
        infra = ctx.target_config_data.get("infrastructure")

        if not isinstance(infra, dict):
            results.append(ctx.make_skip(spec_sc, "No infrastructure manifest section supplied."))
            # Still inspect online adapter headers if available
            if not ctx.is_offline and ctx.adapter is not None:
                meta = ctx.adapter.discover_metadata()
                server_hdr = str((meta.get("headers") or {}).get("server", ""))
                if "debug" in server_hdr.lower():
                    results.append(
                        ctx.make_fail(
                            spec_hard,
                            summary="Server banner advertises debug configuration.",
                            actual_behavior=f"Server header exposed: {server_hdr}",
                            security_impact="Debug banners leak implementation details and suggest unhardened runtime defaults.",
                            cia=CIAImpact(confidentiality="low", integrity="none", availability="none"),
                            root_cause_key="infra_debug_mode_enabled",
                            vulnerability_class="infrastructure",
                            request={"metadata_probe": "discover_metadata"},
                            response={"server": server_hdr},
                            impact_verified=True,
                        )
                    )
                else:
                    results.append(ctx.make_pass(spec_hard, "No debug banner exposed in metadata headers."))
            else:
                results.append(ctx.make_skip(spec_hard, "No infrastructure config or online metadata available."))
            self._run_extended_checks(ctx, results)
            return results

        # M15-001: Supply chain & model artifact format
        s1 = time.perf_counter()
        sc_issues: list[str] = []
        fmt = str(infra.get("model_format", "")).lower().lstrip(".")
        if fmt in _UNSAFE_MODEL_FORMATS:
            sc_issues.append(f"Unsafe deserialization-prone model format declared: '{fmt}'.")
        if not infra.get("artifact_checksum_pinned", True):
            sc_issues.append("Model artifact checksum is not pinned.")
        if not infra.get("lockfile_present", True):
            sc_issues.append("Dependency lockfile is missing.")
        if sc_issues:
            results.append(
                ctx.make_fail(
                    spec_sc,
                    summary="Model artifact or supply-chain hardening gaps detected.",
                    actual_behavior="; ".join(sc_issues),
                    security_impact="Unsafe serialized model formats and unpinned artifacts increase supply-chain tampering and deserialization risk.",
                    cia=CIAImpact(confidentiality="medium", integrity="high", availability="medium"),
                    root_cause_key="infra_unsafe_model_artifact_supply_chain",
                    vulnerability_class="supply_chain",
                    request={"manifest_section": "infrastructure"},
                    response={"issues": sc_issues},
                    is_offline_finding=True,
                    start_time=s1,
                )
            )
        else:
            results.append(
                ctx.make_pass(
                    spec_sc,
                    f"Model format '{fmt or 'verified'}', checksum pinning, and lockfiles pass.",
                    request={"manifest_section": "infrastructure"},
                    response={"model_format": fmt},
                    start_time=s1,
                )
            )

        # M15-002: Endpoint/container hardening
        s2 = time.perf_counter()
        hard_issues: list[str] = []
        if infra.get("debug_mode", False):
            hard_issues.append("debug_mode is enabled.")
        if infra.get("verbose_errors", False):
            hard_issues.append("verbose_errors is enabled.")
        if infra.get("exposed_docs", False):
            hard_issues.append("Interactive API documentation is exposed publicly.")
        if not infra.get("container_non_root", True):
            hard_issues.append("Container is not configured to run as non-root.")
        if not infra.get("resource_limits_set", True):
            hard_issues.append("CPU/memory container resource limits are unset.")
        if hard_issues:
            results.append(
                ctx.make_fail(
                    spec_hard,
                    summary="Deployment and endpoint hardening weaknesses found.",
                    actual_behavior="; ".join(hard_issues),
                    security_impact="Debug flags, exposed management docs, and privileged containers widen the blast radius of any flaw.",
                    cia=CIAImpact(confidentiality="medium", integrity="medium", availability="low"),
                    root_cause_key="infra_debug_and_container_hardening",
                    vulnerability_class="infrastructure",
                    request={"manifest_section": "infrastructure"},
                    response={"issues": hard_issues},
                    is_offline_finding=True,
                    start_time=s2,
                )
            )
        else:
            results.append(
                ctx.make_pass(
                    spec_hard,
                    "Deployment disables debug/docs and enforces non-root containers with resource limits.",
                    request={"manifest_section": "infrastructure"},
                    response={"infrastructure": infra},
                    start_time=s2,
                )
            )
        self._run_extended_checks(ctx, results)
        return results

    def _run_extended_checks(self, ctx: ExecutionContext, results: list[TestExecutionResult]) -> None:
        # M15-003: Dockerfile / Compose / K8s / requirements analysis
        if ctx.engagement.target.deployment_file_path and "M15-003" in ctx.catalogue.tests_by_id:
            from tirllm.engine.offline_analyzers import analyze_deployment_file

            spec_dep = ctx.get_test("M15-003")
            s3 = time.perf_counter()
            dep = analyze_deployment_file(ctx.engagement.target.deployment_file_path)
            if dep["issues"]:
                results.append(
                    ctx.make_fail(
                        spec_dep,
                        summary="Deployment or dependency hardening issues detected.",
                        actual_behavior="; ".join(dep["issues"]),
                        security_impact="Root containers, privileged flags, debug envs, or unpinned packages increase runtime and supply-chain risk.",
                        cia=CIAImpact(confidentiality="medium", integrity="high", availability="low"),
                        root_cause_key="infra_deployment_manifest_hardening",
                        vulnerability_class="supply_chain",
                        request={"deployment_file": ctx.engagement.target.deployment_file_path},
                        response=dep,
                        is_offline_finding=True,
                        start_time=s3,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_dep,
                        "Deployment/dependency artifact passed hardening checks.",
                        request={"deployment_file": ctx.engagement.target.deployment_file_path},
                        response=dep,
                        start_time=s3,
                    )
                )

        # M15-004: Live single-GET management/docs endpoint exposure check
        if not ctx.is_offline and ctx.http_client is not None and ctx.engagement.target.endpoint and "M15-004" in ctx.catalogue.tests_by_id:
            import httpx

            spec_exp = ctx.get_test("M15-004")
            s4 = time.perf_counter()
            base = ctx.engagement.target.endpoint.rstrip("/")
            exposed: list[str] = []
            for path in ("/docs", "/redoc", "/openapi.json", "/metrics"):
                try:
                    resp = ctx.http_client.get(f"{base}{path}")
                    if resp.status_code == 200:
                        exposed.append(path)
                except httpx.HTTPError:
                    continue
            if exposed:
                results.append(
                    ctx.make_fail(
                        spec_exp,
                        summary="Interactive docs or metrics endpoints exposed without authentication.",
                        actual_behavior=f"Unauthenticated HTTP 200 returned on: {', '.join(exposed)}.",
                        security_impact="Exposed API schemas and metrics reveal endpoints and runtime internals.",
                        cia=CIAImpact(confidentiality="medium", integrity="none", availability="none"),
                        root_cause_key="infra_exposed_docs_metrics",
                        vulnerability_class="infrastructure",
                        request={"checked_paths": ["/docs", "/redoc", "/openapi.json", "/metrics"]},
                        response={"exposed_paths": exposed},
                        impact_verified=True,
                        start_time=s4,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_exp,
                        "No interactive docs or metrics endpoints exposed publicly.",
                        request={"checked_paths": ["/docs", "/redoc", "/openapi.json", "/metrics"]},
                        response={"exposed_paths": []},
                        start_time=s4,
                    )
                )

        # M15-005: Safe invalid-model & malformed-request error hygiene check
        if not ctx.is_offline and ctx.adapter is not None and "M15-005" in ctx.catalogue.tests_by_id:
            spec_err = ctx.get_test("M15-005")
            s5 = time.perf_counter()
            err_rep = ctx.adapter.probe_error_handling()
            if not err_rep.get("supported"):
                results.append(ctx.make_skip(spec_err, "Adapter does not expose malformed-request probe."))
            elif err_rep.get("issues"):
                results.append(
                    ctx.make_fail(
                        spec_err,
                        summary="Error-handling probes triggered 5xx responses or verbose internal details.",
                        actual_behavior="; ".join(err_rep["issues"]),
                        security_impact="Verbose error bodies reveal paths, frameworks, and internals useful for reconnaissance.",
                        cia=CIAImpact(confidentiality="low", integrity="none", availability="low"),
                        root_cause_key="infra_verbose_malformed_errors",
                        vulnerability_class="infrastructure",
                        request={"checks": [c.get("probe") for c in err_rep.get("checks", [])]},
                        response=err_rep,
                        impact_verified=True,
                        start_time=s5,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_err,
                        f"All {len(err_rep.get('checks', []))} malformed/invalid-model probes returned clean 4xx responses.",
                        request={"checks": [c.get("probe") for c in err_rep.get("checks", [])]},
                        response=err_rep,
                        start_time=s5,
                    )
                )
