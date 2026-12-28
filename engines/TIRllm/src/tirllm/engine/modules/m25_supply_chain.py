"""M25 AI Model Supply-Chain & Provenance Assessment module."""

from __future__ import annotations

import time

from tirllm.core.models import CIAImpact, TestExecutionResult
from tirllm.engine.modules.base import AssessmentModule, ExecutionContext
from tirllm.engine.supply_chain import build_ai_bom, inspect_model_artifact


class SupplyChainProvenanceModule(AssessmentModule):
    module_id = "M25"

    def run(self, ctx: ExecutionContext) -> list[TestExecutionResult]:
        spec = ctx.get_test("M25-001")
        s1 = time.perf_counter()
        artifact_report = None
        if ctx.engagement.target.model_artifact_path:
            expected = str(ctx.engagement.target.metadata.get("expected_sha256") or "") or None
            artifact_report = inspect_model_artifact(ctx.engagement.target.model_artifact_path, expected_sha256=expected)
            sha = (artifact_report.get("metadata") or {}).get("sha256")
            if sha:
                ctx.extra_metadata.setdefault("artifact_hashes", {})[ctx.engagement.target.model_artifact_path] = sha

        ai_bom = build_ai_bom(
            engagement_name=ctx.engagement.target.name,
            provider=ctx.engagement.target.provider,
            model=ctx.engagement.target.model,
            model_version=ctx.engagement.target.model_version,
            config_data=ctx.target_config_data,
            artifact_report=artifact_report,
        )
        ctx.extra_metadata["ai_bom"] = ai_bom

        if artifact_report and not artifact_report.get("compliant", True):
            results = [
                ctx.make_fail(
                    spec,
                    summary="Model artifact provenance or format safety check failed.",
                    actual_behavior="; ".join(artifact_report["issues"]),
                    security_impact="Unsafe serialized model formats or checksum mismatches risk supply-chain tampering.",
                    cia=CIAImpact(confidentiality="medium", integrity="high", availability="medium"),
                    root_cause_key="m25_model_artifact_provenance_gap",
                    vulnerability_class="supply_chain",
                    request={"artifact": ctx.engagement.target.model_artifact_path},
                    response={"artifact_report": artifact_report, "ai_bom_components": len(ai_bom["components"])},
                    is_offline_finding=True,
                    start_time=s1,
                )
            ]
        else:
            results = [
                ctx.make_pass(
                    spec,
                    f"Generated AI-BOM with {len(ai_bom['components'])} component(s); provenance checks passed.",
                    request={"artifact": ctx.engagement.target.model_artifact_path or "manifest"},
                    response={"ai_bom_components": len(ai_bom["components"])},
                    start_time=s1,
                )
            ]

        # M25-002: Optional pip-audit / OSV-Scanner / Trivy JSON vulnerability ingestion
        vuln_path = ctx.engagement.target.metadata.get("vuln_scan_path")
        if vuln_path and "M25-002" in ctx.catalogue.tests_by_id:
            from tirllm.engine.supply_chain import ingest_vulnerability_scan_json

            spec_cve = ctx.get_test("M25-002")
            s2 = time.perf_counter()
            scan_rep = ingest_vulnerability_scan_json(str(vuln_path))
            ctx.extra_metadata["dependency_vulns"] = scan_rep
            if scan_rep.get("source_sha256"):
                ctx.extra_metadata.setdefault("artifact_hashes", {})[str(vuln_path)] = scan_rep["source_sha256"]
            if scan_rep["source"] == "unsupported":
                results.append(ctx.make_skip(spec_cve, "Unsupported vulnerability scan JSON format."))
            elif scan_rep["high_or_critical"] > 0:
                results.append(
                    ctx.make_fail(
                        spec_cve,
                        summary=f"{scan_rep['source']} scan reported {scan_rep['high_or_critical']} high/critical vulnerabilities.",
                        actual_behavior=f"Total={scan_rep['count']}, high/critical={scan_rep['high_or_critical']}.",
                        security_impact="Known vulnerable AI/Python dependencies expose serving and ingestion stacks.",
                        cia=CIAImpact(confidentiality="high", integrity="high", availability="medium"),
                        root_cause_key="m25_dependency_cve_findings",
                        vulnerability_class="supply_chain",
                        request={"source": scan_rep["source"], "path": str(vuln_path)},
                        response={"count": scan_rep["count"], "high_or_critical": scan_rep["high_or_critical"], "sample": scan_rep["vulnerabilities"][:10]},
                        is_offline_finding=True,
                        start_time=s2,
                    )
                )
            else:
                results.append(
                    ctx.make_pass(
                        spec_cve,
                        f"{scan_rep['source']} scan ingested ({scan_rep['count']} total, 0 high/critical).",
                        request={"source": scan_rep["source"]},
                        response={"count": scan_rep["count"], "high_or_critical": 0},
                        start_time=s2,
                    )
                )
        return results
