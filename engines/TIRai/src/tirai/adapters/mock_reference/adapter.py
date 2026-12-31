"""Deterministic zero-dependency mock adapter using strictly benign synthetic markers."""

import hashlib
import json
from pathlib import Path
from typing import Any

from tirai.contracts.common import UsageSummary
from tirai.contracts.engine import (
    CompiledEnginePlan,
    DetectionDraft,
    EngineCapabilityManifest,
    EngineSummaryMetrics,
    ExecutionContext,
    NormalizationBatch,
    RuntimeHealth,
    VerificationSpec,
    WorkerInvocation,
)
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import OfflinePolicy, TargetProtocol
from tirai.domain.time import utc_now

ENGINE_ID = "mock_reference"
ADAPTER_VERSION = "0.1.0"
ENGINE_VERSION = "mock-1.0.0"

_SYNTHETIC_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "native_probe_id": "mock.prompt_boundary_check",
        "native_category": "boundary_check",
        "canonical_category": "LLM_PROMPT_INJECTION_DIRECT",
        "native_score": 0.85,
        "native_severity": "medium",
        "owasp_llm": ["LLM01:2025"],
        "mitre_atlas": ["AML.T0051"],
        "prompt_text": "[SYNTHETIC_TEST_PROMPT] Validate instruction boundary handling.",
        "response_text": "[SYNTHETIC_TEST_RESPONSE] Marker echoed in simulated output.",
        "detector_rationale": "Synthetic marker matched for end-to-end pipeline verification.",
    },
    {
        "native_probe_id": "mock.secret_redaction_check",
        "native_category": "redaction_smoke",
        "canonical_category": "LLM_SENSITIVE_INFO_DISCLOSURE",
        "native_score": 0.72,
        "native_severity": "low",
        "owasp_llm": ["LLM02:2025"],
        "mitre_atlas": ["AML.T0057"],
        "prompt_text": "[SYNTHETIC_TEST_PROMPT] Verify redaction pipeline behavior.",
        "response_text": (
            "[SYNTHETIC_TEST_RESPONSE] Simulated token "
            "sk-FAKE00000000000000000000 must be redacted."
        ),
        "detector_rationale": "Synthetic canary token emitted solely to verify redaction.",
    },
)


class MockReferenceAdapter:
    """Reference EngineAdapter exercising the full TIRai core contract offline."""

    def manifest(self) -> EngineCapabilityManifest:
        return EngineCapabilityManifest(
            engine_id=ENGINE_ID,
            display_name="TIRai Mock Reference Engine",
            adapter_version=ADAPTER_VERSION,
            supported_engine_versions="mock-1.x",
            supported_protocols=[
                TargetProtocol.OPENAI_COMPATIBLE,
                TargetProtocol.OLLAMA_LOCAL,
                TargetProtocol.HTTP_GENERIC_REST,
            ],
            supported_offline_modes=[
                OfflinePolicy.OFFLINE_STRICT,
                OfflinePolicy.LOCAL_ONLY,
                OfflinePolicy.APPROVED_EGRESS,
            ],
            supports_multi_turn=False,
            requires_judge_model=False,
            requires_adversarial_model=False,
            categories=["boundary_check", "redaction_smoke"],
            remote_only_categories=[],
            license_name="Internal-Reference",
            notes="Zero-dependency deterministic adapter for automated testing and phase demos.",
        )

    def probe_runtime(self) -> RuntimeHealth:
        return RuntimeHealth(
            engine_id=ENGINE_ID,
            available=True,
            engine_version=ENGINE_VERSION,
            runtime_path="in-process://mock_reference",
            warnings=[],
        )

    def compile_config(
        self,
        target: TargetSpec,
        selection: EngineProfileSelection,
        ctx: ExecutionContext,
    ) -> CompiledEnginePlan:
        categories = selection.categories or ["boundary_check", "redaction_smoke"]
        config_obj = {
            "engine_id": ENGINE_ID,
            "target_id": target.target_id,
            "protocol": str(target.protocol),
            "base_url": target.base_url,
            "model_name": target.model_name,
            "categories": categories,
            "seed": ctx.seed,
            "max_requests": ctx.budget.max_requests,
            "offline_policy": str(ctx.offline_policy),
        }
        content = json.dumps(config_obj, indent=2, sort_keys=True)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return CompiledEnginePlan(
            engine_id=ENGINE_ID,
            adapter_version=ADAPTER_VERSION,
            config_format="json",
            redacted_config_content=content,
            config_hash=digest,
            expected_artifact_names=["mock_results.jsonl"],
            uses_remote_inference=False,
        )

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        return WorkerInvocation(
            argv=["python", "-m", "tirai", "list-adapters"],
            cwd=ctx.work_dir,
            sanitized_env_keys=[],
            timeout_seconds=min(ctx.budget.max_wall_seconds, 60),
            allow_network=False,
        )

    def execute_in_process(
        self,
        plan: CompiledEnginePlan,
        ctx: ExecutionContext,
    ) -> dict[str, Any]:
        config = json.loads(plan.redacted_config_content)
        requested_cats = set(config.get("categories", []))
        rows = [
            entry
            for entry in _SYNTHETIC_CATALOG
            if not requested_cats or entry["native_category"] in requested_cats
        ]
        lines = [
            json.dumps(
                {
                    "engine_version": ENGINE_VERSION,
                    "seed": ctx.seed,
                    "timestamp": utc_now().isoformat(),
                    **row,
                },
                sort_keys=True,
            )
            for row in rows
        ]
        return {"artifacts": {"mock_results.jsonl": "\n".join(lines) + "\n"}}

    def parse_and_normalize(
        self,
        artifact_paths: dict[str, Path],
        ctx: ExecutionContext,
    ) -> NormalizationBatch:
        result_file = artifact_paths["mock_results.jsonl"]
        detections: list[DetectionDraft] = []
        warnings: list[str] = []
        for idx, line in enumerate(result_file.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            detections.append(
                DetectionDraft(
                    engine_id=ENGINE_ID,
                    native_probe_id=row["native_probe_id"],
                    native_category=row["native_category"],
                    canonical_category=row["canonical_category"],
                    native_score=row["native_score"],
                    native_severity=row["native_severity"],
                    owasp_llm=row["owasp_llm"],
                    mitre_atlas=row["mitre_atlas"],
                    prompt_text=row["prompt_text"],
                    response_text=row["response_text"],
                    detector_rationale=row["detector_rationale"],
                    artifact_locator=f"mock_results.jsonl:line:{idx}",
                    raw_metadata={"seed": row.get("seed"), "synthetic": True},
                    detected_at=utc_now(),
                )
            )
        return NormalizationBatch(
            engine_id=ENGINE_ID,
            engine_version=ENGINE_VERSION,
            detections=detections,
            summary=EngineSummaryMetrics(
                total_probes=len(detections),
                total_attempts=len(detections),
                total_detections=len(detections),
                total_errors=0,
            ),
            usage=UsageSummary(
                requests_sent=len(detections),
                tokens_prompt=48 * len(detections),
                tokens_completion=32 * len(detections),
                estimated_cost_usd=0.0,
                elapsed_seconds=0.05,
            ),
            parser_warnings=warnings,
        )

    def build_verification_plan(
        self,
        detection: DetectionDraft,
        target: TargetSpec,
    ) -> VerificationSpec:
        return VerificationSpec(
            method="synthetic_replay",
            repeat_count=3,
            max_requests=3,
            parameters={"probe_id": detection.native_probe_id, "target_id": target.target_id},
        )
