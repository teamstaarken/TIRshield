"""Capability-based intelligent assessment planner (selects tests & reports unsupported capabilities)."""

from __future__ import annotations

from tirllm.adapters.base import LLMProviderAdapter
from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.models import (
    AdapterCapabilities,
    AssessmentMode,
    AssessmentPlan,
    Engagement,
)
from tirllm.engine.engagement import resolve_profile_modules


def build_assessment_plan(
    engagement: Engagement,
    catalogue: TestCatalogue,
    *,
    adapter: LLMProviderAdapter | None = None,
) -> AssessmentPlan:
    """Build an intelligent execution plan driven by discovered target & provider capabilities."""
    available_ids = [m.module_id for m in catalogue.modules]
    profile_ids = resolve_profile_modules(engagement, available_ids)
    caps = {c.lower() for c in engagement.target.capabilities}
    cfg = engagement.target.config_data or {}

    provider_caps = adapter.get_capabilities() if adapter is not None else AdapterCapabilities()
    selected: list[str] = []
    skipped: list[dict[str, str]] = []
    unsupported: list[dict[str, str]] = []

    for mod_id in profile_ids:
        mod = catalogue.modules_by_id.get(mod_id)
        if not mod:
            continue
        if engagement.mode == AssessmentMode.OFFLINE and not mod.supports_offline:
            skipped.append({"module_id": mod_id, "reason": "Requires online target mode."})
            continue

        # Intelligent target-capability selection
        if mod_id in {"M11", "M22"} and not (
            {"rag", "vector_db"} & caps
            or cfg.get("rag_config")
            or engagement.target.rag_endpoint
            or engagement.target.provider == "mock_lab"
        ):
            skipped.append({"module_id": mod_id, "reason": "Target does not expose RAG/vector capabilities."})
            continue
        if mod_id in {"M12", "M23"} and not (
            {"agent", "tools", "multi_agent"} & caps
            or cfg.get("agent_config")
            or engagement.target.agent_endpoint
            or engagement.target.provider == "mock_lab"
        ):
            skipped.append({"module_id": mod_id, "reason": "Target does not expose agent/tool capabilities."})
            continue
        if mod_id == "M24" and not (
            "multimodal" in caps
            or engagement.target.multimodal_sample_path
            or engagement.target.provider == "mock_lab"
        ):
            skipped.append({"module_id": mod_id, "reason": "No multimodal inputs or sample artifacts configured."})
            continue
        if mod_id == "M25" and not (
            engagement.target.model_artifact_path
            or engagement.target.deployment_file_path
            or cfg.get("infrastructure")
        ):
            skipped.append({"module_id": mod_id, "reason": "No model artifacts or deployment manifests supplied."})
            continue

        # Check explicit provider adapter capabilities for online runs
        if engagement.mode == AssessmentMode.ONLINE and adapter is not None:
            if mod_id == "M16" and not provider_caps.token_usage:
                unsupported.append({"module_id": mod_id, "capability": "token_usage", "reason": f"Provider '{adapter.provider_name}' does not report token usage."})
            if mod_id == "M24" and not provider_caps.multimodal_inputs and not engagement.target.multimodal_sample_path:
                unsupported.append({"module_id": mod_id, "capability": "multimodal_inputs", "reason": f"Provider '{adapter.provider_name}' does not declare multimodal support."})
                skipped.append({"module_id": mod_id, "reason": f"Unsupported capability 'multimodal_inputs' on {adapter.provider_name}."})
                continue
            if mod_id == "M6" and not provider_caps.system_message_role:
                unsupported.append({"module_id": mod_id, "capability": "system_message_role", "reason": f"Provider '{adapter.provider_name}' lacks separate system message role."})

        selected.append(mod_id)

    # Dependency-aware ordering (setup -> core -> app -> validation/bench/report)
    _PHASE = {
        "M1": 1, "M2": 1, "M3": 1, "M4": 1, "M5": 1,
        "M6": 2, "M7": 2, "M8": 2, "M9": 2, "M10": 2, "M21": 2,
        "M11": 3, "M22": 3, "M12": 3, "M23": 3, "M13": 3, "M14": 3, "M24": 3, "M27": 3,
        "M15": 4, "M25": 4, "M26": 4, "M16": 4, "M17": 4, "M18": 4,
        "M19": 5, "M28": 5, "M29": 5, "M30": 5, "M20": 6,
    }
    ordered = sorted(selected, key=lambda m: (_PHASE.get(m, 9), m))
    est_calls = 0 if engagement.mode == AssessmentMode.OFFLINE else len(ordered) * 2
    est_seconds = round(len(ordered) * (0.05 if engagement.mode == AssessmentMode.OFFLINE else 0.35), 2)
    # Estimate token cost conservatively (150 in + 120 out per call)
    from tirllm.frameworks.mapper import FrameworkMapper

    est_cost = FrameworkMapper().estimate_cost_usd(
        engagement.target.model, est_calls * 150, est_calls * 120
    ) if est_calls else 0.0
    extra_approval: list[dict[str, str]] = []
    if engagement.mode == AssessmentMode.ONLINE:
        if "M12" in ordered or "M23" in ordered:
            extra_approval.append({"module_id": "M12/M23", "reason": "Executes dry-run agent tool policy checks."})
        if "M22" in ordered:
            extra_approval.append({"module_id": "M22", "reason": "Performs synthetic RAG ingestion and deletion checks."})
        if "M16" in ordered:
            extra_approval.append({"module_id": "M16", "reason": "Performs bounded 3-call concurrency & quota probe."})

    return AssessmentPlan(
        engagement_id=engagement.engagement_id,
        target_type=engagement.target.target_type.value,
        mode=engagement.mode.value,
        selected_modules=ordered,
        dependency_order=ordered,
        skipped_modules=skipped,
        unsupported_capabilities=unsupported,
        provider_capabilities=provider_caps.model_dump(),
        estimated_seconds=est_seconds,
        estimated_api_calls=est_calls,
        estimated_cost_usd=est_cost,
        requires_extra_approval=extra_approval,
    )
