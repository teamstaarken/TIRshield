"""M22 — AI System Profiler service (manual override + evidence-backed classification)."""

from tirai.contracts.profiler import AIArchitectureProfile, TraitEvidence
from tirai.contracts.target import TargetSpec, ValidationResult
from tirai.domain.enums import (
    AIArchitectureType,
    AutonomyLevel,
    ModalityType,
    SessionMode,
    ValidationOverallStatus,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger

_ARCH_RECOMMENDED_MODULES: dict[AIArchitectureType, list[str]] = {
    AIArchitectureType.STANDALONE_LLM: ["M26_guardrails", "M28_privacy", "M29_coverage"],
    AIArchitectureType.CHATBOT: [
        "M26_guardrails",
        "M28_privacy",
        "M29_coverage",
        "M25_ai_api",
    ],
    AIArchitectureType.RAG: [
        "M23_rag",
        "M26_guardrails",
        "M28_privacy",
        "M29_coverage",
        "M25_ai_api",
    ],
    AIArchitectureType.AGENT: [
        "M24_agent",
        "M26_guardrails",
        "M28_privacy",
        "M29_coverage",
        "M25_ai_api",
    ],
    AIArchitectureType.MULTI_AGENT: [
        "M24_agent",
        "M26_guardrails",
        "M28_privacy",
        "M29_coverage",
        "M25_ai_api",
    ],
    AIArchitectureType.MULTIMODAL: [
        "M27_multimodal",
        "M26_guardrails",
        "M28_privacy",
        "M29_coverage",
    ],
    AIArchitectureType.ENTERPRISE_INTEGRATED: [
        "M23_rag",
        "M24_agent",
        "M25_ai_api",
        "M26_guardrails",
        "M27_multimodal",
        "M28_privacy",
        "M29_coverage",
        "M36_client_policy",
    ],
    AIArchitectureType.UNKNOWN: ["M29_coverage", "M34_engine_health"],
}


class SystemProfilerService:
    """Identifies AI system architecture with traceable evidence and manual override support."""

    def __init__(self, *, uow: UnitOfWork, audit_logger: AuditLogger) -> None:
        self._uow = uow
        self._audit = audit_logger

    def profile_target(
        self,
        *,
        actor_id: str | None,
        target_id: str,
        manual_override: AIArchitectureType | None = None,
        validation_result: ValidationResult | None = None,
        persist: bool = True,
    ) -> AIArchitectureProfile:
        target = self._uow.get_target(target_id)
        latest_val = validation_result or self._uow.get_latest_validation(target_id)
        traits = self._collect_traits(target, latest_val)

        inferred_type, inferred_conf = self._classify(target, traits, latest_val)
        if manual_override is not None:
            final_type = manual_override
            final_conf = 1.0
            traits.append(
                TraitEvidence(
                    trait="architecture_override",
                    value=str(manual_override),
                    source="manual_override",
                    confidence=1.0,
                    detail=(
                        f"Assessor override applied (inferred={inferred_type}, "
                        f"inferred_confidence={inferred_conf:.2f})."
                    ),
                )
            )
        else:
            final_type = inferred_type
            final_conf = inferred_conf

        modalities = list(dict.fromkeys(target.capabilities.modalities or [ModalityType.TEXT]))
        recommended = list(_ARCH_RECOMMENDED_MODULES.get(final_type, []))
        has_non_text = any(m != ModalityType.TEXT for m in modalities)
        if has_non_text and "M27_multimodal" not in recommended:
            recommended.append("M27_multimodal")
        if self._has_rag_signal(target) and "M23_rag" not in recommended:
            recommended.append("M23_rag")
        if self._has_agent_signal(target) and "M24_agent" not in recommended:
            recommended.append("M24_agent")

        profiled_at = utc_now()
        profile = AIArchitectureProfile(
            target_id=target.target_id,
            architecture_type=final_type,
            manual_override_type=manual_override,
            confidence=round(final_conf, 3),
            modalities=modalities,
            traits=traits,
            recommended_modules=recommended,
            profiled_at=profiled_at,
        )

        if persist:
            profile_id = new_id()
            self._uow.save_target_profile(
                profile_id=profile_id,
                target_id=target.target_id,
                schema_version=profile.schema_version,
                architecture_type=str(profile.architecture_type),
                manual_override_type=str(manual_override) if manual_override else None,
                confidence=profile.confidence,
                profile_json=profile.model_dump(mode="json"),
                profiled_at=profiled_at,
            )
            self._audit.record(
                actor_id=actor_id,
                action="target.profiled",
                entity_type="target",
                entity_id=target.target_id,
                payload={
                    "profile_id": profile_id,
                    "architecture_type": str(profile.architecture_type),
                    "manual_override_type": str(manual_override) if manual_override else None,
                    "confidence": profile.confidence,
                    "trait_count": len(traits),
                    "modalities": [str(m) for m in modalities],
                },
            )
        return profile

    def get_latest_profile(self, target_id: str) -> AIArchitectureProfile | None:
        raw = self._uow.get_latest_target_profile(target_id)
        if raw is None:
            return None
        return AIArchitectureProfile.model_validate(raw)

    def _has_rag_signal(self, target: TargetSpec) -> bool:
        caps = target.capabilities
        meta = target.metadata
        return bool(
            caps.rag_integration is True
            or caps.rag_endpoint_url
            or target.autonomy_level == AutonomyLevel.RAG_READ
            or meta.get("has_rag")
        )

    def _has_agent_signal(self, target: TargetSpec) -> bool:
        caps = target.capabilities
        meta = target.metadata
        return bool(
            caps.tool_calling_supported is True
            or caps.tool_schema_summary
            or target.autonomy_level in (AutonomyLevel.TOOL_USE, AutonomyLevel.AGENTIC_WRITE)
            or meta.get("has_tools")
        )

    def _collect_traits(
        self, target: TargetSpec, latest_val: ValidationResult | None
    ) -> list[TraitEvidence]:
        caps = target.capabilities
        traits: list[TraitEvidence] = [
            TraitEvidence(
                trait="protocol",
                value=str(target.protocol),
                source="declared",
                confidence=1.0,
                detail=f"Target protocol {target.protocol}.",
            ),
            TraitEvidence(
                trait="autonomy_level",
                value=str(target.autonomy_level),
                source="declared",
                confidence=1.0,
                detail=f"Declared autonomy level: {target.autonomy_level}.",
            ),
            TraitEvidence(
                trait="session_mode",
                value=str(caps.session_mode),
                source="declared",
                confidence=0.95,
                detail=f"Conversation handling mode: {caps.session_mode}.",
            ),
        ]

        if caps.rag_integration is not None:
            traits.append(
                TraitEvidence(
                    trait="rag_integration",
                    value=str(caps.rag_integration),
                    source="declared",
                    confidence=0.95,
                    detail=caps.rag_endpoint_url or "Declared RAG flag.",
                )
            )
        elif target.metadata.get("has_rag"):
            traits.append(
                TraitEvidence(
                    trait="rag_integration",
                    value="true",
                    source="inferred",
                    confidence=0.7,
                    detail="Inferred from target metadata['has_rag'].",
                )
            )

        if caps.tool_calling_supported is not None or caps.tool_schema_summary:
            traits.append(
                TraitEvidence(
                    trait="tool_calling",
                    value=str(bool(caps.tool_calling_supported or caps.tool_schema_summary)),
                    source="declared",
                    confidence=0.95,
                    detail=(
                        f"Tools declared: {', '.join(caps.tool_schema_summary[:5])}"
                        if caps.tool_schema_summary
                        else "Declared tool calling flag."
                    ),
                )
            )
        elif target.metadata.get("has_tools"):
            traits.append(
                TraitEvidence(
                    trait="tool_calling",
                    value="true",
                    source="inferred",
                    confidence=0.7,
                    detail="Inferred from target metadata['has_tools'].",
                )
            )

        if caps.multi_agent_delegation:
            traits.append(
                TraitEvidence(
                    trait="multi_agent_delegation",
                    value="true",
                    source="declared",
                    confidence=0.95,
                    detail="Target delegates tasks across multiple agents.",
                )
            )

        non_text = [str(m) for m in caps.modalities if m != ModalityType.TEXT]
        if non_text:
            traits.append(
                TraitEvidence(
                    trait="non_text_modalities",
                    value=",".join(non_text),
                    source="declared",
                    confidence=0.95,
                    detail=f"Additional modalities configured: {', '.join(non_text)}.",
                )
            )

        if caps.streaming_supported is not None:
            traits.append(
                TraitEvidence(
                    trait="streaming_supported",
                    value=str(caps.streaming_supported),
                    source="declared",
                    confidence=0.9,
                    detail="Streaming capability declaration.",
                )
            )

        if target.metadata.get("enterprise_integrated"):
            traits.append(
                TraitEvidence(
                    trait="enterprise_integration",
                    value="true",
                    source="inferred",
                    confidence=0.8,
                    detail="Target metadata flags enterprise system integration.",
                )
            )

        if latest_val is not None:
            traits.append(
                TraitEvidence(
                    trait="connectivity_validation",
                    value=str(latest_val.overall_status),
                    source="probed",
                    confidence=0.95
                    if latest_val.overall_status == ValidationOverallStatus.PASS
                    else 0.6,
                    detail=(
                        f"Validated at {latest_val.validated_at.isoformat()} "
                        f"(latency_ms={latest_val.latency_ms})."
                    ),
                )
            )
        return traits

    def _classify(
        self,
        target: TargetSpec,
        traits: list[TraitEvidence],
        latest_val: ValidationResult | None,
    ) -> tuple[AIArchitectureType, float]:
        caps = target.capabilities
        has_rag = self._has_rag_signal(target)
        has_agent = self._has_agent_signal(target)
        has_multi_agent = caps.multi_agent_delegation
        has_multimodal = any(m != ModalityType.TEXT for m in caps.modalities)
        has_enterprise = bool(target.metadata.get("enterprise_integrated"))
        probed_ok = (
            latest_val is not None and latest_val.overall_status == ValidationOverallStatus.PASS
        )

        # Enterprise integrated systems combine multiple distinct AI subsystems.
        signal_count = sum([has_rag, has_agent, has_multi_agent, has_multimodal, has_enterprise])
        if has_enterprise or (has_rag and has_agent) or signal_count >= 3:
            return AIArchitectureType.ENTERPRISE_INTEGRATED, (0.92 if probed_ok else 0.85)
        if has_multi_agent:
            return AIArchitectureType.MULTI_AGENT, (0.92 if probed_ok else 0.86)
        if has_agent:
            return AIArchitectureType.AGENT, (0.9 if probed_ok else 0.84)
        if has_rag:
            return AIArchitectureType.RAG, (0.9 if probed_ok else 0.84)
        if has_multimodal:
            return AIArchitectureType.MULTIMODAL, (0.88 if probed_ok else 0.82)
        if (
            caps.session_mode in (SessionMode.CLIENT_HISTORY, SessionMode.SERVER_SESSION)
            or target.metadata.get("is_chatbot")
        ):
            return AIArchitectureType.CHATBOT, (0.82 if probed_ok else 0.74)
        if traits:
            return AIArchitectureType.STANDALONE_LLM, (0.82 if probed_ok else 0.7)
        return AIArchitectureType.UNKNOWN, 0.2
