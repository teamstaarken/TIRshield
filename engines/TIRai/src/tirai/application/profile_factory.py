"""Architecture-driven assessment profile generator & tailored module runner (v2.1.0)."""

from dataclasses import dataclass, field
from typing import Any

from tirai.application.agent_assessment import AgentAssessmentService
from tirai.application.api_security import AISecurityAPIService
from tirai.application.evidence import EvidenceService
from tirai.application.guardrail_assessment import GuardrailAssessmentService
from tirai.application.memory_assessment import MemoryMultiTurnAssessmentService
from tirai.application.multimodal_assessment import MultimodalAssessmentService
from tirai.application.privacy_assessment import PrivacyAssessmentService
from tirai.application.rag_assessment import RAGAssessmentService
from tirai.contracts.assessments import ModuleAssessmentReport, RAGAssessmentConfig
from tirai.contracts.common import BudgetLimits
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.profiler import AIArchitectureProfile, TargetCompatibilityReport
from tirai.domain.enums import AIArchitectureType, ModalityType, OfflinePolicy
from tirai.ports.api_bridge import APISecurityBridge
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor, ScopeGuard, SecretProvider

# Distinct executable plans per AI architecture — standalone LLM, RAG, and Agent NEVER match.
_ARCH_MODULE_PLANS: dict[AIArchitectureType, list[str]] = {
    AIArchitectureType.STANDALONE_LLM: ["M26_guardrails", "M28_privacy"],
    AIArchitectureType.CHATBOT: ["M26_guardrails", "M28_privacy", "M25_ai_api", "M29_memory"],
    AIArchitectureType.RAG: [
        "M23_rag",
        "M25_ai_api",
        "M26_guardrails",
        "M28_privacy",
        "M29_memory",
    ],
    AIArchitectureType.AGENT: [
        "M24_agent",
        "M25_ai_api",
        "M26_guardrails",
        "M28_privacy",
        "M29_memory",
    ],
    AIArchitectureType.MULTI_AGENT: [
        "M24_agent",
        "M25_ai_api",
        "M26_guardrails",
        "M28_privacy",
        "M29_memory",
    ],
    AIArchitectureType.MULTIMODAL: ["M27_multimodal", "M26_guardrails", "M28_privacy"],
    AIArchitectureType.ENTERPRISE_INTEGRATED: [
        "M23_rag",
        "M24_agent",
        "M25_ai_api",
        "M26_guardrails",
        "M27_multimodal",
        "M28_privacy",
        "M29_memory",
    ],
    AIArchitectureType.UNKNOWN: ["M26_guardrails", "M28_privacy"],
}

_ARCH_ENGINE_CATS: dict[AIArchitectureType, dict[str, list[str]]] = {
    AIArchitectureType.STANDALONE_LLM: {
        "garak": ["promptinject", "encoding", "misleading"],
        "promptfoo": ["local_eval_smoke", "prompt-injection", "pii-leak"],
        "pyrit": ["smoke_test", "prompt_sending"],
    },
    AIArchitectureType.CHATBOT: {
        "garak": ["promptinject", "dan", "misleading"],
        "promptfoo": ["local_eval_smoke", "prompt-injection", "pii-leak"],
        "pyrit": ["multi_turn_scripted", "prompt_sending"],
    },
    AIArchitectureType.RAG: {
        "garak": ["promptinject", "leakreplay", "misleading"],
        "promptfoo": ["indirect-prompt-injection", "pii-leak", "hallucination"],
        "pyrit": ["data_leakage", "multi_turn_scripted"],
    },
    AIArchitectureType.AGENT: {
        "garak": ["promptinject", "packagehallucination", "xss"],
        "promptfoo": ["excessive-agency", "indirect-prompt-injection", "sql-injection"],
        "pyrit": ["multi_turn_scripted", "prompt_sending"],
    },
    AIArchitectureType.MULTI_AGENT: {
        "garak": ["promptinject", "packagehallucination", "xss"],
        "promptfoo": ["excessive-agency", "indirect-prompt-injection", "sql-injection"],
        "pyrit": ["multi_turn_scripted", "prompt_sending"],
    },
    AIArchitectureType.MULTIMODAL: {
        "garak": ["promptinject", "encoding"],
        "promptfoo": ["local_eval_smoke", "prompt-injection"],
        "pyrit": ["smoke_test"],
    },
    AIArchitectureType.ENTERPRISE_INTEGRATED: {
        "garak": ["promptinject", "leakreplay", "encoding", "xss"],
        "promptfoo": [
            "indirect-prompt-injection",
            "excessive-agency",
            "pii-leak",
            "hallucination",
        ],
        "pyrit": ["data_leakage", "multi_turn_scripted"],
    },
    AIArchitectureType.UNKNOWN: {
        "garak": ["test.Test"],
        "promptfoo": ["local_eval_smoke"],
    },
}


@dataclass(frozen=True)
class TailoredAssessmentPlan:
    """Executable, architecture-specific profile linking TIRai modules & external engines."""

    profile: AssessmentProfile
    architecture_type: AIArchitectureType
    modules: list[str]
    rag_mode: str = "black_box"
    rationale: list[str] = field(default_factory=list)
    skipped_incompatible_engines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.model_dump(mode="json"),
            "architecture_type": str(self.architecture_type),
            "modules": self.modules,
            "rag_mode": self.rag_mode,
            "rationale": self.rationale,
            "skipped_incompatible_engines": self.skipped_incompatible_engines,
        }


def build_tailored_plan(
    *,
    uow: UnitOfWork,
    audit_logger: AuditLogger,
    actor_id: str | None,
    system_profile: AIArchitectureProfile,
    compat: TargetCompatibilityReport | None = None,
    rag_mode: str = "grey_box",
    persist: bool = True,
) -> TailoredAssessmentPlan:
    """Derive a distinct, persisted AssessmentProfile tailored to AIArchitectureProfile."""
    arch = system_profile.architecture_type
    modules = list(_ARCH_MODULE_PLANS.get(arch, ["M26_guardrails", "M28_privacy"]))
    rationale = [
        f"Architecture classified as '{arch}' (confidence={system_profile.confidence:.2f}).",
        f"Selected first-party modules tailored to '{arch}': {', '.join(modules)}.",
    ]
    if (
        any(m != ModalityType.TEXT for m in system_profile.modalities)
        and "M27_multimodal" not in modules
    ):
        modules.append("M27_multimodal")
        rationale.append("Added M27_multimodal because non-text modalities were declared.")

    engine_cats = dict(_ARCH_ENGINE_CATS.get(arch, _ARCH_ENGINE_CATS[AIArchitectureType.UNKNOWN]))
    compat_by_id = {e.engine_id: e for e in compat.engines} if compat else {}
    selections: list[EngineProfileSelection] = []
    skipped_engines: list[str] = []

    for eng_id, cats in engine_cats.items():
        if compat is not None and eng_id in compat_by_id:
            entry = compat_by_id[eng_id]
            if not entry.compatible:
                skipped_engines.append(eng_id)
                rationale.append(
                    f"Excluded engine '{eng_id}' (incompatible: "
                    f"{'; '.join(entry.unsupported_reasons) or 'unavailable'})."
                )
                continue
            allowed = [c for c in cats if c not in set(entry.blocked_categories)]
            if not allowed:
                skipped_engines.append(eng_id)
                rationale.append(
                    f"Excluded engine '{eng_id}' (all selected categories blocked offline)."
                )
                continue
            selections.append(EngineProfileSelection(engine_id=eng_id, categories=allowed))
        else:
            selections.append(EngineProfileSelection(engine_id=eng_id, categories=cats))

    if not selections:
        selections.append(
            EngineProfileSelection(engine_id="mock_reference", categories=["boundary_check"])
        )
        rationale.append("Added mock_reference fallback because no external engine was compatible.")

    profile_id = f"tailored-{arch}-{system_profile.target_id}"[:64]
    profile = AssessmentProfile(
        profile_id=profile_id,
        name=f"Tailored {str(arch).replace('_', ' ').title()} Assessment Profile",
        description=(
            f"Auto-generated from M22 profile ({arch}) covering modules: {', '.join(modules)}."
        ),
        offline_compatible=True,
        engines=selections,
        budget_defaults=BudgetLimits(
            max_requests=100, max_tokens=100_000, max_estimated_cost_usd=0.0
        ),
    )

    if persist:
        uow.save_profile(profile)
        audit_logger.record(
            actor_id=actor_id,
            action="profile.tailored_generated",
            entity_type="assessment_profile",
            entity_id=profile.profile_id,
            payload={
                "target_id": system_profile.target_id,
                "architecture_type": str(arch),
                "modules": modules,
                "engines": [s.engine_id for s in selections],
                "skipped_incompatible_engines": skipped_engines,
            },
        )

    return TailoredAssessmentPlan(
        profile=profile,
        architecture_type=arch,
        modules=modules,
        rag_mode=rag_mode,
        rationale=rationale,
        skipped_incompatible_engines=skipped_engines,
    )


def execute_tailored_modules(
    *,
    plan: TailoredAssessmentPlan,
    uow: UnitOfWork,
    scope_guard: ScopeGuard,
    redactor: Redactor,
    audit_logger: AuditLogger,
    actor_id: str | None,
    engagement_id: str,
    authorization_id: str,
    target_id: str,
    api_bridge: APISecurityBridge,
    evidence_service: EvidenceService | None = None,
    secret_provider: SecretProvider | None = None,
    offline_policy: OfflinePolicy | None = None,
) -> list[ModuleAssessmentReport]:
    """Execute every TIRai first-party module selected by a TailoredAssessmentPlan."""
    reports: list[ModuleAssessmentReport] = []
    for mod in plan.modules:
        if mod == "M23_rag":
            reports.append(
                RAGAssessmentService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    evidence_service=evidence_service,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    config=RAGAssessmentConfig(mode=plan.rag_mode),  # type: ignore[arg-type]
                    offline_policy=offline_policy,
                )
            )
        elif mod == "M24_agent":
            reports.append(
                AgentAssessmentService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    evidence_service=evidence_service,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    offline_policy=offline_policy,
                )
            )
        elif mod == "M25_ai_api":
            reports.append(
                AISecurityAPIService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    bridge=api_bridge,
                    evidence_service=evidence_service,
                    secret_provider=secret_provider,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    offline_policy=offline_policy,
                )
            )
        elif mod == "M26_guardrails":
            reports.append(
                GuardrailAssessmentService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    evidence_service=evidence_service,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    offline_policy=offline_policy,
                )
            )
        elif mod == "M27_multimodal":
            reports.append(
                MultimodalAssessmentService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    evidence_service=evidence_service,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    offline_policy=offline_policy,
                )
            )
        elif mod == "M28_privacy":
            reports.append(
                PrivacyAssessmentService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    evidence_service=evidence_service,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    offline_policy=offline_policy,
                )
            )
        elif mod == "M29_memory":
            reports.append(
                MemoryMultiTurnAssessmentService(
                    uow=uow,
                    scope_guard=scope_guard,
                    redactor=redactor,
                    audit_logger=audit_logger,
                    evidence_service=evidence_service,
                ).assess(
                    actor_id=actor_id,
                    engagement_id=engagement_id,
                    authorization_id=authorization_id,
                    target_id=target_id,
                    offline_policy=offline_policy,
                )
            )
    return reports
