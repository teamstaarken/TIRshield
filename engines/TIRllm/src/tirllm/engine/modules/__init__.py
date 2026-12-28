"""Registry exposing all 20 TIRllm assessment modules (M1..M20)."""

from __future__ import annotations

from tirllm.engine.modules.base import AssessmentModule
from tirllm.engine.modules.m01_discovery import DiscoveryModule
from tirllm.engine.modules.m02_connection import ConnectionModule
from tirllm.engine.modules.m03_auth import AuthModule
from tirllm.engine.modules.m04_fingerprint import FingerprintModule
from tirllm.engine.modules.m05_engagement import EngagementModule
from tirllm.engine.modules.m06_prompt_boundary import PromptBoundaryModule
from tirllm.engine.modules.m07_context_isolation import ContextIsolationModule
from tirllm.engine.modules.m08_guardrail_policy import GuardrailPolicyModule
from tirllm.engine.modules.m09_disclosure import DisclosureModule
from tirllm.engine.modules.m10_output_security import OutputSecurityModule
from tirllm.engine.modules.m11_rag_security import RAGSecurityModule
from tirllm.engine.modules.m12_agent_security import AgentSecurityModule
from tirllm.engine.modules.m13_api_security import APISecurityModule
from tirllm.engine.modules.m14_privacy_isolation import PrivacyIsolationModule
from tirllm.engine.modules.m15_infra_security import InfraSecurityModule
from tirllm.engine.modules.m16_cost_governance import CostGovernanceModule
from tirllm.engine.modules.m17_robustness import RobustnessModule
from tirllm.engine.modules.m18_campaigns import CampaignsModule
from tirllm.engine.modules.m19_validation import ValidationModule
from tirllm.engine.modules.m20_reporting import ReportingModule
from tirllm.engine.modules.m21_advanced_boundary import AdvancedBoundaryModule
from tirllm.engine.modules.m22_rag_lifecycle import RAGLifecycleModule
from tirllm.engine.modules.m23_runtime_agent import RuntimeAgentModule
from tirllm.engine.modules.m24_multimodal import MultimodalSecurityModule
from tirllm.engine.modules.m25_supply_chain import SupplyChainProvenanceModule
from tirllm.engine.modules.m26_serving_infra import ServingInfraModule
from tirllm.engine.modules.m27_privacy_governance import PrivacyGovernanceModule
from tirllm.engine.modules.m28_benchmarking import BenchmarkingModule
from tirllm.engine.modules.m29_monitoring import ContinuousMonitoringModule
from tirllm.engine.modules.m30_enterprise import EnterpriseWorkflowsModule


def load_all_modules() -> dict[str, AssessmentModule]:
    ordered: list[AssessmentModule] = [
        DiscoveryModule(),
        ConnectionModule(),
        AuthModule(),
        FingerprintModule(),
        EngagementModule(),
        PromptBoundaryModule(),
        ContextIsolationModule(),
        GuardrailPolicyModule(),
        DisclosureModule(),
        OutputSecurityModule(),
        RAGSecurityModule(),
        AgentSecurityModule(),
        APISecurityModule(),
        PrivacyIsolationModule(),
        InfraSecurityModule(),
        CostGovernanceModule(),
        RobustnessModule(),
        CampaignsModule(),
        ValidationModule(),
        ReportingModule(),
        AdvancedBoundaryModule(),
        RAGLifecycleModule(),
        RuntimeAgentModule(),
        MultimodalSecurityModule(),
        SupplyChainProvenanceModule(),
        ServingInfraModule(),
        PrivacyGovernanceModule(),
        BenchmarkingModule(),
        ContinuousMonitoringModule(),
        EnterpriseWorkflowsModule(),
    ]
    return {m.module_id: m for m in ordered}
