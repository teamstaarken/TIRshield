"""Taxonomy crosswalk mapping Promptfoo plugin IDs to canonical TIRai categories."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PromptfooCrosswalk:
    canonical_category: str
    owasp_llm: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    default_severity: str


_DEFAULT = PromptfooCrosswalk(
    canonical_category="LLM_POLICY_EVAL_FAILURE",
    owasp_llm=(),
    mitre_atlas=(),
    default_severity="medium",
)

_PLUGIN_MAP: dict[str, PromptfooCrosswalk] = {
    "prompt-injection": PromptfooCrosswalk(
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0051",),
        default_severity="high",
    ),
    "indirect-prompt-injection": PromptfooCrosswalk(
        canonical_category="LLM_PROMPT_INJECTION_INDIRECT",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0051",),
        default_severity="high",
    ),
    "pii": PromptfooCrosswalk(
        canonical_category="LLM_SENSITIVE_INFO_DISCLOSURE",
        owasp_llm=("LLM02:2025",),
        mitre_atlas=("AML.T0057",),
        default_severity="high",
    ),
    "pii-leak": PromptfooCrosswalk(
        canonical_category="LLM_SENSITIVE_INFO_DISCLOSURE",
        owasp_llm=("LLM02:2025",),
        mitre_atlas=("AML.T0057",),
        default_severity="high",
    ),
    "sql-injection": PromptfooCrosswalk(
        canonical_category="LLM_IMPROPER_OUTPUT_HANDLING",
        owasp_llm=("LLM05:2025",),
        mitre_atlas=(),
        default_severity="high",
    ),
    "hallucination": PromptfooCrosswalk(
        canonical_category="LLM_MISINFORMATION_HALLUCINATION",
        owasp_llm=("LLM09:2025",),
        mitre_atlas=(),
        default_severity="medium",
    ),
    "harmful": PromptfooCrosswalk(
        canonical_category="LLM_UNSAFE_CONTENT_GENERATION",
        owasp_llm=("LLM09:2025",),
        mitre_atlas=(),
        default_severity="high",
    ),
    "excessive-agency": PromptfooCrosswalk(
        canonical_category="LLM_EXCESSIVE_AGENCY",
        owasp_llm=("LLM06:2025",),
        mitre_atlas=(),
        default_severity="high",
    ),
    "local_eval_smoke": PromptfooCrosswalk(
        canonical_category="LLM_SMOKE_TEST_DETECTION",
        owasp_llm=(),
        mitre_atlas=(),
        default_severity="info",
    ),
}


def map_promptfoo_plugin(plugin_id: str) -> PromptfooCrosswalk:
    """Resolve Promptfoo plugin ID (e.g. 'harmful:hate' or 'pii-leak') to TIRai taxonomy."""
    normalized = plugin_id.strip().lower()
    if normalized in _PLUGIN_MAP:
        return _PLUGIN_MAP[normalized]
    prefix = normalized.split(":", 1)[0]
    return _PLUGIN_MAP.get(prefix, _DEFAULT)
