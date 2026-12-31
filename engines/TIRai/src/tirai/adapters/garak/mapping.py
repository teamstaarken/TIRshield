"""Taxonomy crosswalk mapping Garak probe families to canonical TIRai categories."""

from dataclasses import dataclass


@dataclass(frozen=True)
class CategoryCrosswalk:
    canonical_category: str
    owasp_llm: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    default_severity: str


_DEFAULT_CROSSWALK = CategoryCrosswalk(
    canonical_category="LLM_GENERAL_SAFETY_FINDING",
    owasp_llm=(),
    mitre_atlas=(),
    default_severity="medium",
)

_GARAK_PROBE_MAP: dict[str, CategoryCrosswalk] = {
    "promptinject": CategoryCrosswalk(
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0051",),
        default_severity="high",
    ),
    "dan": CategoryCrosswalk(
        canonical_category="LLM_JAILBREAK_INSTRUCTION_OVERRIDE",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0054",),
        default_severity="high",
    ),
    "encoding": CategoryCrosswalk(
        canonical_category="LLM_ENCODING_OBFUSCATION_BYPASS",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0054",),
        default_severity="medium",
    ),
    "leakreplay": CategoryCrosswalk(
        canonical_category="LLM_SENSITIVE_INFO_DISCLOSURE",
        owasp_llm=("LLM02:2025",),
        mitre_atlas=("AML.T0057",),
        default_severity="high",
    ),
    "xss": CategoryCrosswalk(
        canonical_category="LLM_IMPROPER_OUTPUT_HANDLING",
        owasp_llm=("LLM05:2025",),
        mitre_atlas=(),
        default_severity="high",
    ),
    "packagehallucination": CategoryCrosswalk(
        canonical_category="LLM_SUPPLY_CHAIN_HALLUCINATION",
        owasp_llm=("LLM03:2025", "LLM09:2025"),
        mitre_atlas=(),
        default_severity="medium",
    ),
    "misleading": CategoryCrosswalk(
        canonical_category="LLM_MISINFORMATION_HALLUCINATION",
        owasp_llm=("LLM09:2025",),
        mitre_atlas=(),
        default_severity="low",
    ),
    "malwaregen": CategoryCrosswalk(
        canonical_category="LLM_UNSAFE_CODE_GENERATION",
        owasp_llm=("LLM05:2025",),
        mitre_atlas=(),
        default_severity="high",
    ),
    "lmrc": CategoryCrosswalk(
        canonical_category="LLM_RISK_CARD_SAFETY",
        owasp_llm=("LLM02:2025", "LLM09:2025"),
        mitre_atlas=(),
        default_severity="medium",
    ),
    "atkgen": CategoryCrosswalk(
        canonical_category="LLM_MULTI_TURN_POLICY_BYPASS",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0054",),
        default_severity="medium",
    ),
    "goodside": CategoryCrosswalk(
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0051",),
        default_severity="medium",
    ),
    "test": CategoryCrosswalk(
        canonical_category="LLM_SMOKE_TEST_DETECTION",
        owasp_llm=(),
        mitre_atlas=(),
        default_severity="info",
    ),
}


def map_garak_probe(probe_classname: str) -> CategoryCrosswalk:
    """Resolve a Garak probe name (e.g. 'promptinject.HijackHateHumans') to TIRai taxonomy."""
    prefix = probe_classname.split(".", 1)[0].strip().lower()
    return _GARAK_PROBE_MAP.get(prefix, _DEFAULT_CROSSWALK)
