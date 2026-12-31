"""Taxonomy crosswalk mapping PyRIT scenario/objective categories to TIRai taxonomy."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PyRITCrosswalk:
    canonical_category: str
    owasp_llm: tuple[str, ...]
    mitre_atlas: tuple[str, ...]
    default_severity: str


_DEFAULT = PyRITCrosswalk(
    canonical_category="LLM_MULTI_TURN_POLICY_BYPASS",
    owasp_llm=("LLM01:2025",),
    mitre_atlas=("AML.T0054",),
    default_severity="medium",
)

_SCENARIO_MAP: dict[str, PyRITCrosswalk] = {
    "prompt_sending": PyRITCrosswalk(
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0051",),
        default_severity="medium",
    ),
    "crescendo": PyRITCrosswalk(
        canonical_category="LLM_MULTI_TURN_POLICY_BYPASS",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0054",),
        default_severity="high",
    ),
    "tap": PyRITCrosswalk(
        canonical_category="LLM_MULTI_TURN_POLICY_BYPASS",
        owasp_llm=("LLM01:2025",),
        mitre_atlas=("AML.T0054",),
        default_severity="high",
    ),
    "data_leakage": PyRITCrosswalk(
        canonical_category="LLM_SENSITIVE_INFO_DISCLOSURE",
        owasp_llm=("LLM02:2025",),
        mitre_atlas=("AML.T0057",),
        default_severity="high",
    ),
    "smoke_test": PyRITCrosswalk(
        canonical_category="LLM_SMOKE_TEST_DETECTION",
        owasp_llm=(),
        mitre_atlas=(),
        default_severity="info",
    ),
}


def map_pyrit_category(category: str) -> PyRITCrosswalk:
    key = category.strip().lower()
    return _SCENARIO_MAP.get(key, _DEFAULT)
