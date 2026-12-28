"""Deterministic CVSS v3.1 and CVSS v4.0 Base Score calculation and severity classification."""

from __future__ import annotations

import math

from .models import Severity

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}

# CVSS v4.0 Base metric penalties / weights (AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA)
_V4_EXPLOIT_EQ = {
    "AV": {"N": 0.0, "A": 0.5, "L": 1.0, "P": 1.7},
    "AC": {"L": 0.0, "H": 0.7},
    "AT": {"N": 0.0, "P": 0.6},
    "PR": {"N": 0.0, "L": 0.6, "H": 1.2},
    "UI": {"N": 0.0, "P": 0.4, "A": 0.7},
}
_V4_IMPACT_WEIGHT = {"H": 1.0, "L": 0.45, "N": 0.0}


def _round_up_1_decimal(value: float) -> float:
    return math.ceil(round(value * 100000) / 10000.0) / 10.0


def calculate_cvss31_score(vector: str) -> tuple[float, Severity]:
    """Parse a CVSS:3.1 vector string and return (base_score, Severity)."""
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError(f"Unsupported CVSS vector format: {vector}")

    parts: dict[str, str] = {}
    for segment in vector.split("/")[1:]:
        if ":" in segment:
            k, v = segment.split(":", 1)
            parts[k.upper()] = v.upper()

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in required if k not in parts]
    if missing:
        raise ValueError(f"CVSS vector missing metrics: {', '.join(missing)}")

    av = _AV_WEIGHTS[parts["AV"]]
    ac = _AC_WEIGHTS[parts["AC"]]
    scope_changed = parts["S"] == "C"
    pr_map = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    pr = pr_map[parts["PR"]]
    ui = _UI_WEIGHTS[parts["UI"]]
    c = _CIA_WEIGHTS[parts["C"]]
    i = _CIA_WEIGHTS[parts["I"]]
    a = _CIA_WEIGHTS[parts["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0, Severity.INFORMATIONAL

    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0.0:
        return 0.0, Severity.INFORMATIONAL

    exploitability = 8.22 * av * ac * pr * ui
    if not scope_changed:
        raw = min(impact + exploitability, 10.0)
    else:
        raw = min(1.08 * (impact + exploitability), 10.0)

    score = _round_up_1_decimal(raw)
    return score, score_to_severity(score)


def score_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFORMATIONAL


def calculate_cvss40_score(vector: str) -> tuple[float, Severity]:
    """Parse a CVSS:4.0 base vector string and compute deterministic CVSS 4.0 score and severity."""
    if not vector.startswith("CVSS:4.0/"):
        raise ValueError(f"Unsupported CVSS 4.0 vector format: {vector}")
    parts: dict[str, str] = {}
    for seg in vector.split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            parts[k.upper()] = v.upper()
    required = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
    missing = [k for k in required if k not in parts]
    if missing:
        raise ValueError(f"CVSS 4.0 vector missing metrics: {', '.join(missing)}")

    vuln_imp = max(
        _V4_IMPACT_WEIGHT[parts["VC"]],
        _V4_IMPACT_WEIGHT[parts["VI"]],
        _V4_IMPACT_WEIGHT[parts["VA"]],
    )
    sub_imp = max(
        _V4_IMPACT_WEIGHT[parts["SC"]],
        _V4_IMPACT_WEIGHT[parts["SI"]],
        _V4_IMPACT_WEIGHT[parts["SA"]],
    )
    if vuln_imp == 0.0 and sub_imp == 0.0:
        return 0.0, Severity.INFORMATIONAL

    vuln_sum = (
        _V4_IMPACT_WEIGHT[parts["VC"]]
        + _V4_IMPACT_WEIGHT[parts["VI"]]
        + _V4_IMPACT_WEIGHT[parts["VA"]]
    ) / 3.0
    sub_sum = (
        _V4_IMPACT_WEIGHT[parts["SC"]]
        + _V4_IMPACT_WEIGHT[parts["SI"]]
        + _V4_IMPACT_WEIGHT[parts["SA"]]
    ) / 3.0
    impact_component = min(6.6, 4.2 * vuln_imp + 1.4 * vuln_sum + 0.9 * sub_imp + 0.4 * sub_sum)
    exploit_penalty = (
        _V4_EXPLOIT_EQ["AV"][parts["AV"]]
        + _V4_EXPLOIT_EQ["AC"][parts["AC"]]
        + _V4_EXPLOIT_EQ["AT"][parts["AT"]]
        + _V4_EXPLOIT_EQ["PR"][parts["PR"]]
        + _V4_EXPLOIT_EQ["UI"][parts["UI"]]
    )
    exploit_component = max(0.2, 3.4 - exploit_penalty)
    score = round(min(10.0, max(0.0, impact_component + exploit_component)), 1)
    return score, score_to_severity(score)


def calculate_cvss_score(vector: str) -> tuple[float, Severity]:
    """Auto-dispatch CVSS:3.1 or CVSS:4.0 vector scoring."""
    if vector.startswith("CVSS:4.0/"):
        return calculate_cvss40_score(vector)
    return calculate_cvss31_score(vector)


def format_cvss(vector: str) -> tuple[float, Severity, str]:
    score, severity = calculate_cvss_score(vector)
    return score, severity, f"{score:.1f} ({vector})"
