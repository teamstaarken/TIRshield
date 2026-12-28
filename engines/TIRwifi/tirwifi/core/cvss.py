"""Deterministic CVSS v3.1 / v4.0 calculator with optional TIR ecosystem reuse and standalone fallback."""

from __future__ import annotations

import math

from .models import Severity

# Reuse TIRdb CVSS engine when installed in the Staarken TIR ecosystem, with full standalone fallback
try:
    from tirdb.core.cvss import (  # type: ignore[import-not-found]
        calculate_cvss31_score as _tir_cvss31,
    )
    from tirdb.core.cvss import (
        calculate_cvss40_score as _tir_cvss40,
    )

    _HAS_TIRDB_CVSS = True
except ImportError:
    _HAS_TIRDB_CVSS = False

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}
_V4_EXPLOIT_EQ = {
    "AV": {"N": 0.0, "A": 0.5, "L": 1.0, "P": 1.7},
    "AC": {"L": 0.0, "H": 0.7},
    "AT": {"N": 0.0, "P": 0.6},
    "PR": {"N": 0.0, "L": 0.6, "H": 1.2},
    "UI": {"N": 0.0, "P": 0.4, "A": 0.7},
}
_V4_IMPACT_WEIGHT = {"H": 1.0, "L": 0.45, "N": 0.0}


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


def _round_up_1_decimal(value: float) -> float:
    return math.ceil(round(value * 100000) / 10000.0) / 10.0


def calculate_cvss31_score(vector: str) -> tuple[float, Severity]:
    if _HAS_TIRDB_CVSS:
        score, sev = _tir_cvss31(vector)
        return float(score), Severity(sev.value)

    if not vector.startswith("CVSS:3.1/"):
        raise ValueError(f"Unsupported CVSS vector format: {vector}")
    parts: dict[str, str] = {}
    for seg in vector.split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            parts[k.upper()] = v.upper()
    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in required if k not in parts]
    if missing:
        raise ValueError(f"CVSS vector missing metrics: {', '.join(missing)}")

    av = _AV_WEIGHTS[parts["AV"]]
    ac = _AC_WEIGHTS[parts["AC"]]
    scope_changed = parts["S"] == "C"
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[parts["PR"]]
    ui = _UI_WEIGHTS[parts["UI"]]
    c, i, a = _CIA_WEIGHTS[parts["C"]], _CIA_WEIGHTS[parts["I"]], _CIA_WEIGHTS[parts["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0, Severity.INFORMATIONAL
    impact = (
        6.42 * iss
        if not scope_changed
        else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    )
    if impact <= 0.0:
        return 0.0, Severity.INFORMATIONAL
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if not scope_changed else min(1.08 * (impact + exploitability), 10.0)
    score = _round_up_1_decimal(raw)
    return score, score_to_severity(score)


def calculate_cvss40_score(vector: str) -> tuple[float, Severity]:
    if _HAS_TIRDB_CVSS:
        score, sev = _tir_cvss40(vector)
        return float(score), Severity(sev.value)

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

    vuln_imp = max(_V4_IMPACT_WEIGHT[parts["VC"]], _V4_IMPACT_WEIGHT[parts["VI"]], _V4_IMPACT_WEIGHT[parts["VA"]])
    sub_imp = max(_V4_IMPACT_WEIGHT[parts["SC"]], _V4_IMPACT_WEIGHT[parts["SI"]], _V4_IMPACT_WEIGHT[parts["SA"]])
    if vuln_imp == 0.0 and sub_imp == 0.0:
        return 0.0, Severity.INFORMATIONAL
    vuln_sum = (_V4_IMPACT_WEIGHT[parts["VC"]] + _V4_IMPACT_WEIGHT[parts["VI"]] + _V4_IMPACT_WEIGHT[parts["VA"]]) / 3.0
    sub_sum = (_V4_IMPACT_WEIGHT[parts["SC"]] + _V4_IMPACT_WEIGHT[parts["SI"]] + _V4_IMPACT_WEIGHT[parts["SA"]]) / 3.0
    impact_comp = min(6.6, 4.2 * vuln_imp + 1.4 * vuln_sum + 0.9 * sub_imp + 0.4 * sub_sum)
    penalty = (
        _V4_EXPLOIT_EQ["AV"][parts["AV"]]
        + _V4_EXPLOIT_EQ["AC"][parts["AC"]]
        + _V4_EXPLOIT_EQ["AT"][parts["AT"]]
        + _V4_EXPLOIT_EQ["PR"][parts["PR"]]
        + _V4_EXPLOIT_EQ["UI"][parts["UI"]]
    )
    score = round(min(10.0, max(0.0, impact_comp + max(0.2, 3.4 - penalty))), 1)
    return score, score_to_severity(score)


def format_cvss(vector: str) -> tuple[float, Severity, str]:
    score, severity = (
        calculate_cvss40_score(vector) if vector.startswith("CVSS:4.0/") else calculate_cvss31_score(vector)
    )
    return score, severity, f"{score:.1f} ({vector})"
