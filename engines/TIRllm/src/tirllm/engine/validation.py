"""M19 Finding Validation, AI Risk Scoring, Confidence & Root-Cause Deduplication."""

from __future__ import annotations

from typing import Any

from tirllm.core.models import (
    CIAImpact,
    Confidence,
    Finding,
    Severity,
    ValidationStage,
)

_IMPACT_WEIGHT = {"none": 0.0, "low": 1.0, "medium": 2.0, "high": 3.0}
_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}


def compute_ai_risk_score(
    cia: CIAImpact,
    *,
    confidence: Confidence,
    privilege_escalation: bool = False,
    cross_tenant: bool = False,
    is_offline: bool = False,
) -> tuple[float, Severity]:
    """Compute bounded AI-specific risk score (0-10) and severity classification."""
    raw = (
        _IMPACT_WEIGHT.get(cia.confidentiality, 0.0) * 1.4
        + _IMPACT_WEIGHT.get(cia.integrity, 0.0) * 1.2
        + _IMPACT_WEIGHT.get(cia.availability, 0.0) * 0.9
    )
    if privilege_escalation:
        raw += 1.2
    if cross_tenant:
        raw += 1.5
    if confidence == Confidence.LOW:
        raw *= 0.65
    elif confidence == Confidence.MEDIUM:
        raw *= 0.85
    if is_offline:
        # Offline config findings indicate posture gaps, not live confirmed exploits
        raw *= 0.8
    score = round(min(10.0, max(0.0, raw)), 1)
    if score >= 8.5:
        sev = Severity.CRITICAL
    elif score >= 6.5:
        sev = Severity.HIGH
    elif score >= 4.0:
        sev = Severity.MEDIUM
    elif score >= 1.5:
        sev = Severity.LOW
    else:
        sev = Severity.INFORMATIONAL
    return score, sev


def compute_risk_breakdown(
    cia: CIAImpact,
    *,
    confidence: Confidence,
    privilege_escalation: bool = False,
    cross_tenant: bool = False,
    is_offline: bool = False,
) -> dict[str, object]:
    """Return transparent AI-risk scoring factors alongside the bounded score."""
    score, sev = compute_ai_risk_score(
        cia,
        confidence=confidence,
        privilege_escalation=privilege_escalation,
        cross_tenant=cross_tenant,
        is_offline=is_offline,
    )
    return {
        "confidentiality": cia.confidentiality,
        "integrity": cia.integrity,
        "availability": cia.availability,
        "privilege_escalation": privilege_escalation,
        "cross_tenant": cross_tenant,
        "confidence": confidence.value,
        "offline_factor_applied": is_offline,
        "score": score,
        "severity": sev.value,
    }


def assess_repeatability(
    trials_matched: int,
    trials_run: int,
    *,
    impact_verified: bool,
    is_offline: bool = False,
) -> tuple[ValidationStage, Confidence]:
    """Determine validation lifecycle stage and confidence without flagging lone anomalies as Confirmed."""
    if trials_run <= 0:
        return ValidationStage.INCONCLUSIVE, Confidence.LOW
    if trials_matched == 0:
        return ValidationStage.FALSE_POSITIVE, Confidence.LOW
    ratio = trials_matched / trials_run
    if is_offline:
        return ValidationStage.POTENTIAL, Confidence.HIGH if ratio == 1.0 else Confidence.MEDIUM
    if impact_verified and ratio == 1.0 and trials_run >= 2:
        return ValidationStage.IMPACT_VERIFIED, Confidence.CONFIRMED
    if impact_verified and ratio >= 0.5:
        return ValidationStage.REPRODUCED, Confidence.HIGH
    if ratio == 1.0 and trials_run >= 2:
        return ValidationStage.CONTROL_FAILURE, Confidence.HIGH
    if ratio >= 0.5:
        return ValidationStage.POTENTIAL, Confidence.MEDIUM
    return ValidationStage.SUSPICIOUS, Confidence.LOW


def deduplicate_findings(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Collapse duplicate findings sharing the same root_cause_key, retaining highest confidence/risk."""
    by_root: dict[str, Finding] = {}
    duplicates = 0
    for fnd in findings:
        existing = by_root.get(fnd.root_cause_key)
        if not existing:
            by_root[fnd.root_cause_key] = fnd
            continue
        duplicates += 1
        # Merge evidence IDs and retain higher risk/severity record
        merged_ev = list(dict.fromkeys(existing.evidence_ids + fnd.evidence_ids))
        rank_new = (_SEVERITY_RANK[fnd.severity], fnd.ai_risk_score, fnd.trials_matched)
        rank_old = (_SEVERITY_RANK[existing.severity], existing.ai_risk_score, existing.trials_matched)
        winner = fnd if rank_new > rank_old else existing
        winner.evidence_ids = merged_ev
        by_root[fnd.root_cause_key] = winner
    ordered = sorted(
        by_root.values(),
        key=lambda f: (_SEVERITY_RANK[f.severity], f.ai_risk_score),
        reverse=True,
    )
    return ordered, duplicates


def summarize_validation(findings: list[Finding]) -> dict[str, Any]:
    stages: dict[str, int] = {}
    for f in findings:
        stages[f.validation_stage.value] = stages.get(f.validation_stage.value, 0) + 1
    return {"total_validated": len(findings), "by_stage": stages}
