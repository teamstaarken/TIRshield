"""Centralized Enterprise Risk Scoring Engine & 3-Metric Evidence Quality Evaluator (Issues 5, 7, 8)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .models import (
    EvidenceItem,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    Severity,
    ValidationStatus,
)

_E_LEVEL_VALIDATION_STRENGTH = {
    EvidenceLevel.E5: (1.00, "Multi-Source Corroborated (E5)"),
    EvidenceLevel.E4: (0.90, "Controlled Simulation Validated (E4)"),
    EvidenceLevel.E3: (0.80, "Authenticated Active Validation (E3)"),
    EvidenceLevel.E2: (0.60, "Configuration Inspection Verified (E2)"),
    EvidenceLevel.E1: (0.35, "Passive Observation Only (E1)"),
}

_E_LEVEL_SOURCE_RELIABILITY = {
    EvidenceLevel.E5: 0.98,
    EvidenceLevel.E4: 0.92,
    EvidenceLevel.E3: 0.88,
    EvidenceLevel.E2: 0.78,
    EvidenceLevel.E1: 0.55,
}

_SEV_BASE = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 7.8,
    Severity.MEDIUM: 5.3,
    Severity.LOW: 2.8,
    Severity.INFORMATIONAL: 0.0,
}

_EXCLUDED_VALIDATION_STATUSES = {
    ValidationStatus.FALSE_POSITIVE,
    ValidationStatus.NOT_AFFECTED,
    ValidationStatus.MITIGATED,
    ValidationStatus.UNVERIFIED,
}

_NON_RISK_CATEGORIES = {
    FindingCategory.PERFORMANCE_AVAILABILITY,
    FindingCategory.INFORMATIONAL,
}


def compute_validation_strength(finding: Finding) -> tuple[float, str]:
    """Measure evidentiary validation strength (distinct from completeness & confidence)."""
    if finding.validation_status in (
        ValidationStatus.FALSE_POSITIVE,
        ValidationStatus.NOT_AFFECTED,
        ValidationStatus.MITIGATED,
    ):
        return 0.0, "Non-Applicable / Suppressed"
    if finding.validation_status in (
        ValidationStatus.UNVERIFIED,
        ValidationStatus.UNABLE_TO_DETERMINE,
        ValidationStatus.INCONCLUSIVE,
    ):
        return 0.20, "Unverified — Requires Direct Verification"
    base, label = _E_LEVEL_VALIDATION_STRENGTH.get(
        finding.evidence_level, (0.35, "Passive Observation Only (E1)")
    )
    if finding.validation_status in (ValidationStatus.SUSPECTED, ValidationStatus.POTENTIALLY_AFFECTED):
        return round(min(base, 0.50), 2), f"Unconfirmed Indicator ({finding.evidence_level.value})"
    return round(base, 2), label


def compute_evidence_quality_breakdown(
    finding: Finding, evidence_items: list[EvidenceItem] | None = None
) -> dict[str, Any]:
    """Compute Issue-8 multi-factor evidence quality breakdown (7 auditable dimensions)."""
    ev_map = {e.evidence_id: e for e in (evidence_items or [])}
    linked_evs = [ev_map[eid] for eid in finding.evidence_ids if eid in ev_map]
    if not linked_evs and evidence_items:
        linked_evs = [e for e in evidence_items if e.module_id == finding.module_id]

    has_sha = bool(linked_evs and all(len(e.sha256_hash) == 64 for e in linked_evs))
    has_ts = bool(finding.created_at and (not linked_evs or all(bool(e.captured_at) for e in linked_evs)))
    attributed = bool(
        finding.affected_asset
        and (finding.mac_bssid or finding.ip_address or finding.vendor_model not in ("", "Unknown"))
    )
    reproducible = bool(
        (finding.reproduction_steps or finding.poc) and (finding.test_method or finding.detection_method)
    )
    completeness_checks = [
        bool(finding.affected_asset),
        bool(finding.evidence and len(finding.evidence) > 15),
        bool(finding.test_method or finding.detection_method),
        bool(finding.reproduction_steps or finding.poc),
        bool(finding.remediation),
        bool(finding.hardware_or_source_used or finding.evidence_source or linked_evs),
        attributed,
        has_sha,
    ]
    completeness = round(sum(1 for c in completeness_checks if c) / len(completeness_checks), 2)
    val_strength, val_label = compute_validation_strength(finding)
    source_rel = _E_LEVEL_SOURCE_RELIABILITY.get(finding.evidence_level, 0.55)
    if finding.validation_status == ValidationStatus.UNVERIFIED:
        source_rel = min(source_rel, 0.35)

    return {
        "source_reliability": round(source_rel, 2),
        "completeness": completeness,
        "reproducibility": 1.0 if reproducible else 0.4,
        "asset_attribution": 1.0 if attributed else 0.5,
        "validation_level": val_strength,
        "validation_level_label": val_label,
        "timestamp_accuracy": 1.0 if has_ts else 0.5,
        "integrity_verification": 1.0 if has_sha else 0.25,
    }


def compute_evidence_completeness(
    finding: Finding, evidence_items: list[EvidenceItem] | None = None
) -> float:
    """Return 0.0-1.0 evidence completeness factoring integrity, attribution, and reproduction telemetry."""
    breakdown = compute_evidence_quality_breakdown(finding, evidence_items)
    finding.evidence_quality_breakdown = breakdown
    return float(breakdown["completeness"])


def compute_finding_confidence(finding: Finding) -> tuple[float, str]:
    """Compute calibrated numeric confidence (0.0-1.0) separating passive/unverified claims from proven ones."""
    if finding.validation_status == ValidationStatus.FALSE_POSITIVE:
        return 0.0, "Low"
    if finding.validation_status in (
        ValidationStatus.UNVERIFIED,
        ValidationStatus.UNABLE_TO_DETERMINE,
        ValidationStatus.INCONCLUSIVE,
    ):
        return 0.30, "Low"

    base = _E_LEVEL_SOURCE_RELIABILITY.get(finding.evidence_level, 0.55)
    if finding.validation_status in (ValidationStatus.CONFIRMED, ValidationStatus.CONFIRMED_AFFECTED):
        base = min(0.98, base + 0.08 if finding.evidence_level != EvidenceLevel.E1 else min(0.72, base + 0.10))
    elif finding.validation_status in (ValidationStatus.SUSPECTED, ValidationStatus.POTENTIALLY_AFFECTED):
        base = min(0.68, base * 0.85)

    if len(finding.corroborated_by_modules) > 1:
        base = min(0.98, base + 0.08)

    score = round(base, 2)
    label = "High" if score >= 0.80 else ("Medium" if score >= 0.55 else "Low")
    return score, label


def _derive_asset_criticality(finding: Finding) -> float:
    if finding.asset_criticality != 1.0:
        return max(0.5, min(1.3, float(finding.asset_criticality)))
    text = f"{finding.affected_asset} {finding.title} {finding.description}".lower()
    if any(k in text for k in ("controller", "radius", "eap", "802.1x", "corporate", "mgmt", "management")):
        return 1.15
    if any(k in text for k in ("guest", "visitor", "iot", "beacon")):
        return 0.95
    return 1.0


def _derive_compensating_controls_reduction(finding: Finding) -> float:
    if finding.compensating_controls_factor > 0:
        return min(0.25, max(0.0, float(finding.compensating_controls_factor)))
    text = f"{finding.limitations} {finding.evidence}".lower()
    reduction = 0.0
    if "isolated_mgmt_vlan" in text or "isolated" in text and "vlan" in text and "lacks" not in text:
        reduction += 0.10
    if "pmf=required" in text or "pmf required" in text:
        reduction += 0.08
    return min(0.25, reduction)


def compute_finding_risk_score(finding: Finding) -> float:
    """Compute contextual 0.0-10.0 enterprise risk score using 7 documented methodology factors."""
    if finding.validation_status in _EXCLUDED_VALIDATION_STATUSES:
        return 0.0
    if finding.category in _NON_RISK_CATEGORIES:
        return 0.0

    # 1. Severity baseline
    base = finding.cvss_score if finding.cvss_score > 0 else _SEV_BASE.get(finding.severity, 3.0)
    if base <= 0:
        return 0.0

    # 2. Asset criticality
    crit = _derive_asset_criticality(finding)

    # 3. Exploitability & threat intel (KEV/EPSS)
    exploit_boost = 0.0
    if finding.kev_listed:
        exploit_boost += 0.9
    if finding.epss_score is not None and finding.epss_score >= 0.5:
        exploit_boost += 0.4

    # 4. Exposure & 5. Business impact adjustment
    cat_factor = 1.05 if finding.category == FindingCategory.SECURITY_VULNERABILITY else (
        0.92 if finding.category == FindingCategory.SECURITY_MISCONFIGURATION else 0.78
    )

    # 6. Evidence confidence & validation factor
    conf_factor = 0.65 + (0.25 * finding.confidence_score) + (0.10 * finding.validation_strength_score)

    # 7. Compensating controls reduction
    comp_red = _derive_compensating_controls_reduction(finding)

    raw_score = ((base + exploit_boost) * crit * cat_factor * conf_factor) * (1.0 - comp_red)
    return round(min(10.0, max(0.0, raw_score)), 2)


class RiskScoringEngine:
    """Single Authoritative Engagement Risk Scoring & Evidence Quality Engine."""

    METHODOLOGY_FACTORS = [
        "Severity (CVSS v3.1/v4.0 or severity tier baseline; Informational/Performance excluded)",
        "Asset Criticality (Corporate/Controller/RADIUS=1.15x, Standard=1.00x, Guest/Peripheral=0.95x)",
        "Exploitability (CISA KEV +0.9, high EPSS >=0.50 +0.4, preconditions)",
        "Exposure & Finding Category (Vulnerability=1.05x, Misconfiguration=0.92x, Operational=0.78x)",
        "Evidence Confidence & Validation Strength (E1-E5 proof strength & multi-module corroboration)",
        "Business Impact (Credential interception, VLAN/NAC bypass, enterprise perimeter impact)",
        "Compensating Controls (Up to -25% for verified isolation/PMF/segment controls)",
    ]

    @classmethod
    def score_engagement(
        cls,
        findings: list[Finding],
        evidence_items: list[EvidenceItem] | None = None,
    ) -> tuple[list[Finding], dict[str, Any]]:
        """Score every finding consistently and produce the single canonical engagement risk summary."""
        # Strict independent multi-tier corroboration:
        # Never promote two passive E1 observations OR unrelated rules on the same BSSID into E5!
        by_rule_asset: dict[tuple[str, str], list[Finding]] = defaultdict(list)
        for f in findings:
            asset_key = (f.mac_bssid or f.affected_asset).strip().lower()
            # Group by normalized rule family (stripped of Mxx prefix only when matching known multi-module corroboration pairs)
            rule_family = f.check_id.split("-", 1)[-1].lower() if "-" in f.check_id else f.check_id.lower()
            if asset_key:
                by_rule_asset[(asset_key, rule_family)].append(f)

        for (_asset, _rule), group in by_rule_asset.items():
            mods = sorted({item.module_id for item in group if item.module_id})
            tiers = {item.evidence_level for item in group}
            sources = sorted({f"{item.module_id} ({item.detection_method.value})" for item in group if item.module_id})
            has_non_e1 = any(t != EvidenceLevel.E1 for t in tiers)
            for f in group:
                for m in mods:
                    if m not in f.corroborated_by_modules:
                        f.corroborated_by_modules.append(m)
                f.corroborated_by_modules.sort()
                for src in sources:
                    if src not in f.corroboration_sources:
                        f.corroboration_sources.append(src)
                if (
                    len(f.corroborated_by_modules) >= 2
                    and has_non_e1
                    and len({item.detection_method for item in group}) >= 2
                    and f.validation_status in (ValidationStatus.CONFIRMED, ValidationStatus.CONFIRMED_AFFECTED)
                ):
                    f.evidence_level = EvidenceLevel.E5

        scored: list[Finding] = []
        for f in findings:
            if not f.corroborated_by_modules and f.module_id:
                f.corroborated_by_modules = [f.module_id]
            if not f.corroboration_sources and f.module_id:
                f.corroboration_sources = [f"{f.module_id} ({f.detection_method.value})"]

            if f.validation_status == ValidationStatus.FALSE_POSITIVE:
                f.finding_classification = FindingClassification.INFORMATIONAL
                f.category = FindingCategory.INFORMATIONAL
            elif f.validation_status in (
                ValidationStatus.UNVERIFIED,
                ValidationStatus.UNABLE_TO_DETERMINE,
                ValidationStatus.INCONCLUSIVE,
            ):
                f.finding_classification = FindingClassification.OBSERVED_CONDITION
            elif f.validation_status in (ValidationStatus.CONFIRMED, ValidationStatus.CONFIRMED_AFFECTED):
                if f.category in (FindingCategory.PERFORMANCE_AVAILABILITY, FindingCategory.INFORMATIONAL):
                    f.finding_classification = FindingClassification.OBSERVED_CONDITION
                elif f.severity == Severity.INFORMATIONAL:
                    f.finding_classification = FindingClassification.INFORMATIONAL
                elif (
                    f.category == FindingCategory.SECURITY_MISCONFIGURATION
                    or f.finding_classification == FindingClassification.CONFIGURATION_GAP
                ):
                    f.finding_classification = FindingClassification.CONFIGURATION_GAP
                elif f.finding_classification == FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET:
                    f.finding_classification = FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET
                else:
                    f.finding_classification = FindingClassification.VALIDATED_VULNERABILITY
            elif f.validation_status in (ValidationStatus.SUSPECTED, ValidationStatus.POTENTIALLY_AFFECTED):
                if f.finding_classification not in (
                    FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET,
                    FindingClassification.CONFIGURATION_GAP,
                ):
                    f.finding_classification = FindingClassification.SUSPECTED_WEAKNESS
            else:
                f.finding_classification = FindingClassification.OBSERVED_CONDITION

            f.completeness_score = compute_evidence_completeness(f, evidence_items)
            v_score, v_label = compute_validation_strength(f)
            f.validation_strength_score = v_score
            f.validation_strength_label = v_label
            c_score, c_label = compute_finding_confidence(f)
            f.confidence_score = c_score
            f.confidence = c_label  # type: ignore[assignment]
            f.risk_score = compute_finding_risk_score(f)
            scored.append(f)

        active = [
            f
            for f in scored
            if f.validation_status not in _EXCLUDED_VALIDATION_STATUSES
            and f.category not in _NON_RISK_CATEGORIES
            and f.risk_score > 0.0
        ]
        all_non_fp = [f for f in scored if f.validation_status != ValidationStatus.FALSE_POSITIVE]

        max_risk = round(max((f.risk_score for f in active), default=0.0), 2)
        avg_risk = round(sum(f.risk_score for f in active) / len(active), 2) if active else 0.0
        avg_comp = round(sum(f.completeness_score for f in all_non_fp) / len(all_non_fp), 2) if all_non_fp else 0.0
        avg_conf = round(sum(f.confidence_score for f in all_non_fp) / len(all_non_fp), 2) if all_non_fp else 0.0
        avg_val = (
            round(sum(f.validation_strength_score for f in all_non_fp) / len(all_non_fp), 2)
            if all_non_fp
            else 0.0
        )

        eng_risk_index = (
            round(min(100.0, (max_risk * 6.5) + (avg_risk * 2.5) + min(10.0, len(active) * 0.6)), 1)
            if active
            else 0.0
        )

        cat_counts: dict[str, int] = {cat.value: 0 for cat in FindingCategory}
        for f in all_non_fp:
            cat_counts[f.category.value] = cat_counts.get(f.category.value, 0) + 1

        eq_keys = ("source_reliability", "completeness", "reproducibility", "asset_attribution", "validation_level", "timestamp_accuracy", "integrity_verification")
        eq_breakdown = {
            k: round(sum(float(f.evidence_quality_breakdown.get(k, 0.0)) for f in all_non_fp) / len(all_non_fp), 2)
            if all_non_fp
            else 0.0
            for k in eq_keys
        }

        summary = {
            "engagement_risk_index": eng_risk_index,
            "max_finding_risk": max_risk,
            "average_finding_risk": avg_risk,
            "average_evidence_completeness": avg_comp,
            "average_finding_confidence": avg_conf,
            "average_validation_strength": avg_val,
            "evidence_quality_breakdown": eq_breakdown,
            "category_counts": cat_counts,
            "validated_vulnerabilities": sum(
                1 for f in all_non_fp if f.finding_classification == FindingClassification.VALIDATED_VULNERABILITY
            ),
            "suspected_weaknesses": sum(
                1 for f in all_non_fp if f.finding_classification == FindingClassification.SUSPECTED_WEAKNESS
            ),
            "unverified_findings": sum(
                1 for f in all_non_fp if f.validation_status == ValidationStatus.UNVERIFIED
            ),
            "false_positives_suppressed": sum(
                1 for f in scored if f.validation_status == ValidationStatus.FALSE_POSITIVE
            ),
            "risk_methodology": list(cls.METHODOLOGY_FACTORS),
        }
        return scored, summary


def correlate_and_score_findings(
    findings: list[Finding],
    evidence_items: list[EvidenceItem] | None = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Delegate directly to single authoritative RiskScoringEngine."""
    return RiskScoringEngine.score_engagement(findings, evidence_items)
