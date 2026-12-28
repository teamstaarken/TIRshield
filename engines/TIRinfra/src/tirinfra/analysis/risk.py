"""Transparent evidence-based risk scoring engine (M13, §4.6).

Formula combines:
- Base technical severity / CVSS score
- Threat intelligence boost (CISA KEV, EPSS)
- Network exposure multiplier (internet/guest > corp/iot > server > management/isolated)
- Asset criticality & physical-safety factor (biometric/firewall/BMC > office printer)
- Verification confidence weight (confirmed > config_weakness > potential > version_indication > unverified)
"""

from __future__ import annotations

from tirinfra.core.enums import ConfidenceTier, Criticality, Severity, ZoneType
from tirinfra.core.models import AssetRecord, FindingRecord

_BASE_BY_SEVERITY: dict[Severity, float] = {
    Severity.CRITICAL: 9.0,
    Severity.HIGH: 7.2,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.8,
    Severity.INFO: 0.5,
}

_EXPOSURE_MULT: dict[ZoneType, float] = {
    ZoneType.INTERNET: 1.25,
    ZoneType.DMZ: 1.15,
    ZoneType.GUEST: 1.15,
    ZoneType.USER_CORP: 1.05,
    ZoneType.IOT: 1.05,
    ZoneType.PRINTER: 0.95,
    ZoneType.CCTV: 0.95,
    ZoneType.BIOMETRIC: 1.0,
    ZoneType.SERVER: 0.95,
    ZoneType.UNKNOWN: 1.0,
    ZoneType.RESTRICTED: 0.85,
    ZoneType.OT: 0.90,
    ZoneType.MANAGEMENT: 0.80,
}

_CRIT_MULT: dict[Criticality, float] = {
    Criticality.CRITICAL: 1.18,
    Criticality.HIGH: 1.08,
    Criticality.MEDIUM: 1.0,
    Criticality.LOW: 0.85,
}

_CONFIDENCE_WEIGHT: dict[ConfidenceTier, float] = {
    ConfidenceTier.CONFIRMED: 1.0,
    ConfidenceTier.CONFIGURATION_WEAKNESS: 0.95,
    ConfidenceTier.POTENTIAL: 0.82,
    ConfidenceTier.VERSION_INDICATION: 0.78,
    ConfidenceTier.UNVERIFIED_MATCH: 0.60,
}


def score_to_severity(score: float) -> Severity:
    if score >= 8.5:
        return Severity.CRITICAL
    if score >= 6.5:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 1.0:
        return Severity.LOW
    return Severity.INFO


def score_to_priority(severity: Severity, kev_listed: bool = False) -> str:
    if kev_listed or severity == Severity.CRITICAL:
        return "P1"
    if severity == Severity.HIGH:
        return "P2"
    if severity == Severity.MEDIUM:
        return "P3"
    return "P4"


def score_finding(finding: FindingRecord, asset: AssetRecord) -> FindingRecord:
    """Compute bounded [0.0..10.0] contextual risk score and SLA priority."""
    base = finding.cvss_score if finding.cvss_score is not None else _BASE_BY_SEVERITY[finding.severity]
    if finding.kev_listed:
        base = min(10.0, base + 0.8)
    if finding.epss_score is not None and finding.epss_score >= 0.5:
        base = min(10.0, base + 0.4 * finding.epss_score)

    phys_boost = 1.08 if asset.cia_impact.physical_safety in {Criticality.HIGH, Criticality.CRITICAL} else 1.0
    score = (
        base
        * _EXPOSURE_MULT.get(asset.zone, 1.0)
        * _CRIT_MULT.get(asset.criticality, 1.0)
        * phys_boost
        * _CONFIDENCE_WEIGHT.get(finding.confidence_tier, 0.9)
    )
    bounded = round(max(0.0, min(10.0, score)), 2)
    priority = score_to_priority(finding.severity, kev_listed=finding.kev_listed)
    return finding.model_copy(update={"risk_score": bounded, "priority": priority})


def score_asset(asset: AssetRecord, asset_findings: list[FindingRecord]) -> AssetRecord:
    """Aggregate open finding risk into an overall asset risk score (max + breadth decay)."""
    open_scores = sorted(
        (f.risk_score for f in asset_findings if f.status.value not in {"Closed", "False Positive"}),
        reverse=True,
    )
    if not open_scores:
        return asset.model_copy(update={"risk_score": 0.0, "risk_rating": Severity.INFO})
    top = open_scores[0]
    breadth = sum(s * 0.06 for s in open_scores[1:6])
    combined = round(min(10.0, top + breadth), 2)
    return asset.model_copy(update={"risk_score": combined, "risk_rating": score_to_severity(combined)})
