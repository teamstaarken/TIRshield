"""Centralized risk scoring, deduplication, and attack-exposure correlation engine (Module M15).

Key guarantees:
- CVSS is preserved strictly for CVE/vulnerability findings and NEVER fabricated for config findings.
- Configuration findings receive transparent 0-100 internal risk scores.
- Correlated attack-exposure chains link existing findings WITHOUT inflating total finding counts.
"""

from __future__ import annotations

import uuid

from tirfirewall.core.constants import Severity
from tirfirewall.core.finding import (
    CorrelatedExposure,
    Finding,
    RiskScoreBreakdown,
)
from tirfirewall.core.models import NormalizedFirewallConfig

_SEVERITY_BASE: dict[Severity, float] = {
    Severity.CRITICAL: 92.0,
    Severity.HIGH: 76.0,
    Severity.MEDIUM: 52.0,
    Severity.LOW: 28.0,
    Severity.INFORMATIONAL: 10.0,
}

_CRIT_FACTOR: dict[str, float] = {
    "critical": 10.0,
    "high": 8.0,
    "medium": 5.5,
    "low": 3.0,
}


def score_configuration_finding(f: Finding, asset_criticality: str = "high") -> RiskScoreBreakdown:
    """Compute transparent internal 0-100 risk score for non-CVE findings."""
    base = _SEVERITY_BASE[f.severity]
    crit = _CRIT_FACTOR.get(asset_criticality.lower(), 7.0)
    exposure = 9.5 if any(k in f.check_id for k in ("RB-001", "RB-002", "ADM-001", "VPN-009")) else (
        7.5 if f.check_id.startswith(("RB-008", "WAF-005", "CLD-021")) else 5.0
    )
    priv_impact = 9.5 if f.check_id.startswith(("ADM-", "CLD-021")) else 6.0
    reachability = 9.0 if "internet" in f.title.lower() or "untrusted" in f.title.lower() else 5.5
    exploitability = 8.5 if f.severity == Severity.CRITICAL else (6.5 if f.severity == Severity.HIGH else 4.5)
    potential_impact = round((crit + priv_impact) / 2.0, 1)
    weighted = (
        0.55 * base
        + 0.45 * ((exposure * 0.25 + priv_impact * 0.2 + reachability * 0.2 + crit * 0.2 + exploitability * 0.15) * 10.0)
    )
    score = round(min(100.0, max(5.0, weighted)), 1)
    return RiskScoreBreakdown(
        score=score,
        exposure=exposure,
        privilege_impact=priv_impact,
        reachability=reachability,
        asset_criticality=crit,
        exploitability=exploitability,
        compensating_controls_credit=0.0,
        potential_impact=potential_impact,
    )


def deduplicate_and_score_findings(
    findings: list[Finding],
    norm: NormalizedFirewallConfig,
) -> list[Finding]:
    """Deduplicate by deterministic fingerprint, score config findings, sort & assign FW-NNN IDs."""
    by_fp: dict[str, Finding] = {}
    for f in findings:
        existing = by_fp.get(f.fingerprint)
        if existing is None or f.severity.rank > existing.severity.rank:
            by_fp[f.fingerprint] = f

    deduped = list(by_fp.values())
    for f in deduped:
        if f.cve is None and f.internal_risk is None:
            f.internal_risk = score_configuration_finding(f, norm.asset.criticality)
        elif f.cve is not None and f.cvss_score is not None:
            f.cvss_reason_na = None

    deduped.sort(
        key=lambda f: (
            -f.severity.rank,
            -(f.cvss_score or 0.0),
            -(f.internal_risk.score if f.internal_risk else 0.0),
            f.check_id,
            f.target,
        )
    )
    for idx, f in enumerate(deduped, start=1):
        f.finding_id = f"FW-{idx:03d}"
    return deduped


def correlate_exposures(findings: list[Finding], norm: NormalizedFirewallConfig) -> list[CorrelatedExposure]:
    """Identify compound attack-exposure chains WITHOUT modifying/inflating finding counts."""
    chains: list[CorrelatedExposure] = []
    check_map: dict[str, list[Finding]] = {}
    for f in findings:
        check_map.setdefault(f.check_id, []).append(f)

    def _has(*ids: str) -> list[Finding]:
        out: list[Finding] = []
        for cid in ids:
            out.extend(check_map.get(cid, []))
        return out

    # Chain 1: Internet-exposed management + weak auth / missing MFA / missing logging
    mgmt = _has("ADM-001", "RB-002")
    auth_weak = _has("ADM-005", "ADM-006", "ADM-009", "ADM-011", "ADM-002", "ADM-004")
    log_gap = _has("LOG-001", "LOG-002", "RB-012", "LOG-005")
    if mgmt and auth_weak:
        members = mgmt + auth_weak[:3] + log_gap[:2]
        chains.append(CorrelatedExposure(
            correlation_id=f"CORR-{uuid.uuid4().hex[:6].upper()}",
            title="Critical Management-Plane Takeover Chain",
            asset_id=norm.asset.asset_id,
            combined_severity=Severity.CRITICAL,
            member_finding_ids=[m.finding_id for m in members],
            member_check_ids=sorted({m.check_id for m in members}),
            narrative=(
                "Management services are reachable from untrusted networks alongside weak administrative "
                "authentication controls (MFA/IP restriction/cleartext/lockout)"
                + (" and insufficient logging visibility." if log_gap else ".")
            ),
            business_risk="An external attacker could hijack the firewall control plane silently and disable perimeter defenses.",
            priority_action="Remove WAN management exposure immediately, enforce MFA + bastion IP allowlists, and verify SIEM logging.",
        ))

    # Chain 2: Known exploited / confirmed CVE + Internet-exposed service
    cves_kev = [f for f in findings if f.cve and f.cisa_kev]
    if cves_kev and (_has("ADM-001", "RB-002", "VPN-008", "VPN-009") or any(f.check_id.startswith("RB-008") for f in findings)):
        members = cves_kev[:3] + _has("ADM-001", "RB-002", "VPN-009")[:2]
        chains.append(CorrelatedExposure(
            correlation_id=f"CORR-{uuid.uuid4().hex[:6].upper()}",
            title="Actively Exploited Vulnerability (CISA KEV) With External Exposure",
            asset_id=norm.asset.asset_id,
            combined_severity=Severity.CRITICAL,
            member_finding_ids=[m.finding_id for m in members],
            member_check_ids=sorted({m.check_id for m in members}),
            narrative="Applicable CISA KEV vulnerability coexists with exposed perimeter/VPN/management interfaces.",
            business_risk="Imminent ransomware or nation-state initial access risk.",
            priority_action="Emergency patch to vendor-fixed firmware and restrict exposed portal/management access immediately.",
        ))

    # Chain 3: Remote Access VPN weakness + permissive internal access
    vpn_weak = _has("VPN-001", "VPN-003", "VPN-009", "VPN-010", "VPN-012")
    internal_broad = _has("RB-001", "RB-003", "RB-015")
    if vpn_weak and internal_broad:
        members = vpn_weak[:2] + internal_broad[:2]
        chains.append(CorrelatedExposure(
            correlation_id=f"CORR-{uuid.uuid4().hex[:6].upper()}",
            title="Weak VPN Entry Leading to Broad Internal Reachability",
            asset_id=norm.asset.asset_id,
            combined_severity=Severity.HIGH,
            member_finding_ids=[m.finding_id for m in members],
            member_check_ids=sorted({m.check_id for m in members}),
            narrative="Weakened VPN authentication/cryptography combines with overly broad firewall rules into internal tiers.",
            business_risk="Single compromised VPN credential grants wide lateral movement access.",
            priority_action="Enforce VPN MFA and strong crypto alongside zero-trust segmentation.",
        ))

    # Chain 4: Permissive WAF + Logging gap
    waf_weak = _has("WAF-001", "WAF-005", "WAF-006")
    if waf_weak and (_has("WAF-004", "WAF-011") or log_gap):
        members = waf_weak[:2] + (_has("WAF-004", "WAF-011") or log_gap)[:2]
        chains.append(CorrelatedExposure(
            correlation_id=f"CORR-{uuid.uuid4().hex[:6].upper()}",
            title="Unenforced & Unmonitored Web Application Exposure",
            asset_id=norm.asset.asset_id,
            combined_severity=Severity.HIGH,
            member_finding_ids=[m.finding_id for m in members],
            member_check_ids=sorted({m.check_id for m in members}),
            narrative="Web applications lack active WAF blocking enforcement and sufficient attack logging.",
            business_risk="Undetected web exploitation and data exfiltration.",
            priority_action="Promote WAF policies to blocking mode and verify SIEM request logging.",
        ))

    return chains


def compute_overall_risk(findings: list[Finding]) -> tuple[Severity, float]:
    """Compute asset-level overall risk rating and 0-100 posture score."""
    if not findings:
        return Severity.INFORMATIONAL, 0.0
    counts = {s: 0 for s in Severity}
    for f in findings:
        counts[f.severity] += 1
    if counts[Severity.CRITICAL] > 0:
        rating = Severity.CRITICAL
    elif counts[Severity.HIGH] > 0:
        rating = Severity.HIGH
    elif counts[Severity.MEDIUM] > 0:
        rating = Severity.MEDIUM
    elif counts[Severity.LOW] > 0:
        rating = Severity.LOW
    else:
        rating = Severity.INFORMATIONAL
    # Weighted saturation score 0..100
    raw = (
        counts[Severity.CRITICAL] * 25
        + counts[Severity.HIGH] * 12
        + counts[Severity.MEDIUM] * 5
        + counts[Severity.LOW] * 1.5
        + counts[Severity.INFORMATIONAL] * 0.25
    )
    score = round(min(100.0, raw), 1)
    return rating, score
