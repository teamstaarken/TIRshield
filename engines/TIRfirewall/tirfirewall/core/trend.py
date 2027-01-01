"""Historical trend & remediation velocity engine (Enhancement #6)."""

from __future__ import annotations

from typing import Any

from tirfirewall.database.repository import TIRRepository


def compute_engagement_trend(repo: TIRRepository, engagement_id: str) -> dict[str, Any]:
    """Compute risk-score trajectory, CIS compliance progression & closure stats over time."""
    rows = repo.list_assessments(engagement_id=engagement_id)
    # Chronological order (oldest -> newest)
    ordered = sorted(rows, key=lambda r: r["assessed_at"])
    timeline = [
        {
            "assessed_at": r["assessed_at"],
            "assessment_id": r["assessment_id"],
            "asset_id": r["asset_id"],
            "risk_score": r["overall_risk_score"],
            "risk_rating": r["overall_risk_rating"],
            "cis_percent": r["cis_compliance_percent"],
            "total_findings": r["total_findings"],
            "critical": r["critical_count"],
            "high": r["high_count"],
        }
        for r in ordered
    ]
    retests = repo.list_retests(engagement_id=engagement_id)
    findings = repo.list_findings(engagement_id=engagement_id)
    closed = sum(1 for f in findings if f.status.value == "Closed")
    total_f = len(findings)
    risk_delta = None
    if len(timeline) >= 2:
        risk_delta = round(timeline[-1]["risk_score"] - timeline[0]["risk_score"], 1)
    return {
        "engagement_id": engagement_id,
        "assessment_runs": len(timeline),
        "retest_runs": len(retests),
        "total_finding_records": total_f,
        "closed_finding_records": closed,
        "closure_rate_percent": round((closed / total_f) * 100.0, 1) if total_f else None,
        "net_risk_delta": risk_delta,
        "trend_direction": (
            "improving" if (risk_delta is not None and risk_delta < 0)
            else ("deteriorating" if (risk_delta is not None and risk_delta > 0) else "flat_or_single_run")
        ),
        "timeline": timeline,
    }
