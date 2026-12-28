"""Finding deduplication, root-cause grouping, posture summary, and trend analysis."""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .db import TIRwebDatabase


def _normalize_rule_root(rule_id: str) -> str:
    """Extract stable rule root (binding + defect category) while dropping transient check prefixes."""
    parts = rule_id.split(":")
    if len(parts) >= 3:
        return ":".join(parts[1:3])
    return rule_id


def compute_finding_fingerprint(
    *,
    target: str,
    endpoint: str,
    method: str,
    rule_id: str,
    cwe: str | None = None,
) -> str:
    """Deterministic SHA-256 fingerprint for deduplicating findings across probes and re-scans."""
    key = "|".join(
        [
            target.rstrip("/").lower(),
            (endpoint or "/").strip().lower(),
            (method or "GET").upper(),
            _normalize_rule_root(rule_id),
            (cwe or "").upper(),
        ]
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def deduplicate_findings(results: list[dict[str, Any]], *, target: str) -> list[dict[str, Any]]:
    """
    Correlate and deduplicate findings across multiple checks/bindings within an assessment run.
    Preserves the highest-confidence/highest-severity instance per root-cause fingerprint.
    """
    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
    conf_rank = {"CONFIRMED": 2, "SIGNAL": 1}

    by_uid: dict[str, dict[str, Any]] = {}
    for res in results:
        check_id = str(res.get("check_id", ""))
        for f in res.get("findings") or []:
            ep = str(f.get("endpoint") or target)
            method = str(f.get("method") or "GET")
            rule_id = str(f.get("rule_id") or check_id)
            cwe = f.get("cwe")
            uid = compute_finding_fingerprint(
                target=target,
                endpoint=ep,
                method=method,
                rule_id=rule_id,
                cwe=cwe,
            )
            candidate = {
                "finding_uid": uid,
                "check_id": check_id,
                "rule_id": rule_id,
                "title": f.get("title", ""),
                "severity": f.get("severity", "Info"),
                "confidence": f.get("confidence", "CONFIRMED"),
                "finding_type": f.get("finding_type", "VULNERABILITY"),
                "endpoint": f.get("endpoint"),
                "method": f.get("method"),
                "role": f.get("role"),
                "cwe": cwe,
                "owasp_api": f.get("owasp_api"),
                "evidence": f.get("evidence", ""),
                "remediation": f.get("remediation", ""),
                "request_evidence": f.get("request_evidence"),
                "response_evidence": f.get("response_evidence"),
                "reproduction": f.get("reproduction"),
            }
            existing = by_uid.get(uid)
            if existing is None:
                by_uid[uid] = candidate
            else:
                new_score = (
                    conf_rank.get(candidate["confidence"], 0),
                    sev_rank.get(candidate["severity"], 0),
                )
                old_score = (
                    conf_rank.get(existing["confidence"], 0),
                    sev_rank.get(existing["severity"], 0),
                )
                if new_score > old_score:
                    by_uid[uid] = candidate

    return list(by_uid.values())


def compute_posture_summary(db: TIRwebDatabase, *, environment: str | None = None) -> dict[str, Any]:
    """Compute centralized API Security Posture KPIs across persisted assessments and assets."""
    assets = db.list_api_assets(environment=environment)
    assessments = db.list_assessments(environment=environment, limit=100)
    findings = db.list_findings(environment=environment, limit=2000)

    total_endpoints = 0
    authed_endpoints = 0
    unauthed_endpoints = 0
    deprecated_apis = 0
    for asset in assets:
        inv = asset.get("inventory") or {}
        eps = inv.get("endpoints") or []
        total_endpoints += len(eps)
        for ep in eps:
            if ep.get("auth_required") is True:
                authed_endpoints += 1
            elif ep.get("auth_required") is False:
                unauthed_endpoints += 1
            if ep.get("deprecated"):
                deprecated_apis += 1

    unresolved = [f for f in findings if f["triage_status"] in {"OPEN", "CONFIRMED", "REOPENED"}]
    sev_counts = Counter(f["severity"] for f in unresolved)
    triage_counts = Counter(f["triage_status"] for f in findings)

    missing_auth_apis = sum(
        1
        for f in unresolved
        if any(k in f["rule_id"].lower() for k in ("unauth", "api_auth", "spec_unauthenticated"))
    )
    weak_authz_apis = sum(
        1
        for f in unresolved
        if any(k in f["rule_id"].lower() for k in ("bola", "bfla", "bopla", "idor"))
    )

    latest_coverage = 0.0
    if assessments:
        latest = assessments[0]
        total_c = latest.get("total_checks") or 0
        if total_c > 0:
            latest_coverage = round(100.0 * (latest.get("conclusive_count", 0) / total_c), 1)

    return {
        "total_apis": len(assets),
        "total_endpoints": total_endpoints,
        "authenticated_endpoints": authed_endpoints,
        "unauthenticated_endpoints": unauthed_endpoints,
        "deprecated_endpoints": deprecated_apis,
        "assessments_count": len(assessments),
        "latest_assessment_coverage_pct": latest_coverage,
        "unresolved_vulnerabilities": len(unresolved),
        "critical_findings": sev_counts.get("Critical", 0),
        "high_findings": sev_counts.get("High", 0),
        "medium_findings": sev_counts.get("Medium", 0),
        "low_findings": sev_counts.get("Low", 0),
        "apis_missing_auth": missing_auth_apis,
        "apis_weak_authz": weak_authz_apis,
        "triage_breakdown": dict(triage_counts),
    }


def compute_posture_trends(db: TIRwebDatabase, *, environment: str | None = None) -> dict[str, Any]:
    """Track security posture changes, risk reduction, and inventory growth over assessment history."""
    assessments = list(reversed(db.list_assessments(environment=environment, limit=50)))
    findings = db.list_findings(environment=environment, limit=5000)

    status_counts = Counter(f["triage_status"] for f in findings)
    history: list[dict[str, Any]] = []
    for a in assessments:
        summary = a.get("summary") or {}
        history.append(
            {
                "assessment_id": a["id"],
                "created_at": a["created_at"],
                "target": a["target"],
                "environment": a["environment"],
                "fail_checks": summary.get("fail", 0),
                "atomic_findings": summary.get("atomic_findings_total", 0),
                "conclusive": a["conclusive_count"],
                "total_checks": a["total_checks"],
            }
        )

    risk_delta = 0
    if len(history) >= 2:
        risk_delta = history[0]["atomic_findings"] - history[-1]["atomic_findings"]

    return {
        "assessments_analyzed": len(history),
        "open_or_confirmed": status_counts.get("OPEN", 0) + status_counts.get("CONFIRMED", 0),
        "fixed": status_counts.get("FIXED", 0),
        "reopened": status_counts.get("REOPENED", 0),
        "false_positive": status_counts.get("FALSE_POSITIVE", 0),
        "risk_accepted": status_counts.get("RISK_ACCEPTED", 0),
        "net_findings_reduction": risk_delta,
        "history": history,
    }
