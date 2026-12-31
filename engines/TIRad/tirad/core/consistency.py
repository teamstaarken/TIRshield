from __future__ import annotations

"""
TIRad E33 — Assessment Consistency Validator.

Audits the final ScanReport before export/sealing to detect silent internal
contradictions between findings, validation/freshness states, attack paths,
risk scores, and coverage metrics.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List

from tirad.core.catalog import validate_finding_dod
from tirad.core.risk import _risk_band
from tirad.core.schema import EvidenceState, FindingStatus, ScanReport


def validate_assessment_consistency(report: ScanReport) -> Dict[str, Any]:
    """
    Return a structured E33 report listing any internal consistency issues.
    `passed=True` requires zero errors (warnings are informational only).
    """
    errors: List[Dict[str, str]] = []
    warnings: List[Dict[str, str]] = []

    findings = list(report.findings or [])
    counts = report.summary_counts()
    ap = report.attack_paths or {}
    meta = report.metadata or {}
    risk_sum = meta.get("risk_summary") or {}
    cov = meta.get("coverage_report") or {}

    # 1. Summary counts match actual findings list
    actual_fail = sum(1 for f in findings if f.status == FindingStatus.FAIL)
    if counts.get("total") != len(findings) or counts.get("fail") != actual_fail:
        errors.append({"code": "SUMMARY_COUNT_MISMATCH", "detail": f"summary fail={counts.get('fail')} vs actual={actual_fail}"})

    # 2. 13-field DoD check for every finding
    for f in findings:
        ok_dod, missing = validate_finding_dod(f)
        if not ok_dod:
            errors.append({"code": "DOD_INCOMPLETE", "detail": f"{f.finding_id} on {f.asset} missing {missing}"})

    # 3. Every AP-xxxx ref on a finding exists in attack_paths.paths
    valid_path_ids = {str(p.get("path_id") or "") for p in (ap.get("paths") or []) if p.get("path_id")}
    for f in findings:
        ref = str(f.attack_path_ref or "NONE")
        if ref == "NONE":
            continue
        for tok in [t.strip() for t in ref.split(",") if t.strip()]:
            if tok not in valid_path_ids:
                errors.append({"code": "DANGLING_PATH_REF", "detail": f"{f.finding_id} references unknown path '{tok}'"})

    # 4. Risk score & band alignment + zero risk on non-Fail findings
    for f in findings:
        expected_band = _risk_band(float(f.risk_score_10))
        if f.risk_band and f.risk_band != expected_band:
            errors.append({"code": "RISK_BAND_MISMATCH", "detail": f"{f.finding_id} score={f.risk_score_10} band={f.risk_band} expected={expected_band}"})
        if f.status != FindingStatus.FAIL and float(f.risk_score_10) > 0.0:
            errors.append({"code": "NON_FAIL_HAS_RISK", "detail": f"{f.finding_id} ({f.status.value}) has non-zero risk_score_10={f.risk_score_10}"})

    # 5. Risk summary max matches actual max across Fail findings
    if risk_sum:
        actual_max = max((float(f.risk_score_10) for f in findings if f.status == FindingStatus.FAIL), default=0.0)
        rep_max = float(risk_sum.get("max_risk_10") or 0.0)
        if abs(actual_max - rep_max) > 0.05:
            errors.append({"code": "MAX_RISK_SUMMARY_MISMATCH", "detail": f"risk_summary max={rep_max} vs actual={actual_max}"})

    # 6. Freshness/config-mismatch state preservation check
    for f in findings:
        ev = f.evidence if isinstance(f.evidence, dict) else {}
        fr = ev.get("freshness") or {}
        if (fr.get("severely_stale") or fr.get("engagement_config_mismatch")) and f.evidence_state != EvidenceState.INFERRED:
            errors.append({
                "code": "FRESHNESS_OVERRIDE_DETECTED",
                "detail": f"{f.finding_id} on {f.asset} flagged severely stale/config mismatch yet state={f.evidence_state.value}",
            })
        elif fr.get("is_stale") and f.evidence_state == EvidenceState.VALIDATED:
            errors.append({
                "code": "STALE_VALIDATED_DETECTED",
                "detail": f"{f.finding_id} on {f.asset} flagged stale yet state=validated",
            })

    # 7. Coverage report sanity check
    if cov:
        total_dom = int(cov.get("domains_total") or 0)
        ass_dom = int(cov.get("domains_assessed_count") or 0)
        if total_dom > 0:
            expected_pct = round(100.0 * ass_dom / total_dom, 1)
            actual_pct = float(cov.get("coverage_score_pct") or 0.0)
            if abs(expected_pct - actual_pct) > 0.2:
                errors.append({"code": "COVERAGE_PCT_MISMATCH", "detail": f"coverage={actual_pct}% vs expected={expected_pct}%"})
        if actual_fail == 0 and float(cov.get("coverage_score_pct") or 0.0) < 50.0:
            warnings.append({"code": "LOW_COVERAGE_ZERO_FAIL", "detail": "Zero failures reported while assessment coverage is below 50%."})

    # 8. Contradictory duplicate status check
    by_key: Dict[tuple[str, str], set[FindingStatus]] = {}
    for f in findings:
        by_key.setdefault((str(f.finding_id).upper(), str(f.asset).strip().lower()), set()).add(f.status)
    for (fid, asset), sts in by_key.items():
        if FindingStatus.FAIL in sts and FindingStatus.VERIFIED_PASS in sts:
            bad = [f for f in findings if f.finding_id.upper() == fid and f.asset.strip().lower() == asset and f.evidence_state != EvidenceState.INFERRED]
            if bad:
                errors.append({"code": "UNRESOLVED_STATUS_CONFLICT", "detail": f"{fid} on {asset} has both Fail and Verified Pass not downgraded to inferred"})

    return {
        "schema": "tirad.consistency_report.e33.v1",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "passed": len(errors) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
    }
