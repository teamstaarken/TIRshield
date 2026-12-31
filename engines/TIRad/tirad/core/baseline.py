from __future__ import annotations

"""
TIRad M29 (D2) — Assessment Baseline & Historical Comparison Engine.

Compares current vs baseline `ScanReport` dictionaries to generate the
Security Posture Improvement Report:
  - New, resolved, persistent, and reopened findings
  - Severity changes
  - Privilege drift summary
  - New & removed attack paths
  - Risk-score deltas
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

SEV_RANK = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def compare_assessments(
    current_report: Dict[str, Any],
    baseline_report: Dict[str, Any],
    *,
    previously_resolved_fps: Optional[Set[str]] = None,
    privilege_drift: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    prev_resolved = set(previously_resolved_fps or set())

    def _active_map(rep: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for f in rep.get("findings") or []:
            if isinstance(f, dict) and str(f.get("status")) == "Fail":
                fp = str(f.get("fingerprint") or f"{f.get('finding_id')}|{f.get('asset')}")
                out[fp] = f
        return out

    base_map = _active_map(baseline_report)
    curr_map = _active_map(current_report)

    new_items: List[Dict[str, Any]] = []
    reopened_items: List[Dict[str, Any]] = []
    persistent_items: List[Dict[str, Any]] = []
    resolved_items: List[Dict[str, Any]] = []
    severity_changes: List[Dict[str, Any]] = []

    for fp, f in curr_map.items():
        brief = {"fingerprint": fp, "finding_id": f.get("finding_id"), "title": f.get("title"), "asset": f.get("asset"), "severity": f.get("severity")}
        if fp not in base_map:
            if fp in prev_resolved:
                reopened_items.append(brief)
            else:
                new_items.append(brief)
        else:
            persistent_items.append(brief)
            b_sev = str(base_map[fp].get("severity") or "Info")
            c_sev = str(f.get("severity") or "Info")
            if b_sev != c_sev:
                direction = "increased" if SEV_RANK.get(c_sev, 0) > SEV_RANK.get(b_sev, 0) else "decreased"
                severity_changes.append({**brief, "previous_severity": b_sev, "current_severity": c_sev, "direction": direction})

    for fp, f in base_map.items():
        if fp not in curr_map:
            resolved_items.append({"fingerprint": fp, "finding_id": f.get("finding_id"), "title": f.get("title"), "asset": f.get("asset"), "severity": f.get("severity")})

    base_paths = {str(p.get("path_summary") or p.get("path_id")) for p in ((baseline_report.get("attack_paths") or {}).get("paths") or [])}
    curr_paths = {str(p.get("path_summary") or p.get("path_id")) for p in ((current_report.get("attack_paths") or {}).get("paths") or [])}

    base_max_risk = float(((baseline_report.get("metadata") or {}).get("risk_summary") or {}).get("max_risk_10") or 0.0)
    curr_max_risk = float(((current_report.get("metadata") or {}).get("risk_summary") or {}).get("max_risk_10") or 0.0)
    base_avg_risk = float(((baseline_report.get("metadata") or {}).get("risk_summary") or {}).get("average_fail_risk_10") or 0.0)
    curr_avg_risk = float(((current_report.get("metadata") or {}).get("risk_summary") or {}).get("average_fail_risk_10") or 0.0)

    return {
        "schema": "tirad.posture_improvement_report.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_engagement": baseline_report.get("engagement_id"),
        "current_engagement": current_report.get("engagement_id"),
        "counts": {
            "new_findings": len(new_items),
            "resolved_findings": len(resolved_items),
            "persistent_findings": len(persistent_items),
            "reopened_findings": len(reopened_items),
            "severity_changes": len(severity_changes),
            "new_attack_paths": len(curr_paths - base_paths),
            "removed_attack_paths": len(base_paths - curr_paths),
        },
        "risk_delta": {
            "baseline_max_risk_10": base_max_risk,
            "current_max_risk_10": curr_max_risk,
            "max_risk_delta": round(curr_max_risk - base_max_risk, 2),
            "baseline_avg_risk_10": base_avg_risk,
            "current_avg_risk_10": curr_avg_risk,
            "avg_risk_delta": round(curr_avg_risk - base_avg_risk, 2),
        },
        "new_findings": new_items,
        "resolved_findings": resolved_items,
        "persistent_findings": persistent_items,
        "reopened_findings": reopened_items,
        "severity_changes": severity_changes,
        "new_attack_paths": sorted(curr_paths - base_paths)[:25],
        "removed_attack_paths": sorted(base_paths - curr_paths)[:25],
        "privilege_drift_summary": privilege_drift or {},
    }


def load_report_json(path: Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8-sig", errors="replace"))
