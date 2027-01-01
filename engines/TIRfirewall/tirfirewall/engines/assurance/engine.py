"""M55 — Repeatable Continuous Security Assurance pack (CI / cron / MSSP friendly)."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from typing import Any

from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.rulebase.engine import analyze_rulebase
from tirfirewall.engines.segmentation.unified import build_unified_segmentation_matrix
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.security.audit import AuditLogger


def run_continuous_assurance(
    conn: sqlite3.Connection,
    audit: AuditLogger,
    policy_repo: UnifiedPolicyRepository,
    intel: IntelligenceStore,
    engagement_id: str,
) -> dict[str, Any]:
    """Execute invariant assurance policy checks across latest M36 state & persist run history."""
    norms = policy_repo.list_latest_normalized_for_engagement(engagement_id)
    if not norms:
        raise ValueError(f"No policy revisions found in M36 repository for engagement '{engagement_id}'.")

    any_any_cnt = 0
    inet_mgmt_cnt = 0
    expired_cnt = 0
    for n in norms:
        for f in analyze_rulebase(n)[0]:
            if f.check_id == "RB-001":
                any_any_cnt += 1
            elif f.check_id == "RB-002":
                inet_mgmt_cnt += 1
            elif f.check_id == "RB-011":
                expired_cnt += 1

    events = policy_repo.list_change_events(engagement_id=engagement_id)
    degrading_events = sum(int(e["degrading_count"]) for e in events)
    uni_mat = build_unified_segmentation_matrix(norms)
    intel_stats = intel.stats()

    checks = [
        {"id": "CSA-01", "title": "Zero unrestricted any-to-any rules (RB-001)", "passed": any_any_cnt == 0, "violations": any_any_cnt},
        {"id": "CSA-02", "title": "Zero internet-to-management exposures (RB-002)", "passed": inet_mgmt_cnt == 0, "violations": inet_mgmt_cnt},
        {"id": "CSA-03", "title": "Zero active expired rules (RB-011)", "passed": expired_cnt == 0, "violations": expired_cnt},
        {"id": "CSA-04", "title": "Zero disallowed unified cross-tier flows (M50)", "passed": uni_mat["policy_violations_count"] == 0, "violations": uni_mat["policy_violations_count"]},
        {"id": "CSA-05", "title": "Zero degrading change events recorded (M38)", "passed": degrading_events == 0, "violations": degrading_events},
        {"id": "CSA-06", "title": "CVE intelligence fresh (<=30 days)", "passed": not intel_stats.get("stale", True), "violations": 1 if intel_stats.get("stale") else 0},
    ]
    failed = sum(1 for c in checks if not c["passed"])
    passed = len(checks) - failed
    score = round((passed / len(checks)) * 100.0, 1)
    status = "PASS" if failed == 0 else "FAIL"
    run_id = f"ASR-{uuid.uuid4().hex[:8].upper()}"
    ts = datetime.now(UTC).isoformat()

    report = {
        "run_id": run_id,
        "engagement_id": engagement_id,
        "overall_status": status,
        "score_percent": score,
        "passed_checks": passed,
        "failed_checks": failed,
        "executed_at": ts,
        "checks": checks,
    }
    conn.execute(
        """
        INSERT INTO assurance_runs (run_id, engagement_id, overall_status, score_percent, failed_checks, report_json, executed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (run_id, engagement_id, status, score, failed, json.dumps(report), ts),
    )
    conn.commit()
    audit.log(action="assurance.executed", actor="system", target=run_id, engagement_id=engagement_id, details={"status": status, "score": score})
    return report
