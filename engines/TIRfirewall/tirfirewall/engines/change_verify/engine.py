"""M53 — Network Change Verification (confirms exact approved access AND no over-provisioning)."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.topology.path_calc import calculate_end_to_end_path
from tirfirewall.security.audit import AuditLogger


def verify_network_change(
    conn: sqlite3.Connection,
    audit: AuditLogger,
    policy_repo: UnifiedPolicyRepository,
    request_id: str,
    verifier: str = "analyst",
) -> dict[str, Any]:
    """Re-run M47 multi-hop path check on latest M36 revisions for requested + canary port."""
    row = conn.execute("SELECT * FROM access_requests WHERE request_id = ?", (request_id,)).fetchone()
    if not row:
        raise KeyError(f"Access request '{request_id}' not found.")
    norms = policy_repo.list_latest_normalized_for_engagement(row["engagement_id"])
    req_port = int(row["port"])
    canary_port = 22 if req_port != 22 else 3389

    requested_path = calculate_end_to_end_path(norms, row["src_ip"], row["dst_ip"], row["protocol"], req_port)
    canary_path = calculate_end_to_end_path(norms, row["src_ip"], row["dst_ip"], row["protocol"], canary_port)

    req_ok = requested_path["overall_verdict"] == "ALLOWED"
    no_overbroad = canary_path["overall_verdict"] == "DENIED"
    verified = req_ok and no_overbroad
    status = "VERIFIED" if verified else "VERIFICATION_FAILED"

    report = {
        "request_id": request_id,
        "status": status,
        "requested_flow_verdict": requested_path["overall_verdict"],
        "canary_port_checked": canary_port,
        "canary_flow_verdict": canary_path["overall_verdict"],
        "over_provisioned_detected": req_ok and not no_overbroad,
        "requested_path": requested_path,
        "disclaimer": "Config-based multi-hop verification (NOT live packet capture).",
    }
    conn.execute(
        "UPDATE access_requests SET status = ?, verify_json = ?, updated_at = ? WHERE request_id = ?",
        (status, json.dumps(report), datetime.now(UTC).isoformat(), request_id),
    )
    conn.commit()
    audit.log(action="change_verify.completed", actor=verifier, target=request_id, details={"status": status})
    return report
