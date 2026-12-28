"""Privacy-preserving local JSONL audit log for SIIG queries."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from siig.schemas import AdapterStatus


def append_audit_entry(
    audit_path: Path,
    *,
    scan_id: str,
    mode: str,
    input_hash: str,
    target_types: list[str],
    tool_statuses: list[AdapterStatus],
    total_findings: int,
    positive_findings: int,
    duration_ms: float,
    offline_mode: bool = False,
) -> dict[str, Any]:
    """Append one audit event to `logs/siig_audit.jsonl` (stores input SHA-256, never raw PII)."""
    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scan_id": scan_id,
        "mode": mode,
        "input_hash": input_hash,
        "target_types": target_types,
        "offline_mode": offline_mode,
        "tools_executed": [s.name for s in tool_statuses],
        "tool_statuses": {s.name: s.status for s in tool_statuses},
        "total_findings": total_findings,
        "positive_findings": positive_findings,
        "duration_ms": round(duration_ms, 2),
    }
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    return entry
