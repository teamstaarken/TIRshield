"""Traffic log & rule hit-count importer (ManageEngine / NSPM-class, from imported logs).

Enriches `NormalizedFirewallConfig` rules with real hit counts & observation window
days, then re-runs nuanced RB-004 usage analysis (respecting HA caveats!).
"""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.engine import analyze_rulebase
from tirfirewall.security.safe_io import parse_json_safe, read_file_bytes_safe


def import_rule_hits(
    norm: NormalizedFirewallConfig,
    hits_path: Path,
    observation_window_days: float = 90.0,
) -> dict[str, Any]:
    """Import rule hit-counts or summarized traffic-log counts (CSV or JSON).

    Supported formats:
    - CSV with columns: `rule_id` (or `policy_id`/`rule_name`), `hit_count` (or `hits`/`count`)
    - JSON: `{"rule_id": count, ...}` or `[{"rule_id": "...", "hit_count": 123}, ...]`
    """
    raw = read_file_bytes_safe(hits_path).decode("utf-8-sig", errors="replace")
    hit_map: dict[str, int] = {}

    if hits_path.suffix.lower() == ".json":
        data = parse_json_safe(raw)
        if isinstance(data, dict):
            for k, v in data.items():
                hit_map[str(k).strip()] = int(v)
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    rid = str(item.get("rule_id") or item.get("policy_id") or item.get("name") or "").strip()
                    raw_hit = item.get("hit_count", item.get("hits", item.get("count", 0)))
                    if rid:
                        hit_map[rid] = hit_map.get(rid, 0) + int(raw_hit or 0)
    else:
        reader = csv.DictReader(io.StringIO(raw))
        for row in reader:
            rid = str(row.get("rule_id") or row.get("policy_id") or row.get("rule_name") or "").strip()
            raw_cnt = row.get("hit_count") or row.get("hits") or row.get("count") or "0"
            if rid:
                hit_map[rid] = hit_map.get(rid, 0) + int(float(raw_cnt))

    matched = 0
    matched_keys: set[str] = set()
    for rule in norm.rules:
        if rule.rule_id in hit_map:
            rule.hit_count = hit_map[rule.rule_id]
            rule.hit_count_available = True
            rule.observation_window_days = observation_window_days
            matched += 1
            matched_keys.add(rule.rule_id)
        elif rule.name in hit_map:
            rule.hit_count = hit_map[rule.name]
            rule.hit_count_available = True
            rule.observation_window_days = observation_window_days
            matched += 1
            matched_keys.add(rule.name)

    unmatched_log_keys = sorted(set(hit_map) - matched_keys)
    findings, _, usages = analyze_rulebase(norm)
    rb004 = [
        {"rule_id": f.rule_id, "severity": f.severity.value, "title": f.title}
        for f in findings if f.check_id == "RB-004"
    ]
    top_rows = sorted(
        [(r.rule_id, r.name, int(r.hit_count or 0)) for r in norm.rules if r.hit_count_available and (r.hit_count or 0) > 0],
        key=lambda x: -x[2],
    )[:15]
    top_hit = [{"rule_id": rid, "name": rname, "hit_count": cnt} for rid, rname, cnt in top_rows]
    return {
        "source_file": hits_path.name,
        "observation_window_days": observation_window_days,
        "rules_total": len(norm.rules),
        "rules_matched": matched,
        "unmatched_log_entries": unmatched_log_keys[:50],
        "zero_hit_rules_count": sum(1 for u in usages if u.hit_count == 0),
        "confirmed_unused_count": sum(1 for u in usages if u.status == "Confirmed Unused"),
        "potentially_unused_count": sum(1 for u in usages if u.status == "Potentially Unused"),
        "top_hit_rules": top_hit,
        "rb004_findings": rb004,
        "usages": [u.model_dump() for u in usages],
        "disclaimer": "Never delete rules solely from zero hits; confirm DR/annual/failover purpose and HA counter sync.",
    }
