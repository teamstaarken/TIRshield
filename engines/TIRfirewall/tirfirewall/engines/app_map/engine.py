"""M49 — Application Connectivity Mapping (joins M41 rule_ownership + M36 normalized_rules)."""

from __future__ import annotations

import json
import sqlite3
from typing import Any


def build_application_connectivity_map(conn: sqlite3.Connection, engagement_id: str | None = None) -> dict[str, Any]:
    sql = """
        SELECT nr.hostname, nr.vendor, nr.asset_id, nr.rule_id, nr.rule_name,
               nr.source_zones_json, nr.destination_zones_json,
               nr.source_addresses_json, nr.destination_addresses_json,
               nr.services_json, nr.action, nr.enabled,
               ro.owner, ro.business_app, ro.department, ro.data_sensitivity
        FROM normalized_rules nr
        LEFT JOIN rule_ownership ro ON ro.asset_id = nr.asset_id AND ro.rule_id = nr.rule_id
        WHERE nr.is_latest = 1 AND nr.enabled = 1
    """
    params: list[Any] = []
    if engagement_id:
        sql += " AND nr.engagement_id = ?"
        params.append(engagement_id)
    rows = conn.execute(sql, tuple(params)).fetchall()

    apps: dict[str, dict[str, Any]] = {}
    unmapped_rules = 0
    for r in rows:
        app = r["business_app"] or "(unmapped)"
        if app == "(unmapped)":
            unmapped_rules += 1
        entry = apps.setdefault(app, {
            "business_app": app,
            "owners": set(),
            "departments": set(),
            "firewalls": set(),
            "flows": [],
        })
        if r["owner"]:
            entry["owners"].add(r["owner"])
        if r["department"]:
            entry["departments"].add(r["department"])
        entry["firewalls"].add(r["hostname"])
        entry["flows"].append({
            "firewall": r["hostname"],
            "rule_id": r["rule_id"],
            "src_zones": json.loads(r["source_zones_json"]),
            "dst_zones": json.loads(r["destination_zones_json"]),
            "services": json.loads(r["services_json"]),
            "action": r["action"],
        })

    out_apps = [
        {
            "business_app": name,
            "owners": sorted(data["owners"]),
            "departments": sorted(data["departments"]),
            "firewalls": sorted(data["firewalls"]),
            "flow_count": len(data["flows"]),
            "flows": data["flows"][:30],
        }
        for name, data in sorted(apps.items())
    ]
    return {
        "total_applications": len([a for a in out_apps if a["business_app"] != "(unmapped)"]),
        "unmapped_active_rules": unmapped_rules,
        "applications": out_apps,
    }
