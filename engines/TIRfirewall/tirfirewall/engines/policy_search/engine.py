"""M40 — Enterprise-wide Advanced Policy Search (lightweight PQL over M36 normalized_rules).

Supported query tokens (space-separated AND semantics):
- `vendor:fortinet`   `hostname:fw-hq`   `zone:dmz`
- `src:10.0.0.5`      `dst:192.168.1.10` (CIDR-aware containment!)
- `service:443` / `port:22`   `action:allow|deny`
- `logging:false`     `enabled:true`
- `owner:webteam`     `app:ssh`
- `unowned`           `uncertified`
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from typing import Any

from tirfirewall.core.constants import ANY_TOKENS


def _ip_matches_list(target_ip: str, addr_list: list[str]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(target_ip)
    except ValueError:
        return any(target_ip.lower() in a.lower() for a in addr_list)
    for tok in addr_list:
        low = tok.strip().lower()
        if low in ANY_TOKENS:
            return True
        try:
            net = ipaddress.ip_network(tok.strip(), strict=False)
            if net.version == ip_obj.version and ip_obj in net:
                return True
        except ValueError:
            if target_ip.lower() in low:
                return True
    return False


def search_policies(
    conn: sqlite3.Connection,
    query: str,
    engagement_id: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Execute structured enterprise-wide policy search across all latest M36 rules."""
    tokens = [t.strip() for t in query.split() if t.strip()]
    filters: dict[str, str] = {}
    flags: set[str] = set()
    for t in tokens:
        if ":" in t:
            k, v = t.split(":", 1)
            filters[k.lower()] = v.strip()
        else:
            flags.add(t.lower())

    sql = """
        SELECT nr.engagement_id, nr.asset_id, nr.hostname, nr.vendor, nr.rule_id, nr.rule_name,
               nr.rule_order, nr.source_zones_json, nr.destination_zones_json,
               nr.source_addresses_json, nr.destination_addresses_json,
               nr.services_json, nr.applications_json, nr.action, nr.enabled,
               nr.logging_enabled, nr.hit_count, nr.comment,
               ro.owner, ro.business_app, ro.department,
               (SELECT status FROM recertification_records rr
                WHERE rr.asset_id = nr.asset_id AND rr.rule_id = nr.rule_id
                ORDER BY rr.created_at DESC LIMIT 1) AS recert_status
        FROM normalized_rules nr
        LEFT JOIN rule_ownership ro ON ro.asset_id = nr.asset_id AND ro.rule_id = nr.rule_id
        WHERE nr.is_latest = 1
    """
    params: list[Any] = []
    if engagement_id:
        sql += " AND nr.engagement_id = ?"
        params.append(engagement_id)
    sql += " ORDER BY nr.hostname ASC, nr.rule_order ASC"
    rows = conn.execute(sql, tuple(params)).fetchall()

    results: list[dict[str, Any]] = []
    for r in rows:
        src_z = json.loads(r["source_zones_json"])
        dst_z = json.loads(r["destination_zones_json"])
        src_a = json.loads(r["source_addresses_json"])
        dst_a = json.loads(r["destination_addresses_json"])
        svcs = json.loads(r["services_json"])
        apps = json.loads(r["applications_json"])

        if "vendor" in filters and filters["vendor"].lower() not in r["vendor"].lower():
            continue
        if "hostname" in filters and filters["hostname"].lower() not in r["hostname"].lower():
            continue
        if "action" in filters and filters["action"].lower() != r["action"].lower():
            continue
        if "zone" in filters and not any(filters["zone"].lower() in z.lower() for z in (*src_z, *dst_z)):
            continue
        if "src" in filters and not _ip_matches_list(filters["src"], src_a):
            continue
        if "dst" in filters and not _ip_matches_list(filters["dst"], dst_a):
            continue
        if "service" in filters or "port" in filters:
            want = (filters.get("service") or filters.get("port") or "").lower()
            if not any(want in s.lower() or s.lower() in ANY_TOKENS for s in svcs):
                continue
        if "app" in filters and not any(filters["app"].lower() in a.lower() for a in apps):
            continue
        if "owner" in filters and filters["owner"].lower() not in str(r["owner"] or "").lower():
            continue
        if "logging" in filters:
            want_log = filters["logging"].lower() in ("true", "1", "yes", "on")
            if bool(r["logging_enabled"]) != want_log:
                continue
        if "enabled" in filters:
            want_en = filters["enabled"].lower() in ("true", "1", "yes", "on")
            if bool(r["enabled"]) != want_en:
                continue
        if "unowned" in flags and r["owner"]:
            continue
        if "uncertified" in flags and r["recert_status"] == "CERTIFIED":
            continue

        results.append({
            "hostname": r["hostname"],
            "vendor": r["vendor"],
            "asset_id": r["asset_id"],
            "rule_id": r["rule_id"],
            "name": r["rule_name"],
            "order": r["rule_order"],
            "src_zones": src_z,
            "dst_zones": dst_z,
            "src_addrs": src_a,
            "dst_addrs": dst_a,
            "services": svcs,
            "applications": apps,
            "action": r["action"],
            "enabled": bool(r["enabled"]),
            "logging": None if r["logging_enabled"] is None else bool(r["logging_enabled"]),
            "hit_count": r["hit_count"],
            "owner": r["owner"],
            "business_app": r["business_app"],
            "recert_status": r["recert_status"] or "UNCERTIFIED",
        })
        if len(results) >= limit:
            break
    return results
