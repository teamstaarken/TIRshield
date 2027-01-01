"""M52 — Vendor-specific Policy Change Designer (ADVISORY ONLY — never auto-deploys!)."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

from tirfirewall.security.audit import AuditLogger


def design_change_for_request(
    conn: sqlite3.Connection,
    audit: AuditLogger,
    request_id: str,
    vendor: str = "fortinet",
    rule_id: str = "PROPOSED-1",
    designer: str = "analyst",
) -> dict[str, Any]:
    """Generate staged vendor-specific CLI change & rollback plan from an APPROVED M51 request."""
    row = conn.execute("SELECT * FROM access_requests WHERE request_id = ?", (request_id,)).fetchone()
    if not row:
        raise KeyError(f"Access request '{request_id}' not found.")
    if row["status"] not in ("APPROVED", "DESIGNED"):
        raise ValueError(f"Access request '{request_id}' must be APPROVED before designing change (status={row['status']}).")

    src = f"{row['src_ip']}/32" if "/" not in row["src_ip"] else row["src_ip"]
    dst = f"{row['dst_ip']}/32" if "/" not in row["dst_ip"] else row["dst_ip"]
    proto = str(row["protocol"]).upper()
    port = int(row["port"])
    sz = row["src_zone"] or "<SRC_ZONE>"
    dz = row["dst_zone"] or "<DST_ZONE>"
    just = str(row["justification"]).replace('"', "'")[:80]
    v = vendor.strip().lower()

    if "fortinet" in v:
        apply_cli = (
            f'config firewall policy\n'
            f'  edit {rule_id}\n'
            f'    set name "{request_id}"\n'
            f'    set srcintf "{sz}"\n'
            f'    set dstintf "{dz}"\n'
            f'    set srcaddr "{src}"\n'
            f'    set dstaddr "{dst}"\n'
            f'    set service "{proto}_{port}"\n'
            f'    set action accept\n'
            f'    set logtraffic all\n'
            f'    set comments "{request_id} {just}"\n'
            f'  next\nend'
        )
        rollback_cli = f"config firewall policy\n  delete {rule_id}\nend"
    elif "palo" in v:
        apply_cli = (
            f'set rulebase security rules "{request_id}" from "{sz}" to "{dz}" '
            f'source "{src}" destination "{dst}" service "{proto}-{port}" action allow log-end yes '
            f'description "{request_id} {just}"'
        )
        rollback_cli = f'delete rulebase security rules "{request_id}"'
    elif "cisco" in v:
        apply_cli = f"access-list {sz}_in extended permit {proto.lower()} host {row['src_ip']} host {row['dst_ip']} eq {port} log"
        rollback_cli = f"no {apply_cli}"
    elif "juniper" in v:
        apply_cli = (
            f"set security policies from-zone {sz} to-zone {dz} policy {request_id} match source-address {src}\n"
            f"set security policies from-zone {sz} to-zone {dz} policy {request_id} match destination-address {dst}\n"
            f"set security policies from-zone {sz} to-zone {dz} policy {request_id} match application {proto.lower()}-{port}\n"
            f"set security policies from-zone {sz} to-zone {dz} policy {request_id} then permit\n"
            f"set security policies from-zone {sz} to-zone {dz} policy {request_id} then log session-init session-close"
        )
        rollback_cli = f"delete security policies from-zone {sz} to-zone {dz} policy {request_id}"
    else:
        apply_cli = f"# Allow {src} ({sz}) -> {dst} ({dz}) {proto}/{port} WITH LOGGING; ref={request_id}"
        rollback_cli = f"# Remove rule for {request_id} or restore verified encrypted backup"

    design = {
        "request_id": request_id,
        "vendor": vendor,
        "apply_cli": apply_cli,
        "rollback_cli": rollback_cli,
        "security_guards": ["Least-privilege /32 host scope", "Explicit logging enabled", "Ticket reference embedded"],
        "disclaimer": "ADVISORY DESIGN ONLY — NEVER auto-deployed. Peer-review and apply through client change management.",
    }
    conn.execute(
        "UPDATE access_requests SET status = 'DESIGNED', design_json = ?, updated_at = ? WHERE request_id = ?",
        (json.dumps(design), datetime.now(UTC).isoformat(), request_id),
    )
    conn.commit()
    audit.log(action="change_designer.generated", actor=designer, target=request_id, details={"vendor": vendor})
    return design
