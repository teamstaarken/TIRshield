from __future__ import annotations

"""
TIRad v1.0.0 Masscan Importer (-oJ JSON and -oL list formats).

Safely parses Masscan output (including trailing-comma JSON arrays and NDJSON
lines), classifies discovered hosts into business zones, enforces ScopeEngine
exclusions, and emits TIRNET-IMP-MASSCAN observation evidence.
"""

import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine
from tirad.importers.parsers import safe_ip_str, safe_load_json, safe_port_int, safe_read_text
from tirad.modules.network.discovery import DEFAULT_PORTS, classify_asset


def _parse_masscan_records(raw_text: str) -> List[Dict[str, Any]]:
    txt = raw_text.strip()
    if not txt:
        return []

    if txt.startswith("[") or txt.startswith("{"):
        try:
            parsed = safe_load_json(txt, source_name="masscan", allow_trailing_commas=True)
            if isinstance(parsed, list):
                return [x for x in parsed if isinstance(x, dict)]
            if isinstance(parsed, dict):
                return [parsed]
        except ValueError:
            recs: List[Dict[str, Any]] = []
            for line in txt.splitlines():
                ln = line.strip().rstrip(",")
                if not ln or ln in ("[", "]"):
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        recs.append(obj)
                except ValueError:
                    continue
            return recs

    recs = []
    for line in txt.splitlines():
        ln = line.split("#", 1)[0].strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) >= 4 and parts[0].lower() == "open":
            pnum = safe_port_int(parts[2])
            ip_val = safe_ip_str(parts[3])
            if pnum > 0 and ip_val:
                recs.append({
                    "ip": ip_val,
                    "ports": [{"port": pnum, "proto": parts[1].lower(), "status": "open"}],
                })
    return recs


def import_masscan(
    file_path: Path,
    *,
    scope: Optional[ScopeEngine] = None,
) -> Tuple[List[Dict[str, Any]], List[Finding]]:
    p = Path(file_path)
    raw = safe_read_text(p)
    records = _parse_masscan_records(raw)

    by_ip: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"tcp": set(), "udp": set()})
    for rec in records:
        ip = safe_ip_str(rec.get("ip") or "")
        if not ip:
            continue
        for port_info in rec.get("ports") or []:
            if not isinstance(port_info, dict):
                continue
            status = str(port_info.get("status") or "open").lower()
            if status != "open":
                continue
            proto = str(port_info.get("proto") or "tcp").lower()
            port_num = safe_port_int(port_info.get("port"))
            if port_num > 0:
                by_ip[ip]["udp" if proto == "udp" else "tcp"].add(port_num)

    assets: List[Dict[str, Any]] = []
    blocked_count = 0
    for ip in sorted(by_ip.keys()):
        is_blocked = False
        if scope is not None and not scope.is_allowed(ip, caller="tirad.import.masscan"):
            is_blocked = True
            blocked_count += 1
        tcp_ports = sorted(by_ip[ip]["tcp"])
        udp_ports = sorted(by_ip[ip]["udp"])
        services = [
            {"port": pn, "protocol": "tcp", "service": DEFAULT_PORTS.get(pn, f"tcp/{pn}"), "banner": ""}
            for pn in tcp_ports
        ] + [
            {"port": pn, "protocol": "udp", "service": f"udp/{pn}", "banner": ""}
            for pn in udp_ports
        ]
        os_guess, role, crit, zone = classify_asset(tcp_ports, ip)
        assets.append({
            "ip": ip,
            "hostname": ip,
            "reachable": not is_blocked,
            "blocked_by_scope": is_blocked,
            "open_ports": tcp_ports,
            "services": services,
            "os_guess": os_guess,
            "role": role,
            "criticality": crit,
            "zone": zone,
            "source": "masscan",
            "discovered_utc": datetime.now(timezone.utc).isoformat(),
        })

    findings = [Finding(
        finding_id="TIRNET-IMP-MASSCAN",
        module="TIRNET-IMPORT",
        title="Masscan Port Discovery Results Imported",
        asset=p.name,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        status=FindingStatus.OBSERVATION,
        evidence_state=EvidenceState.OBSERVED,
        summary=f"Imported {len(assets)} host(s) from Masscan output '{p.name}' ({blocked_count} flagged out-of-scope/excluded).",
        evidence={
            "source_file": p.name,
            "hosts_imported": len(assets),
            "hosts_blocked_by_scope": blocked_count,
            "tcp_ports_total": sum(len(a["open_ports"]) for a in assets),
            "detection_method": "masscan_import",
        },
        remediation="Validate discovered open ports against approved firewall/baseline records.",
    )]
    return assets, findings
