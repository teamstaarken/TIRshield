from __future__ import annotations

"""
TIRad v1.0.0 Nmap XML Importer (-oX).

Defends against XXE/entity-expansion attacks by rejecting DOCTYPE/ENTITY
declarations prior to parsing. Produces canonical assets + TIRNET-IMP-NMAP
finding feeding directly into tirad.db and TIRAD-M19.
"""

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.schema import Confidence, EvidenceState, Finding, FindingStatus, Severity
from tirad.core.scope import ScopeEngine
from tirad.core.vault import redact_obj
from tirad.importers.parsers import safe_ip_str, safe_parse_xml_no_xxe, safe_port_int, safe_read_text
from tirad.modules.network.discovery import classify_asset


def import_nmap_xml(
    xml_path: Path,
    *,
    scope: Optional[ScopeEngine] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Finding]]:
    """Parse an Nmap -oX XML file into (assets, snmp_or_service_hints, findings) via E34."""
    p = Path(xml_path)
    raw = safe_read_text(p)
    root = safe_parse_xml_no_xxe(raw, source_name=p.name)
    assets: List[Dict[str, Any]] = []
    snmp_records: List[Dict[str, Any]] = []
    blocked_count = 0

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") not in (None, "up"):
            continue

        ip = ""
        for addr_el in host_el.findall("address"):
            if addr_el.get("addrtype") in ("ipv4", "ipv6"):
                ip = safe_ip_str(addr_el.get("addr") or "")
                if addr_el.get("addrtype") == "ipv4" and ip:
                    break
        hostname = ip
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None and hn_el.get("name"):
                hostname = str(hn_el.get("name")).strip()

        is_blocked = False
        if scope is not None:
            ip_dec = scope.evaluate(ip, caller="tirad.import.nmap") if ip else None
            hn_dec = scope.evaluate(hostname, caller="tirad.import.nmap") if hostname else None
            hn_denied = bool(hn_dec and not hn_dec.allowed and "exclusion" in hn_dec.reason)
            if (ip_dec is not None and not ip_dec.allowed) or hn_denied:
                is_blocked = True
                blocked_count += 1

        services: List[Dict[str, Any]] = []
        open_ports: List[int] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                st_el = port_el.find("state")
                if st_el is not None and st_el.get("state") != "open":
                    continue
                port_num = safe_port_int(port_el.get("portid"))
                if port_num == 0:
                    continue
                proto = str(port_el.get("protocol") or "tcp").lower()
                svc_el = port_el.find("service")
                svc_name = str(svc_el.get("name") or f"{proto}/{port_num}") if svc_el is not None else f"{proto}/{port_num}"
                banner_parts = []
                if svc_el is not None:
                    for attr in ("product", "version", "extrainfo"):
                        val = svc_el.get(attr)
                        if val:
                            banner_parts.append(str(val))
                banner = " ".join(banner_parts)[:160]
                services.append({"port": port_num, "protocol": proto, "service": svc_name, "banner": banner})
                if proto == "tcp":
                    open_ports.append(port_num)
                if port_num == 161 and proto == "udp":
                    snmp_records.append({
                        "host": ip, "hostname": hostname, "port": 161,
                        "versions_enabled": ["v2c"] if "v2" in banner.lower() else (["v1"] if "v1" in banner.lower() else []),
                        "reachable": not is_blocked,
                        "source": "nmap_xml",
                    })

        os_guess = ""
        os_el = host_el.find("os")
        if os_el is not None:
            match_el = os_el.find("osmatch")
            if match_el is not None and match_el.get("name"):
                os_guess = str(match_el.get("name"))

        inferred_os, role, crit, zone = classify_asset(open_ports, hostname)
        assets.append(redact_obj({
            "ip": ip,
            "hostname": hostname,
            "reachable": not is_blocked,
            "blocked_by_scope": is_blocked,
            "open_ports": sorted(set(open_ports)),
            "services": services,
            "os_guess": os_guess or inferred_os,
            "role": role,
            "criticality": crit,
            "zone": zone,
            "source": "nmap_xml",
            "discovered_utc": datetime.now(timezone.utc).isoformat(),
        }))

    findings = [Finding(
        finding_id="TIRNET-IMP-NMAP",
        module="TIRNET-IMPORT",
        title="Nmap XML Scan Inventory Imported",
        asset=p.name,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        status=FindingStatus.OBSERVATION,
        evidence_state=EvidenceState.OBSERVED,
        summary=f"Imported {len(assets)} host(s) from Nmap XML '{p.name}' ({blocked_count} flagged out-of-scope/excluded).",
        evidence={
            "source_file": p.name,
            "hosts_imported": len(assets),
            "hosts_blocked_by_scope": blocked_count,
            "open_ports_total": sum(len(a["open_ports"]) for a in assets),
            "detection_method": "nmap_xml_import",
        },
        remediation="Review imported inventory against authorized asset baseline.",
    )]
    return assets, snmp_records, findings
