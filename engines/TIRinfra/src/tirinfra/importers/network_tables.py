"""Importers for ARP/MAC/DHCP tables and observed inter-VLAN flow/firewall logs."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from tirinfra.core.enums import ZoneType
from tirinfra.core.models import ObservedFlow


def _to_zone(val: Any) -> ZoneType:
    raw = str(val or "").strip().lower().replace("-", "_").replace(" ", "_")
    try:
        return ZoneType(raw)
    except ValueError:
        return ZoneType.UNKNOWN


def import_arp_table(path: Path) -> list[dict[str, str]]:
    """Import ARP/MAC/DHCP lease records (CSV or JSON) for passive discovery."""
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = data if isinstance(data, list) else data.get("entries", [])
    else:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
    entries: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        norm = {str(k).strip().lower(): str(v or "").strip() for k, v in row.items()}
        ip = norm.get("ip") or norm.get("ip_address") or norm.get("address") or ""
        mac = (norm.get("mac") or norm.get("mac_address") or norm.get("hw_address") or "").upper()
        if not ip:
            continue
        entries.append(
            {
                "ip": ip,
                "mac": mac.replace("-", ":"),
                "vlan": norm.get("vlan", ""),
                "hostname": norm.get("hostname", ""),
                "interface": norm.get("interface", ""),
            }
        )
    return entries


def import_flows(path: Path) -> list[ObservedFlow]:
    """Import observed flow or firewall allow-log records (CSV or JSON) for M11."""
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = data if isinstance(data, list) else data.get("flows", [])
    else:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
    flows: list[ObservedFlow] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        norm = {str(k).strip().lower(): v for k, v in row.items()}
        src_ip = str(norm.get("src_ip") or norm.get("source_ip") or "").strip()
        dst_ip = str(norm.get("dst_ip") or norm.get("dest_ip") or norm.get("destination_ip") or "").strip()
        raw_port = norm.get("dst_port") or norm.get("dest_port") or norm.get("port") or 0
        try:
            dst_port = int(raw_port)
        except (TypeError, ValueError):
            continue
        if not src_ip or not dst_ip or not (1 <= dst_port <= 65535):
            continue
        action = str(norm.get("action") or "allow").strip().lower()
        try:
            pkt = int(norm.get("packet_count") or norm.get("packets") or 1)
        except (TypeError, ValueError):
            pkt = 1
        flows.append(
            ObservedFlow(
                src_ip=src_ip,
                src_vlan=str(norm.get("src_vlan") or "").strip(),
                src_zone=_to_zone(norm.get("src_zone")),
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=str(norm.get("protocol") or "tcp").strip().lower(),
                dst_vlan=str(norm.get("dst_vlan") or "").strip(),
                dst_zone=_to_zone(norm.get("dst_zone")),
                action=action,
                packet_count=max(1, pkt),
                source=path.name,
            )
        )
    return flows
