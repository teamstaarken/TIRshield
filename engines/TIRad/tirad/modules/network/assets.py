from __future__ import annotations

"""
TIRad M26 (C4) — Network Asset Relationship Intelligence.

Correlates IPs, hostnames, domains, subnets, VLANs, open services, admin
interfaces, AD computer objects, and business-zone classifications into a
unified resolved entity model.
"""

import ipaddress
from typing import Any, Dict, List, Optional

ADMIN_SERVICE_PORTS = {22, 135, 389, 445, 636, 3389, 5985, 5986, 8443}


def _short_name(name: str) -> str:
    return str(name or "").strip().lower().rstrip("$").split(".", 1)[0]


def _match_vlan(ip_str: str, vlans: List[Dict[str, Any]]) -> Dict[str, Any]:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return {}
    for v in vlans:
        cidr = str(v.get("cidr") or "").strip()
        if not cidr:
            continue
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return {"vlan_id": v.get("vlan_id"), "subnet": cidr, "zone": v.get("zone", "")}
        except ValueError:
            continue
    return {}


def build_asset_relationship_model(
    *,
    assets: List[Dict[str, Any]],
    ad_data: Optional[Dict[str, Any]] = None,
    vlans: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    ad = ad_data or {}
    domain = str(ad.get("domain") or "")
    vlan_list = list(vlans or (ad.get("network_segmentation") or {}).get("vlans") or [])
    comp_by_short: Dict[str, Dict[str, Any]] = {}
    for c in ad.get("computers") or []:
        if isinstance(c, dict):
            sn = _short_name(str(c.get("name") or c.get("sam_account_name") or ""))
            if sn:
                comp_by_short[sn] = c

    entities: List[Dict[str, Any]] = []
    matched_ad_objects = 0
    for a in assets or []:
        if not isinstance(a, dict):
            continue
        ip = str(a.get("ip") or "")
        hn = str(a.get("hostname") or ip)
        sn = _short_name(hn)
        ports = [int(p) for p in (a.get("open_ports") or [])]
        vlan_meta = _match_vlan(ip, vlan_list) if ip else {}
        ad_comp = comp_by_short.get(sn)
        if ad_comp is not None:
            matched_ad_objects += 1

        entities.append({
            "entity_id": f"ASSET:{sn or ip}",
            "ip": ip,
            "hostname": hn,
            "domain": domain,
            "subnet": vlan_meta.get("subnet", ""),
            "vlan_id": vlan_meta.get("vlan_id"),
            "zone": str(a.get("zone") or vlan_meta.get("zone") or "server_zone"),
            "criticality": str(a.get("criticality") or "Medium"),
            "role": str(a.get("role") or ""),
            "open_ports": ports,
            "admin_interfaces": [p for p in ports if p in ADMIN_SERVICE_PORTS],
            "ad_computer_object": str(ad_comp.get("name")) if ad_comp else None,
            "is_dc": bool(ad_comp.get("is_dc")) if ad_comp else (a.get("role") == "Domain Controller"),
        })

    return {
        "schema": "tirad.asset_relationship_model.v1",
        "total_entities": len(entities),
        "ad_objects_correlated": matched_ad_objects,
        "entities": entities,
    }
