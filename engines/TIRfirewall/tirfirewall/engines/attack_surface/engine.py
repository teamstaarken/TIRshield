"""Attack Surface Engine (M28): summarizes externally exposed services, VIPs, mgmt & VPN surfaces."""

from __future__ import annotations

from typing import Any

from tirfirewall.core.constants import MANAGEMENT_PORTS, RISKY_DATABASE_PORTS, ZoneCategory
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.engine import _zone_categories
from tirfirewall.engines.rulebase.resolver import expand_services, matching_ports


def compute_attack_surface(norm: NormalizedFirewallConfig) -> dict[str, Any]:
    """Enumerate external attack surface from normalized config (non-intrusive)."""
    exposed_rules: list[dict[str, Any]] = []
    exposed_mgmt_ifaces: list[dict[str, Any]] = []
    exposed_vips: list[dict[str, Any]] = []
    vpn_portals: list[str] = []
    db_exposed = False
    mgmt_exposed = False

    for iface in norm.interfaces:
        cats = _zone_categories([iface.zone or iface.name, iface.role or ""], norm)
        mgmt_svcs = sorted(set(a.lower() for a in iface.allowed_access) & {"https", "ssh", "http", "telnet", "snmp", "fgfm"})
        if ZoneCategory.UNTRUST in cats and mgmt_svcs:
            mgmt_exposed = True
            exposed_mgmt_ifaces.append({"interface": iface.name, "services": mgmt_svcs, "ips": iface.ip_addresses})

    for r in norm.rules:
        if not r.enabled or r.action != "allow":
            continue
        if ZoneCategory.UNTRUST in _zone_categories(r.source_zones, norm):
            svc_exp = expand_services(r.services, norm.service_objects)
            m_hits = matching_ports(svc_exp, MANAGEMENT_PORTS)
            d_hits = matching_ports(svc_exp, RISKY_DATABASE_PORTS)
            if m_hits:
                mgmt_exposed = True
            if d_hits:
                db_exposed = True
            exposed_rules.append({
                "rule_id": r.rule_id,
                "name": r.name,
                "dst_zones": r.destination_zones,
                "services": r.services,
                "mgmt_ports": m_hits,
                "db_ports": d_hits,
            })

    for nr in norm.nat_rules:
        if nr.enabled and nr.nat_type.lower() in ("dnat", "vip", "static"):
            exposed_vips.append({
                "rule_id": nr.rule_id,
                "name": nr.name,
                "external": nr.original_destination,
                "internal": nr.translated_destination,
                "ports": nr.original_service,
            })

    for v in norm.vpn_tunnels:
        if v.enabled and v.vpn_type in ("ssl_vpn", "ipsec_ra", "ipsec_s2s"):
            vpn_portals.append(f"{v.name} ({v.vpn_type})")

    exposure_score = min(
        100.0,
        (35.0 if mgmt_exposed else 0.0)
        + (35.0 if db_exposed else 0.0)
        + min(20.0, len(exposed_rules) * 4.0)
        + min(10.0, len(exposed_vips) * 3.0),
    )
    return {
        "external_exposure_score": round(exposure_score, 1),
        "management_exposed": mgmt_exposed,
        "database_exposed": db_exposed,
        "exposed_inbound_rules_count": len(exposed_rules),
        "exposed_inbound_rules": exposed_rules[:25],
        "exposed_management_interfaces": exposed_mgmt_ifaces,
        "exposed_nat_vips": exposed_vips[:25],
        "vpn_endpoints": vpn_portals,
    }
