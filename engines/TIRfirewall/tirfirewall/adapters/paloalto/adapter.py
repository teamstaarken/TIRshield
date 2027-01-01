"""Palo Alto Networks PA-Series / VM-Series / CN-Series adapter (XML & `set` CLI)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import classify_zone_category, make_asset_id, parse_int_safe
from tirfirewall.core.constants import (
    AdapterSupportTier,
    AssessmentProfile,
    NatPolicyOrder,
)
from tirfirewall.core.models import (
    AddressObject,
    AdminAccount,
    AdminSecurityConfig,
    AssetInfo,
    FirewallRule,
    HaBackupConfig,
    LoggingConfig,
    NatRule,
    NetworkInterface,
    NormalizedFirewallConfig,
    SecurityZone,
    ServiceObject,
    VpnTunnel,
)
from tirfirewall.security.safe_io import parse_xml_safe


def _members(elem: ET.Element | None) -> list[str]:
    if elem is None:
        return []
    out = [m.text.strip() for m in elem.findall("./member") if m.text and m.text.strip()]
    if not out and elem.text and elem.text.strip():
        out.append(elem.text.strip())
    return out


class PaloAltoAdapter(FirewallAdapter):
    """Deep XML (`defusedxml`) and `set` CLI parser for PAN-OS firewalls."""

    adapter_id = "paloalto_panos"
    vendor_name = "Palo Alto Networks"
    platform_name = "PA-Series / VM-Series / CN-Series"
    capabilities = AdapterCapabilities(
        vendor="Palo Alto Networks",
        platform="PA-Series / VM-Series / CN-Series (PAN-OS 9.x–11.x)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["xml", "cli", "set"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="read_only_connector",
        hit_counters=True,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=True,
        is_virtual=True,
        known_limitations=[
            "Pre-NAT destination address and post-NAT destination zone semantics require Panorama/routing context for complex SNAT/DNAT chains.",
            "Hit counts require PAN-OS operational API export (`show rule-hit-count`).",
        ],
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if "<config" in text and ("<devices>" in text or "<mgt-config>" in text or "<rulebase>" in text):
            score += 0.65
        if "phash" in text or "deviceconfig" in text or "global-protect" in text:
            score += 0.25
        if re.search(r"(?m)^set\s+rulebase\s+security\s+rules\s+", text):
            score += 0.7
        if re.search(r"(?m)^set\s+deviceconfig\s+system\s+", text):
            score += 0.25
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        text = source.redacted_text.lstrip()
        if text.startswith("<"):
            root = parse_xml_safe(text)
            supported_tags = {
                "mgt-config", "deviceconfig", "network", "vsys", "address", "address-group",
                "service", "service-group", "rulebase", "zone", "interface", "ike",
                "global-protect", "log-settings", "high-availability",
            }
            discovered: list[str] = []
            parsed_s: list[str] = []
            unsupported_s: list[str] = []
            for path in (".//devices/entry/*", ".//vsys/entry/*"):
                for el in root.findall(path):
                    if el.tag not in discovered:
                        discovered.append(el.tag)
                        (parsed_s if el.tag in supported_tags else unsupported_s).append(el.tag)
            seen_a: dict[str, str] = {}
            dups: list[str] = []
            for a in root.findall(".//address/entry"):
                nm = a.attrib.get("name", "")
                if nm.lower() in seen_a and seen_a[nm.lower()] != nm:
                    dups.append(f"address:{seen_a[nm.lower()]}/{nm}")
                seen_a[nm.lower()] = nm
            return {
                "mode": "xml", "root": root, "_warnings": [], "_unparsed_sections": unsupported_s,
                "_discovered_sections": discovered, "_parsed_sections": parsed_s,
                "_unsupported_sections": unsupported_s, "_partial_sections": [], "_failed_sections": [],
                "_duplicate_objects": dups,
            }
        return {"mode": "set", "lines": source.redacted_text.splitlines(), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(
        self,
        parsed: dict[str, Any],
        source: ConfigSource,
    ) -> NormalizedFirewallConfig:
        if parsed["mode"] == "xml":
            return self._norm_xml(parsed["root"], source)
        return self._norm_set(parsed["lines"], source)

    def _norm_xml(self, root: ET.Element, source: ConfigSource) -> NormalizedFirewallConfig:
        ver = root.attrib.get("version") or root.attrib.get("detail-version")
        sys_elem = root.find(".//deviceconfig/system")
        hostname = sys_elem.findtext("hostname", "paloalto-fw").strip() if sys_elem is not None else "paloalto-fw"
        mgmt_ip = sys_elem.findtext("ip-address") if sys_elem is not None else None
        model = root.attrib.get("model") or "PA/VM-Series"
        is_vm = "VM" in model.upper()

        asset = AssetInfo(
            asset_id=make_asset_id("PaloAlto", hostname, source.raw_sha256, source.asset_id),
            vendor="Palo Alto Networks",
            platform="VM-Series" if is_vm else "PA-Series",
            model=model,
            hostname=hostname,
            management_ip=mgmt_ip.strip() if mgmt_ip else None,
            firmware_version=ver,
            os_family="PAN-OS",
            nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
            is_virtual=is_vm,
            environment=source.environment,
            criticality=source.criticality,
            cpe=f"cpe:2.3:o:paloaltonetworks:pan-os:{ver}:*:*:*:*:*:*:*" if ver else None,
        )

        zones: list[SecurityZone] = []
        iface_to_zone: dict[str, str] = {}
        for z in root.findall(".//vsys/entry/zone/entry"):
            zname = z.attrib.get("name", "unknown")
            l3 = _members(z.find("./network/layer3"))
            for i in l3:
                iface_to_zone[i] = zname
            zones.append(SecurityZone(name=zname, category=classify_zone_category(zname), interfaces=l3))

        interfaces: list[NetworkInterface] = []
        ipv6_enabled = False
        for iel in root.findall(".//network/interface/ethernet/entry"):
            iname = iel.attrib.get("name", "unknown")
            ips = [e.attrib["name"] for e in iel.findall("./layer3/ip/entry") if "name" in e.attrib]
            if iel.find("./layer3/ipv6/enabled") is not None:
                ipv6_enabled = True
            interfaces.append(
                NetworkInterface(
                    name=iname,
                    zone=iface_to_zone.get(iname),
                    ip_addresses=ips,
                    description=iel.findtext("comment"),
                )
            )
            for unit in iel.findall("./layer3/units/entry"):
                uname = unit.attrib.get("name", iname)
                uips = [e.attrib["name"] for e in unit.findall("./ip/entry") if "name" in e.attrib]
                interfaces.append(
                    NetworkInterface(
                        name=uname,
                        zone=iface_to_zone.get(uname),
                        parent_interface=iname,
                        vlan_id=parse_int_safe(unit.findtext("tag")),
                        ip_addresses=uips,
                    )
                )

        # Addresses & groups
        addr_objs: dict[str, AddressObject] = {}
        for a in root.findall(".//address/entry"):
            aname = a.attrib.get("name", "")
            ip_net = a.findtext("ip-netmask")
            fqdn = a.findtext("fqdn")
            ip_range = a.findtext("ip-range")
            if ip_net:
                addr_objs[aname] = AddressObject(name=aname, obj_type="subnet", values=[ip_net.strip()])
            elif fqdn:
                addr_objs[aname] = AddressObject(name=aname, obj_type="fqdn", values=[fqdn.strip()])
            elif ip_range:
                addr_objs[aname] = AddressObject(name=aname, obj_type="range", values=[ip_range.strip()])
        for ag in root.findall(".//address-group/entry"):
            gname = ag.attrib.get("name", "")
            addr_objs[gname] = AddressObject(
                name=gname, obj_type="group", members=_members(ag.find("./static"))
            )

        # Services & groups
        svc_objs: dict[str, ServiceObject] = {}
        for s in root.findall(".//service/entry"):
            sname = s.attrib.get("name", "")
            tcp_p = s.findtext("./protocol/tcp/port")
            udp_p = s.findtext("./protocol/udp/port")
            ports = [p.strip() for p in (tcp_p or udp_p or "").split(",") if p.strip()]
            proto = "tcp" if tcp_p else ("udp" if udp_p else "unknown")
            svc_objs[sname] = ServiceObject(name=sname, protocol=proto, dst_ports=ports)
        for sg in root.findall(".//service-group/entry"):
            gname = sg.attrib.get("name", "")
            svc_objs[gname] = ServiceObject(name=gname, obj_type="group", members=_members(sg.find("./members")))

        # Rules
        rules: list[FirewallRule] = []
        for idx, rel in enumerate(root.findall(".//rulebase/security/rules/entry"), start=1):
            rname = rel.attrib.get("name", f"rule-{idx}")
            action_raw = (rel.findtext("action") or "allow").strip().lower()
            action = "allow" if action_raw == "allow" else ("deny" if action_raw in ("deny", "drop", "reset-both", "reset-client", "reset-server") else action_raw)
            disabled = (rel.findtext("disabled") or "no").strip().lower() == "yes"
            log_end = rel.findtext("log-end")
            log_start = rel.findtext("log-start")
            log_set = rel.findtext("log-setting")
            logging_on = None
            if log_end is not None or log_start is not None:
                logging_on = (log_end or "no").lower() == "yes" or (log_start or "no").lower() == "yes"
            profiles: dict[str, str] = {}
            prof_node = rel.find("./profile-setting/profiles")
            if prof_node is not None:
                for child in prof_node:
                    ms = _members(child)
                    if ms:
                        profiles[child.tag] = ms[0]
            grp = rel.findtext("./profile-setting/group/member")
            if grp:
                profiles["group"] = grp.strip()
            rules.append(
                FirewallRule(
                    rule_id=rname,
                    name=rname,
                    policy_table="security_rules",
                    order=idx,
                    source_zones=_members(rel.find("from")),
                    destination_zones=_members(rel.find("to")),
                    source_addresses=_members(rel.find("source")),
                    destination_addresses=_members(rel.find("destination")),
                    source_negated=(rel.findtext("negate-source") or "no").lower() == "yes",
                    destination_negated=(rel.findtext("negate-destination") or "no").lower() == "yes",
                    services=_members(rel.find("service")),
                    applications=_members(rel.find("application")),
                    action=action,
                    enabled=not disabled,
                    logging_enabled=logging_on,
                    log_setting=log_set,
                    log_at_session_start=(log_start or "").lower() == "yes" if log_start is not None else None,
                    schedule=rel.findtext("schedule"),
                    comment=rel.findtext("description"),
                    security_profiles=profiles,
                    raw_snippet=f"PAN rule '{rname}': from={_members(rel.find('from'))} to={_members(rel.find('to'))} src={_members(rel.find('source'))} dst={_members(rel.find('destination'))} app={_members(rel.find('application'))} svc={_members(rel.find('service'))} action={action}",
                )
            )

        # NAT Rules
        nat_rules: list[NatRule] = []
        for idx, nel in enumerate(root.findall(".//rulebase/nat/rules/entry"), start=1):
            nname = nel.attrib.get("name", f"nat-{idx}")
            dnat = nel.find("./destination-translation")
            snat = nel.find("./source-translation")
            ntype = "dnat" if dnat is not None else ("snat" if snat is not None else "unknown")
            t_dst = [dnat.findtext("translated-address", "")] if dnat is not None else []
            t_src = _members(snat.find("./dynamic-ip-and-port/translated-address")) if snat is not None else []
            nat_rules.append(
                NatRule(
                    rule_id=nname,
                    name=nname,
                    nat_type=ntype,
                    order=idx,
                    enabled=(nel.findtext("disabled") or "no").lower() != "yes",
                    source_zones=_members(nel.find("from")),
                    destination_zones=_members(nel.find("to")),
                    original_source=_members(nel.find("source")),
                    original_destination=_members(nel.find("destination")),
                    original_service=[nel.findtext("service", "any")],
                    translated_source=t_src,
                    translated_destination=[t for t in t_dst if t],
                )
            )

        # Admin
        accounts: list[AdminAccount] = []
        for uel in root.findall(".//mgt-config/users/entry"):
            uname = uel.attrib.get("name", "unknown")
            is_super = uel.find("./permissions/role-based/superuser") is not None
            auth_p = uel.findtext("authentication-profile")
            accounts.append(
                AdminAccount(
                    username=uname,
                    role="superuser" if is_super else "role-based",
                    is_super_admin=is_super,
                    auth_type="central" if auth_p else "local",
                    is_default_account=uname.lower() == "admin",
                )
            )
        insecure_svcs: list[str] = []
        svc_cfg = sys_elem.find("service") if sys_elem is not None else None
        if svc_cfg is not None:
            if (svc_cfg.findtext("disable-http") or "no").lower() != "yes":
                insecure_svcs.append("http")
            if (svc_cfg.findtext("disable-telnet") or "no").lower() != "yes":
                insecure_svcs.append("telnet")
        permitted = [e.attrib["name"] for e in (sys_elem.findall("./permitted-ip/entry") if sys_elem is not None else []) if "name" in e.attrib]
        idle_to = parse_int_safe(root.findtext(".//deviceconfig/setting/management/idle-timeout"))
        pwd_el = root.find(".//mgt-config/password-complexity")
        pwd_enabled = (pwd_el.findtext("enabled") or "no").lower() == "yes" if pwd_el is not None else None
        pwd_min_len = parse_int_safe(pwd_el.findtext("minimum-length")) if pwd_el is not None else None

        admin_cfg = AdminSecurityConfig(
            accounts=accounts,
            management_interfaces=["mgmt"] if mgmt_ip else [],
            insecure_services_enabled=insecure_svcs,
            https_enabled=True,
            ssh_enabled=True,
            idle_timeout_minutes=idle_to,
            password_policy_enabled=pwd_enabled,
            password_min_length=pwd_min_len,
            password_complexity=pwd_enabled,
            login_banner_configured=bool(sys_elem is not None and sys_elem.findtext("login-banner")),
            secret_indicators=source.secret_indicators,
            snmp_trusted_hosts=permitted,
        )
        # Apply permitted-ip list as admin trusted hosts when present
        if permitted:
            for acc in admin_cfg.accounts:
                if not acc.trusted_hosts:
                    acc.trusted_hosts = list(permitted)

        # VPN
        vpn_tunnels: list[VpnTunnel] = []
        for gw in root.findall(".//network/ike/gateway/entry"):
            gname = gw.attrib.get("name", "ike-gw")
            ver_raw = (gw.findtext("./protocol/version") or "ikev1").lower()
            mode_raw = (gw.findtext("./protocol/ikev1/exchange-mode") or "main").lower()
            vpn_tunnels.append(
                VpnTunnel(
                    name=gname,
                    vpn_type="ipsec_s2s",
                    ike_version=ver_raw,
                    ike_mode=mode_raw,
                    auth_method="psk" if gw.find("./authentication/pre-shared-key") is not None else "certificate",
                    remote_peer=gw.findtext("./peer-address/ip"),
                )
            )
        features = ["global-protect"] if root.find(".//global-protect") is not None else []

        # Logging & NTP
        syslog_servers = [e.findtext("server", "") for e in root.findall(".//log-settings/syslog/entry/server/entry")]
        syslog_trans = [e.findtext("transport", "UDP").lower() for e in root.findall(".//log-settings/syslog/entry/server/entry")]
        ntp_el = sys_elem.find("ntp-servers") if sys_elem is not None else None
        ntp_srvs: list[str] = []
        if ntp_el is not None:
            for key in ("primary-ntp-server", "secondary-ntp-server"):
                srv = ntp_el.findtext(f"{key}/ntp-server-address")
                if srv:
                    ntp_srvs.append(srv.strip())
        log_cfg = LoggingConfig(
            traffic_logging_enabled=any(r.logging_enabled for r in rules) if rules else None,
            log_forwarding_enabled=bool(syslog_servers),
            siem_destinations=[s for s in syslog_servers if s],
            siem_transport=syslog_trans,
            siem_delivery_verified=None,
            ntp_configured=bool(ntp_srvs) if sys_elem is not None else None,
            ntp_servers=ntp_srvs,
            timezone=sys_elem.findtext("timezone") if sys_elem is not None else None,
        )

        # HA
        ha_el = root.find(".//deviceconfig/high-availability")
        ha_enabled = (ha_el.findtext("enabled") or "no").lower() == "yes" if ha_el is not None else None
        ha_cfg = HaBackupConfig(
            ha_enabled=ha_enabled,
            ha_mode="active_passive" if ha_enabled and ha_el is not None and ha_el.find(".//active-passive") is not None else (
                "active_active" if ha_enabled and ha_el is not None and ha_el.find(".//active-active") is not None else None
            ),
            ha_encrypted=ha_el.find(".//encryption") is not None if ha_enabled and ha_el is not None else None,
            session_sync_enabled=(ha_el.findtext(".//state-synchronization/enabled") or "no").lower() == "yes" if ha_enabled and ha_el is not None else None,
        )

        return NormalizedFirewallConfig(
            asset=asset,
            interfaces=interfaces,
            zones=zones,
            address_objects=addr_objs,
            service_objects=svc_objs,
            rules=rules,
            nat_rules=nat_rules,
            admin=admin_cfg,
            vpn_tunnels=vpn_tunnels,
            logging=log_cfg,
            ha_backup=ha_cfg,
            features_enabled=features,
            ipv6_enabled_on_interfaces=ipv6_enabled,
        )

    def _norm_set(self, lines: list[str], source: ConfigSource) -> NormalizedFirewallConfig:
        hostname = "paloalto-fw"
        rules_map: dict[str, FirewallRule] = {}
        zones_map: dict[str, SecurityZone] = {}
        insecure: set[str] = set()
        syslog_dests: list[str] = []
        for idx, line in enumerate(lines, start=1):
            s = line.strip()
            if not s.startswith("set "):
                continue
            m_host = re.match(r"set deviceconfig system hostname (\S+)", s)
            if m_host:
                hostname = m_host.group(1).strip('"')
            if re.search(r"disable-http no", s):
                insecure.add("http")
            if re.search(r"disable-telnet no", s):
                insecure.add("telnet")
            m_sys = re.search(r"log-settings syslog \S+ server \S+ server (\S+)", s)
            if m_sys:
                syslog_dests.append(m_sys.group(1))
            m_r = re.match(r"set rulebase security rules (\S+) (\S+) (.+)", s)
            if m_r:
                rname, attr, val = m_r.group(1).strip('"'), m_r.group(2), m_r.group(3).strip()
                rule = rules_map.setdefault(
                    rname,
                    FirewallRule(rule_id=rname, name=rname, order=len(rules_map) + 1, source_line=idx),
                )
                vals = [v.strip('"') for v in val.strip("[ ]").split()]
                if attr == "from":
                    rule.source_zones.extend(vals)
                    for z in vals:
                        zones_map.setdefault(z, SecurityZone(name=z, category=classify_zone_category(z)))
                elif attr == "to":
                    rule.destination_zones.extend(vals)
                    for z in vals:
                        zones_map.setdefault(z, SecurityZone(name=z, category=classify_zone_category(z)))
                elif attr == "source":
                    rule.source_addresses.extend(vals)
                elif attr == "destination":
                    rule.destination_addresses.extend(vals)
                elif attr == "service":
                    rule.services.extend(vals)
                elif attr == "application":
                    rule.applications.extend(vals)
                elif attr == "action":
                    rule.action = "allow" if val.lower() == "allow" else "deny"
                elif attr == "log-end":
                    rule.logging_enabled = val.lower() == "yes"
                elif attr == "disabled":
                    rule.enabled = val.lower() != "yes"
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("PaloAlto", hostname, source.raw_sha256, source.asset_id),
                vendor="Palo Alto Networks",
                platform="PA-Series / VM-Series",
                hostname=hostname,
                os_family="PAN-OS",
                nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
                environment=source.environment,
                criticality=source.criticality,
            ),
            zones=list(zones_map.values()),
            rules=list(rules_map.values()),
            admin=AdminSecurityConfig(insecure_services_enabled=sorted(insecure), secret_indicators=source.secret_indicators),
            logging=LoggingConfig(
                log_forwarding_enabled=bool(syslog_dests),
                siem_destinations=syslog_dests,
                siem_delivery_verified=None,
            ),
        )
