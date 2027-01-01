"""Cisco ASA / Secure Firewall (FTD) CLI configuration adapter."""

from __future__ import annotations

import re
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import (
    cidr_from_ip_mask,
    classify_zone_category,
    make_asset_id,
    parse_int_safe,
)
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
    RouteEntry,
    SecurityZone,
    ServiceObject,
    VpnTunnel,
)


def _asa_net_token(tok: str) -> str:
    """Convert ASA 'any'/'any4'/'host x'/'x mask' patterns."""
    t = tok.strip()
    low = t.lower()
    if low in ("any", "any4", "any6"):
        return "0.0.0.0/0" if low != "any6" else "::/0"
    m_host = re.match(r"host\s+(\S+)", t, re.I)
    if m_host:
        return m_host.group(1)
    m_net = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", t)
    if m_net:
        return cidr_from_ip_mask(m_net.group(1), m_net.group(2))
    return t


class CiscoASAAdapter(FirewallAdapter):
    """Deep CLI parser for Cisco ASA / Secure Firewall (ASA compatibility mode)."""

    adapter_id = "cisco_asa"
    vendor_name = "Cisco"
    platform_name = "ASA / Secure Firewall (FTD)"
    capabilities = AdapterCapabilities(
        vendor="Cisco",
        platform="Cisco ASA / Firepower / Secure Firewall Virtual",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["cli", "cfg", "txt"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="read_only_connector",
        hit_counters=True,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.MAPPED_VS_REAL,
        vpn_assessment=True,
        ha_backup_assessment=True,
        is_virtual=True,
        known_limitations=[
            "Cisco FMC JSON/API exports use separate policy schemas; this parser covers ASA/FTD CLI running-config exports.",
            "ASA 8.3+ ACLs evaluate real internal IPs after DNAT; verify `mapped_vs_real` NAT ordering carefully.",
        ],
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if re.search(r"(?m)^ASA Version\s+", text):
            score += 0.75
        if re.search(r"(?m)^nameif\s+", text) or re.search(r"(?m)^\s+nameif\s+", text):
            score += 0.3
        if re.search(r"(?m)^access-list\s+\S+\s+extended\s+", text):
            score += 0.3
        if re.search(r"(?m)^object-group\s+(?:network|service)\s+", text):
            score += 0.2
        if re.search(r"(?m)^failover\s+lan\s+", text):
            score += 0.15
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        lines = source.redacted_text.splitlines()
        supported_heads = (
            "ASA", "hostname", "interface", "object", "object-group", "access-list",
            "access-group", "nat", "route", "username", "telnet", "ssh", "http",
            "snmp-server", "logging", "ntp", "failover", "webvpn", "crypto", "enable", "aaa",
        )
        discovered: set[str] = set()
        parsed_s: set[str] = set()
        unsupported_s: set[str] = set()
        for raw in lines:
            s = raw.strip()
            if not s or s.startswith(("!", ":")) or raw.startswith((" ", "\t")):
                continue
            head = s.split()[0]
            discovered.add(head)
            if head in supported_heads:
                parsed_s.add(head)
            elif head not in ("end", "no", "mtu", "same-security-traffic", "domain-name", "dns", "dhcpd"):
                unsupported_s.add(head)
        return {
            "lines": lines, "_warnings": [], "_unparsed_sections": sorted(unsupported_s),
            "_discovered_sections": sorted(discovered), "_parsed_sections": sorted(parsed_s),
            "_unsupported_sections": sorted(unsupported_s), "_partial_sections": [], "_failed_sections": [],
            "_duplicate_objects": [],
        }

    def normalize_configuration(
        self,
        parsed: dict[str, Any],
        source: ConfigSource,
    ) -> NormalizedFirewallConfig:
        lines: list[str] = parsed["lines"]
        hostname = "cisco-asa"
        fw_ver: str | None = None
        model: str | None = None
        interfaces: list[NetworkInterface] = []
        zones: dict[str, SecurityZone] = {}
        addr_objs: dict[str, AddressObject] = {}
        svc_objs: dict[str, ServiceObject] = {}
        acls: dict[str, list[FirewallRule]] = {}
        acl_bindings: dict[str, str] = {}
        nat_rules: list[NatRule] = []
        routes: list[RouteEntry] = []
        accounts: list[AdminAccount] = []
        insecure_svcs: set[str] = set()
        ssh_hosts: list[str] = []
        http_hosts: list[str] = []
        snmp_vers: set[str] = set()
        idle_to: int | None = None
        ssh_ver: str | None = None
        log_dests: list[str] = []
        log_trans: list[str] = []
        logging_on: bool | None = None
        ntp_srvs: list[str] = []
        ha_enabled = False
        ha_key = False
        ha_iface: list[str] = []
        ike_policies: list[VpnTunnel] = []
        cur_iface: NetworkInterface | None = None
        cur_obj_net: str | None = None
        cur_og_net: str | None = None
        cur_og_svc: str | None = None
        cur_ike_ver: str | None = None
        cur_ike_enc: list[str] = []
        cur_ike_hash: list[str] = []
        cur_ike_dh: list[str] = []
        cur_ike_lt: int | None = None
        features: set[str] = set()

        def _flush_ike() -> None:
            nonlocal cur_ike_ver, cur_ike_enc, cur_ike_hash, cur_ike_dh, cur_ike_lt
            if cur_ike_ver:
                ike_policies.append(
                    VpnTunnel(
                        name=f"{cur_ike_ver}-policy-{len(ike_policies)+1}",
                        vpn_type="ipsec_s2s",
                        ike_version=cur_ike_ver,
                        phase1_encryption=list(cur_ike_enc),
                        phase1_integrity=list(cur_ike_hash),
                        phase1_dh_groups=list(cur_ike_dh),
                        phase1_lifetime_seconds=cur_ike_lt,
                    )
                )
            cur_ike_ver = None
            cur_ike_enc, cur_ike_hash, cur_ike_dh, cur_ike_lt = [], [], [], None

        for idx, raw in enumerate(lines, start=1):
            s = raw.strip()
            indented = raw.startswith((" ", "\t"))
            if not s or s.startswith("!"):
                if not indented:
                    _flush_ike()
                    cur_iface = None
                    cur_obj_net = None
                    cur_og_net = None
                    cur_og_svc = None
                continue

            if not indented:
                _flush_ike()
                cur_iface = None
                cur_obj_net = None
                cur_og_net = None
                cur_og_svc = None

            m = re.match(r"ASA Version\s+(\S+)", s)
            if m:
                fw_ver = m.group(1)
                continue
            m = re.match(r"hostname\s+(\S+)", s)
            if m:
                hostname = m.group(1)
                continue
            m = re.match(r":\s*Hardware:\s*(.+)", s)
            if m:
                model = m.group(1).strip()
                continue

            # Interface block
            m = re.match(r"interface\s+(\S+)", s)
            if m and not indented:
                cur_iface = NetworkInterface(name=m.group(1))
                interfaces.append(cur_iface)
                continue
            if cur_iface and indented:
                if s.startswith("nameif "):
                    zname = s.split()[1]
                    cur_iface.zone = zname
                    cur_iface.alias = zname
                    zones.setdefault(zname, SecurityZone(name=zname, category=classify_zone_category(zname), interfaces=[cur_iface.name]))
                elif s.startswith("security-level "):
                    cur_iface.security_level = parse_int_safe(s)
                elif s.startswith("ip address "):
                    parts = s.split()
                    if len(parts) >= 4:
                        cur_iface.ip_addresses.append(cidr_from_ip_mask(parts[2], parts[3]))
                elif s.startswith("vlan "):
                    cur_iface.vlan_id = parse_int_safe(s)
                elif s == "shutdown":
                    cur_iface.status = "down"
                continue

            # Object network
            m = re.match(r"object network\s+(\S+)", s)
            if m and not indented:
                cur_obj_net = m.group(1)
                addr_objs[cur_obj_net] = AddressObject(name=cur_obj_net, obj_type="ip")
                continue
            if cur_obj_net and indented:
                ao = addr_objs[cur_obj_net]
                if s.startswith("host "):
                    ao.values.append(s.split()[1])
                elif s.startswith("subnet "):
                    parts = s.split()
                    if len(parts) >= 3:
                        ao.values.append(cidr_from_ip_mask(parts[1], parts[2]))
                elif s.startswith("range "):
                    parts = s.split()
                    if len(parts) >= 3:
                        ao.obj_type = "range"
                        ao.values.append(f"{parts[1]}-{parts[2]}")
                elif s.startswith("fqdn "):
                    ao.obj_type = "fqdn"
                    ao.values.append(s.split()[-1])
                elif s.startswith("nat "):
                    nat_rules.append(
                        NatRule(
                            rule_id=f"OBJNAT-{len(nat_rules)+1}",
                            name=cur_obj_net,
                            nat_type="static" if "static" in s else "snat",
                            order=len(nat_rules) + 1,
                            original_source=[cur_obj_net],
                            translated_destination=[s.split()[-1]] if "static" in s else [],
                            raw_snippet=s,
                            source_line=idx,
                        )
                    )
                continue

            # Object-group network
            m = re.match(r"object-group network\s+(\S+)", s)
            if m and not indented:
                cur_og_net = m.group(1)
                addr_objs[cur_og_net] = AddressObject(name=cur_og_net, obj_type="group")
                continue
            if cur_og_net and indented:
                ao = addr_objs[cur_og_net]
                if s.startswith("network-object object "):
                    ao.members.append(s.split()[-1])
                elif s.startswith("group-object "):
                    ao.members.append(s.split()[-1])
                elif s.startswith("network-object host "):
                    ao.values.append(s.split()[-1])
                elif s.startswith("network-object "):
                    parts = s.split()
                    if len(parts) >= 3:
                        ao.values.append(cidr_from_ip_mask(parts[1], parts[2]))
                continue

            # Object-group service
            m = re.match(r"object-group service\s+(\S+)(?:\s+(\S+))?", s)
            if m and not indented:
                cur_og_svc = m.group(1)
                svc_objs[cur_og_svc] = ServiceObject(name=cur_og_svc, obj_type="group", protocol=m.group(2) or "tcp")
                continue
            if cur_og_svc and indented:
                so = svc_objs[cur_og_svc]
                if s.startswith("port-object eq "):
                    so.dst_ports.append(s.split()[-1])
                elif s.startswith("port-object range "):
                    parts = s.split()
                    if len(parts) >= 4:
                        so.dst_ports.append(f"{parts[2]}-{parts[3]}")
                elif s.startswith("service-object "):
                    so.members.append(s)
                continue

            # Access-list extended
            m = re.match(
                r"access-list\s+(\S+)\s+extended\s+(permit|deny)\s+(\S+)\s+"
                r"(any4?|any6?|host\s+\S+|object(?:-group)?\s+\S+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)\s+"
                r"(any4?|any6?|host\s+\S+|object(?:-group)?\s+\S+|\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+)(.*)$",
                s,
                re.I,
            )
            if m:
                acl_name, act, proto, src_tok, dst_tok, rest = m.groups()
                action = "allow" if act.lower() == "permit" else "deny"
                src_clean = re.sub(r"^object(?:-group)?\s+", "", src_tok, flags=re.I)
                dst_clean = re.sub(r"^object(?:-group)?\s+", "", dst_tok, flags=re.I)
                svc_val = proto.lower()
                mp = re.search(r"\beq\s+(\S+)", rest, re.I)
                mr = re.search(r"\brange\s+(\S+)\s+(\S+)", rest, re.I)
                if mp:
                    svc_val = f"{proto.lower()}/{mp.group(1)}"
                elif mr:
                    svc_val = f"{proto.lower()}/{mr.group(1)}-{mr.group(2)}"
                has_log = bool(re.search(r"\blog\b", rest, re.I))
                disabled = "inactive" in rest.lower()
                mh = re.search(r"\(hitcnt=(\d+)\)", rest, re.I)
                hc = int(mh.group(1)) if mh else None
                rule_list = acls.setdefault(acl_name, [])
                rule_list.append(
                    FirewallRule(
                        rule_id=f"{acl_name}-{len(rule_list)+1}",
                        name=f"{acl_name}#{len(rule_list)+1}",
                        policy_table=acl_name,
                        order=len(rule_list) + 1,
                        ip_version="ipv6" if "6" in src_tok or "6" in dst_tok else "ipv4",
                        source_addresses=[_asa_net_token(src_clean)],
                        destination_addresses=[_asa_net_token(dst_clean)],
                        services=[svc_val],
                        action=action,
                        enabled=not disabled,
                        logging_enabled=has_log,
                        hit_count=hc,
                        hit_count_available=hc is not None,
                        source_line=idx,
                        raw_snippet=s,
                    )
                )
                continue

            # access-group binding
            m = re.match(r"access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)", s, re.I)
            if m:
                acl_name, direction, iface_name = m.groups()
                acl_bindings[acl_name] = iface_name
                for rule in acls.get(acl_name, []):
                    if direction.lower() == "in":
                        rule.source_zones = [iface_name]
                        rule.destination_zones = ["any"]
                    else:
                        rule.source_zones = ["any"]
                        rule.destination_zones = [iface_name]
                continue

            # Twice NAT
            if s.startswith("nat ("):
                nat_rules.append(
                    NatRule(
                        rule_id=f"NAT-{len(nat_rules)+1}",
                        name=f"twice-nat-{len(nat_rules)+1}",
                        nat_type="twice",
                        order=len(nat_rules) + 1,
                        raw_snippet=s,
                        source_line=idx,
                    )
                )
                continue

            # Route
            m = re.match(r"route\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s)
            if m:
                routes.append(
                    RouteEntry(
                        interface=m.group(1),
                        zone=m.group(1),
                        destination=cidr_from_ip_mask(m.group(2), m.group(3)),
                        gateway=m.group(4),
                    )
                )
                continue

            # Admin
            m = re.match(r"username\s+(\S+)\s+.*?(?:privilege\s+(\d+))?", s)
            if m and s.startswith("username "):
                uname = m.group(1)
                m_priv = re.search(r"privilege\s+(\d+)", s)
                priv = parse_int_safe(m_priv.group(1)) if m_priv else 15
                accounts.append(
                    AdminAccount(
                        username=uname,
                        role=f"privilege-{priv}",
                        is_super_admin=(priv or 0) >= 15,
                        is_default_account=uname.lower() in ("admin", "cisco", "pix", "enable"),
                        source_line=idx,
                    )
                )
                continue
            if s.startswith("telnet "):
                insecure_svcs.add("telnet")
            if s.startswith("ssh version "):
                ssh_ver = s.split()[-1]
            m = re.match(r"ssh\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", s)
            if m:
                ssh_hosts.append(cidr_from_ip_mask(m.group(1), m.group(2)))
            m = re.match(r"http\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", s)
            if m:
                http_hosts.append(cidr_from_ip_mask(m.group(1), m.group(2)))
            if s.startswith("ssh timeout "):
                idle_to = parse_int_safe(s)
            if s.startswith("snmp-server community "):
                snmp_vers.add("v2c")
                insecure_svcs.add("snmpv2c")
            if s.startswith("snmp-server group ") and "priv" in s.lower():
                snmp_vers.add("v3-authpriv")
            if s.startswith("logging enable"):
                logging_on = True
            m = re.match(r"logging host\s+\S+\s+(\S+)(?:\s+6/(\d+))?", s)
            if m:
                log_dests.append(m.group(1))
                log_trans.append("tcp" if m.group(2) else ("tls" if "secure" in s.lower() else "udp"))
            if s.startswith("ntp server "):
                ntp_srvs.append(s.split()[2])
            if s.startswith("failover") and "no failover" not in s:
                ha_enabled = True
                if "key " in s:
                    ha_key = True
                if "lan interface" in s:
                    ha_iface.append(s.split()[-1])
            if s.startswith("webvpn"):
                features.add("anyconnect-sslvpn")

            # IKE policies
            m = re.match(r"crypto (ikev1|ikev2) policy\s+\d+", s)
            if m:
                cur_ike_ver = m.group(1).lower()
                continue
            if cur_ike_ver and indented:
                if s.startswith("encryption "):
                    cur_ike_enc.append(s.split()[1])
                elif s.startswith("hash ") or s.startswith("integrity "):
                    cur_ike_hash.append(s.split()[1])
                elif s.startswith("group "):
                    cur_ike_dh.append(s.split()[1])
                elif s.startswith("lifetime "):
                    cur_ike_lt = parse_int_safe(s)

        _flush_ike()

        # Flatten rules
        rules = [r for rlist in acls.values() for r in rlist]
        for r in rules:
            if not r.source_zones and r.policy_table in acl_bindings:
                r.source_zones = [acl_bindings[r.policy_table]]
        # Attach SSH/HTTP permitted hosts to accounts if none set
        for acc in accounts:
            if not acc.trusted_hosts:
                acc.trusted_hosts = sorted(set(ssh_hosts or http_hosts))

        is_vm = bool(model and "ASAv" in model)
        mgmt_ip = next((i.ip_addresses[0].split("/")[0] for i in interfaces if i.zone and "mgmt" in i.zone.lower() and i.ip_addresses), None)
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("Cisco", hostname, source.raw_sha256, source.asset_id),
                vendor="Cisco",
                platform="ASAv / Secure Firewall Virtual" if is_vm else "ASA / Secure Firewall",
                model=model or "ASA",
                hostname=hostname,
                management_ip=mgmt_ip,
                firmware_version=fw_ver,
                os_family="ASA",
                nat_policy_order=NatPolicyOrder.MAPPED_VS_REAL,
                is_virtual=is_vm,
                environment=source.environment,
                criticality=source.criticality,
                cpe=f"cpe:2.3:o:cisco:adaptive_security_appliance_software:{fw_ver}:*:*:*:*:*:*:*" if fw_ver else None,
            ),
            interfaces=interfaces,
            zones=list(zones.values()),
            address_objects=addr_objs,
            service_objects=svc_objs,
            rules=rules,
            nat_rules=nat_rules,
            routes=routes,
            admin=AdminSecurityConfig(
                accounts=accounts,
                insecure_services_enabled=sorted(insecure_svcs),
                ssh_enabled=bool(ssh_hosts) or ssh_ver is not None,
                ssh_version=ssh_ver,
                idle_timeout_minutes=idle_to,
                snmp_enabled=bool(snmp_vers),
                snmp_versions=sorted(snmp_vers),
                secret_indicators=source.secret_indicators,
            ),
            vpn_tunnels=ike_policies,
            logging=LoggingConfig(
                traffic_logging_enabled=logging_on,
                log_forwarding_enabled=bool(log_dests),
                siem_destinations=log_dests,
                siem_transport=log_trans,
                siem_delivery_verified=None,
                ntp_configured=bool(ntp_srvs),
                ntp_servers=ntp_srvs,
            ),
            ha_backup=HaBackupConfig(
                ha_enabled=ha_enabled,
                ha_mode="active_passive" if ha_enabled else "standalone",
                heartbeat_interfaces=ha_iface,
                ha_encrypted=ha_key if ha_enabled else None,
            ),
            features_enabled=sorted(features),
        )
