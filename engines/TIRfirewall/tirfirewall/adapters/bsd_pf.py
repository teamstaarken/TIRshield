"""Shared BSD `pf` XML configuration parser base for pfSense Plus and OPNsense."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from tirfirewall.adapters.base import ConfigSource
from tirfirewall.adapters.helpers import classify_zone_category, make_asset_id, parse_int_safe
from tirfirewall.core.constants import NatPolicyOrder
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
    VpnTunnel,
)


def normalize_pf_xml(
    root: ET.Element,
    source: ConfigSource,
    vendor: str,
    platform: str,
    os_family: str,
) -> NormalizedFirewallConfig:
    hostname = root.findtext("./system/hostname") or vendor.lower()
    fw_ver = root.findtext("./version") or root.findtext("./system/firmware/version")

    interfaces: list[NetworkInterface] = []
    zones: list[SecurityZone] = []
    if_el = root.find("./interfaces")
    if if_el is not None:
        for child in if_el:
            iname = child.tag
            ip = child.findtext("ipaddr")
            subnet = child.findtext("subnet")
            ips = [f"{ip}/{subnet}" if ip and subnet else ip] if ip and ip not in ("dhcp", "none") else []
            desc = child.findtext("descr") or iname
            interfaces.append(NetworkInterface(name=iname, alias=desc, zone=iname, ip_addresses=ips))
            zones.append(SecurityZone(name=iname, category=classify_zone_category(desc, iname), interfaces=[iname]))

    addr_objs: dict[str, AddressObject] = {}
    for al in root.findall("./aliases/alias"):
        aname = al.findtext("name", "")
        vals = (al.findtext("address") or "").split()
        if aname:
            addr_objs[aname] = AddressObject(name=aname, obj_type=al.findtext("type", "host"), values=vals)

    rules: list[FirewallRule] = []
    for idx, r in enumerate(root.findall("./filter/rule"), start=1):
        act = (r.findtext("type") or "pass").lower()
        action = "allow" if act == "pass" else "deny"
        iface = r.findtext("interface") or "any"
        src_el = r.find("source")
        dst_el = r.find("destination")
        src_val = "any"
        if src_el is not None:
            src_val = src_el.findtext("network") or src_el.findtext("address") or ("any" if src_el.find("any") is not None else "unknown")
        dst_val = "any"
        if dst_el is not None:
            dst_val = dst_el.findtext("network") or dst_el.findtext("address") or ("any" if dst_el.find("any") is not None else "unknown")
        proto = (r.findtext("protocol") or "any").lower()
        dport = dst_el.findtext("port") if dst_el is not None else None
        svc = f"{proto}/{dport}" if dport else proto
        rules.append(
            FirewallRule(
                rule_id=r.findtext("tracker") or str(idx),
                name=r.findtext("descr") or f"pf-rule-{idx}",
                order=idx,
                source_zones=[iface],
                destination_zones=["any"],
                source_addresses=[src_val],
                destination_addresses=[dst_val],
                services=[svc],
                action=action,
                enabled=r.find("disabled") is None,
                logging_enabled=r.find("log") is not None,
                ip_version="ipv6" if (r.findtext("ipprotocol") or "inet") == "inet6" else "ipv4",
                comment=r.findtext("descr"),
                raw_snippet=f"PF rule {idx}: iface={iface} src={src_val} dst={dst_val} svc={svc} action={action}",
            )
        )

    nat_rules: list[NatRule] = []
    for idx, nr in enumerate(root.findall("./nat/rule"), start=1):
        nat_rules.append(
            NatRule(
                rule_id=f"PF-NAT-{idx}",
                name=nr.findtext("descr") or f"nat-{idx}",
                nat_type="dnat",
                order=idx,
                translated_destination=[nr.findtext("target", "")] if nr.findtext("target") else [],
                translated_service=[nr.findtext("local-port", "")] if nr.findtext("local-port") else [],
            )
        )

    accounts: list[AdminAccount] = []
    for u in root.findall("./system/user"):
        uname = u.findtext("name", "unknown")
        privs = [p.text for p in u.findall("priv") if p.text]
        accounts.append(
            AdminAccount(
                username=uname,
                role=",".join(privs) if privs else "user",
                is_super_admin="page-all" in privs or uname.lower() in ("admin", "root"),
                is_default_account=uname.lower() in ("admin", "root"),
            )
        )

    web_proto = (root.findtext("./system/webgui/protocol") or "https").lower()
    insecure: list[str] = ["http"] if web_proto == "http" else []
    ssh_on = root.find("./system/ssh/enable") is not None
    idle_to = parse_int_safe(root.findtext("./system/webgui/session_timeout"))
    syslog_rem = root.findtext("./syslog/remoteserver")
    ntp_srvs = (root.findtext("./system/timeservers") or "").split()
    carp_on = bool(root.findall("./hasync/pfsyncenabled")) or bool(root.findtext("./hasync/synchronizetoip"))

    vpn_tunnels: list[VpnTunnel] = []
    for p1 in root.findall("./ipsec/phase1"):
        vpn_tunnels.append(
            VpnTunnel(
                name=p1.findtext("descr") or p1.findtext("ikeid") or "ipsec-p1",
                ike_version=(p1.findtext("iketype") or "ikev1").lower(),
                auth_method="psk" if "psk" in (p1.findtext("authentication_method") or "").lower() else "certificate",
                phase1_encryption=[e.text for e in p1.findall(".//encryption-algorithm/name") if e.text],
                phase1_integrity=[e.text for e in p1.findall(".//hash-algorithm") if e.text],
                phase1_dh_groups=[e.text for e in p1.findall(".//dhgroup") if e.text],
                remote_peer=p1.findtext("remote-gateway"),
            )
        )

    return NormalizedFirewallConfig(
        asset=AssetInfo(
            asset_id=make_asset_id(vendor, hostname, source.raw_sha256, source.asset_id),
            vendor=vendor,
            platform=platform,
            hostname=hostname,
            firmware_version=fw_ver,
            os_family=os_family,
            nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
            environment=source.environment,
            criticality=source.criticality,
        ),
        interfaces=interfaces,
        zones=zones,
        address_objects=addr_objs,
        rules=rules,
        nat_rules=nat_rules,
        admin=AdminSecurityConfig(
            accounts=accounts,
            insecure_services_enabled=insecure,
            https_enabled=web_proto == "https",
            ssh_enabled=ssh_on,
            idle_timeout_minutes=idle_to,
            secret_indicators=source.secret_indicators,
        ),
        vpn_tunnels=vpn_tunnels,
        logging=LoggingConfig(
            log_forwarding_enabled=bool(syslog_rem),
            siem_destinations=[syslog_rem] if syslog_rem else [],
            siem_delivery_verified=None,
            ntp_configured=bool(ntp_srvs),
            ntp_servers=ntp_srvs,
        ),
        ha_backup=HaBackupConfig(
            ha_enabled=carp_on,
            ha_mode="carp" if carp_on else "standalone",
        ),
    )
