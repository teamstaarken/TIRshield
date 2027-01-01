"""Juniper SRX / vSRX (Junos OS) `set` CLI configuration adapter."""

from __future__ import annotations

import re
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
    NetworkInterface,
    NormalizedFirewallConfig,
    SecurityZone,
    VpnTunnel,
)


class JuniperSRXAdapter(FirewallAdapter):
    """Parser for Juniper SRX / vSRX Junos `set` CLI configuration exports."""

    adapter_id = "juniper_srx"
    vendor_name = "Juniper Networks"
    platform_name = "SRX / vSRX"
    capabilities = AdapterCapabilities(
        vendor="Juniper Networks",
        platform="Juniper SRX / vSRX (Junos OS)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["set", "cli", "conf"],
        config_upload=True,
        api_collection="planned",
        ssh_collection="read_only_connector",
        netconf_collection="read_only_connector",
        hit_counters=False,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=True,
        is_virtual=True,
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if re.search(r"(?m)^set\s+security\s+policies\s+from-zone\s+", text):
            score += 0.75
        if re.search(r"(?m)^set\s+security\s+zones\s+security-zone\s+", text):
            score += 0.3
        if re.search(r"(?m)^set\s+system\s+host-name\s+", text):
            score += 0.25
        if re.search(r"(?m)^set\s+version\s+\d+\.\d+R", text):
            score += 0.35
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        return {"lines": source.redacted_text.splitlines(), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        lines: list[str] = parsed["lines"]
        hostname = "juniper-srx"
        fw_ver: str | None = None
        zones: dict[str, SecurityZone] = {}
        interfaces: list[NetworkInterface] = []
        addr_objs: dict[str, AddressObject] = {}
        rules_map: dict[tuple[str, str, str], FirewallRule] = {}
        accounts: list[AdminAccount] = []
        insecure: set[str] = set()
        syslog_dests: list[str] = []
        ntp_srvs: list[str] = []
        ike_props: dict[str, VpnTunnel] = {}
        ha_enabled = False
        idle_to: int | None = None

        for idx, raw in enumerate(lines, start=1):
            s = raw.strip()
            if not s.startswith("set "):
                continue
            if (m := re.match(r"set version (\S+)", s)):
                fw_ver = m.group(1).strip('"')
            elif (m := re.match(r"set system host-name (\S+)", s)):
                hostname = m.group(1).strip('"')
            elif (m := re.match(r"set system services telnet", s)):
                insecure.add("telnet")
            elif (m := re.match(r"set system services web-management http\b", s)):
                insecure.add("http")
            elif (m := re.match(r"set system syslog host (\S+)", s)):
                syslog_dests.append(m.group(1))
            elif (m := re.match(r"set system ntp server (\S+)", s)):
                ntp_srvs.append(m.group(1))
            elif (m := re.match(r"set system login user (\S+) class (\S+)", s)):
                accounts.append(
                    AdminAccount(
                        username=m.group(1),
                        role=m.group(2),
                        is_super_admin="super-user" in m.group(2).lower(),
                        is_default_account=m.group(1).lower() in ("root", "admin"),
                        source_line=idx,
                    )
                )
            elif (m := re.match(r"set system login idle-timeout (\d+)", s)):
                idle_to = int(m.group(1))
            elif (m := re.match(r"set security zones security-zone (\S+) interfaces (\S+)", s)):
                zn, iname = m.group(1), m.group(2)
                z = zones.setdefault(zn, SecurityZone(name=zn, category=classify_zone_category(zn)))
                if iname not in z.interfaces:
                    z.interfaces.append(iname)
                interfaces.append(NetworkInterface(name=iname, zone=zn))
            elif (m := re.match(r"set security zones security-zone (\S+) address-book address (\S+) (\S+)", s)):
                addr_objs[m.group(2)] = AddressObject(name=m.group(2), obj_type="subnet", values=[m.group(3)])
            elif (m := re.match(r"set security policies from-zone (\S+) to-zone (\S+) policy (\S+) (\S+) (.+)", s)):
                fz, tz, pname, clause, rest = m.groups()
                key = (fz, tz, pname)
                r = rules_map.setdefault(
                    key,
                    FirewallRule(
                        rule_id=f"{fz}-{tz}-{pname}",
                        name=pname,
                        order=len(rules_map) + 1,
                        source_zones=[fz],
                        destination_zones=[tz],
                        action="deny",
                        source_line=idx,
                    ),
                )
                if clause == "match":
                    toks = rest.split()
                    if len(toks) >= 2:
                        attr, val = toks[0], toks[1].strip('"')
                        if attr == "source-address":
                            r.source_addresses.append(val)
                        elif attr == "destination-address":
                            r.destination_addresses.append(val)
                        elif attr == "application":
                            r.services.append(val)
                elif clause == "then":
                    toks = rest.split()
                    if toks[0] == "permit":
                        r.action = "allow"
                    elif toks[0] in ("deny", "reject"):
                        r.action = "deny"
                    elif toks[0] == "log":
                        r.logging_enabled = True
            elif (m := re.match(r"set security ike proposal (\S+) (\S+) (\S+)", s)):
                pn, k, v = m.groups()
                vt = ike_props.setdefault(pn, VpnTunnel(name=pn, ike_version="ikev1"))
                if k == "encryption-algorithm":
                    vt.phase1_encryption.append(v)
                elif k == "authentication-algorithm":
                    vt.phase1_integrity.append(v)
                elif k == "dh-group":
                    vt.phase1_dh_groups.append(v)
                elif k == "lifetime-seconds":
                    vt.phase1_lifetime_seconds = parse_int_safe(v)
            elif "set chassis cluster" in s:
                ha_enabled = True

        for r in rules_map.values():
            r.raw_snippet = f"SRX {r.source_zones}->{r.destination_zones} '{r.name}' src={r.source_addresses} dst={r.destination_addresses} app={r.services} action={r.action}"

        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("Juniper", hostname, source.raw_sha256, source.asset_id),
                vendor="Juniper Networks",
                platform="SRX / vSRX",
                hostname=hostname,
                firmware_version=fw_ver,
                os_family="Junos",
                nat_policy_order=NatPolicyOrder.PRE_NAT_DEST,
                is_virtual="vsrx" in source.redacted_text[:4000].lower(),
                environment=source.environment,
                criticality=source.criticality,
            ),
            interfaces=interfaces,
            zones=list(zones.values()),
            address_objects=addr_objs,
            rules=list(rules_map.values()),
            admin=AdminSecurityConfig(
                accounts=accounts,
                insecure_services_enabled=sorted(insecure),
                idle_timeout_minutes=idle_to,
                secret_indicators=source.secret_indicators,
            ),
            vpn_tunnels=list(ike_props.values()),
            logging=LoggingConfig(
                log_forwarding_enabled=bool(syslog_dests),
                siem_destinations=sorted(set(syslog_dests)),
                siem_delivery_verified=None,
                ntp_configured=bool(ntp_srvs),
                ntp_servers=sorted(set(ntp_srvs)),
            ),
            ha_backup=HaBackupConfig(ha_enabled=ha_enabled, ha_mode="cluster" if ha_enabled else "standalone"),
        )
