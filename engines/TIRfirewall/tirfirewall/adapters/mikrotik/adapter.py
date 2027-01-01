"""MikroTik RouterOS `.rsc` export configuration adapter."""

from __future__ import annotations

import re
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import classify_zone_category, make_asset_id
from tirfirewall.core.constants import AdapterSupportTier, AssessmentProfile, NatPolicyOrder
from tirfirewall.core.models import (
    AddressObject,
    AdminAccount,
    AdminSecurityConfig,
    AssetInfo,
    FirewallRule,
    LoggingConfig,
    NatRule,
    NetworkInterface,
    NormalizedFirewallConfig,
    SecurityZone,
)


def _parse_kv(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in re.finditer(r'([\w-]+)=(?:"([^"]*)"|(\S+))', line):
        out[m.group(1)] = m.group(2) if m.group(2) is not None else (m.group(3) or "")
    return out


class MikroTikAdapter(FirewallAdapter):
    adapter_id = "mikrotik_routeros"
    vendor_name = "MikroTik"
    platform_name = "RouterOS"
    capabilities = AdapterCapabilities(
        vendor="MikroTik",
        platform="MikroTik RouterOS v6/v7 (.rsc export)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["rsc", "cli", "txt"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="read_only_connector",
        hit_counters=False,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=False,
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if "RouterOS" in text:
            score += 0.55
        if "/ip firewall filter" in text:
            score += 0.4
        if "/system identity" in text or "/ip service" in text:
            score += 0.25
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        return {"lines": source.redacted_text.splitlines(), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        lines: list[str] = parsed["lines"]
        hostname = "mikrotik-router"
        fw_ver: str | None = None
        section = ""
        interfaces: list[NetworkInterface] = []
        zones: dict[str, SecurityZone] = {}
        addr_objs: dict[str, AddressObject] = {}
        rules: list[FirewallRule] = []
        nat_rules: list[NatRule] = []
        accounts: list[AdminAccount] = []
        insecure: set[str] = set()
        syslog_dests: list[str] = []
        ntp_srvs: list[str] = []

        for idx, raw in enumerate(lines, start=1):
            s = raw.strip()
            if not s:
                continue
            if s.startswith("#"):
                m = re.search(r"RouterOS\s+(\d+\.\d+(?:\.\d+)?)", s)
                if m:
                    fw_ver = m.group(1)
                continue
            if s.startswith("/"):
                section = s.lower()
                continue
            kv = _parse_kv(s)
            if section.startswith("/system identity") and "name" in kv:
                hostname = kv["name"]
            elif section.startswith("/ip firewall address-list") and "list" in kv and "address" in kv:
                obj = addr_objs.setdefault(kv["list"], AddressObject(name=kv["list"], obj_type="group"))
                obj.values.append(kv["address"])
            elif section.startswith("/ip firewall filter") and s.startswith("add "):
                act_raw = kv.get("action", "accept").lower()
                action = "allow" if act_raw in ("accept", "fasttrack-connection") else "deny"
                src_z = kv.get("in-interface") or kv.get("in-interface-list") or "any"
                dst_z = kv.get("out-interface") or kv.get("out-interface-list") or "any"
                proto = kv.get("protocol", "any")
                dport = kv.get("dst-port", "")
                rules.append(
                    FirewallRule(
                        rule_id=str(len(rules) + 1),
                        name=kv.get("comment") or f"mt-rule-{len(rules)+1}",
                        policy_table=kv.get("chain", "forward"),
                        order=len(rules) + 1,
                        source_zones=[src_z],
                        destination_zones=[dst_z],
                        source_addresses=[kv.get("src-address") or kv.get("src-address-list") or "any"],
                        destination_addresses=[kv.get("dst-address") or kv.get("dst-address-list") or "any"],
                        services=[f"{proto}/{dport}" if dport else proto],
                        action=action,
                        enabled=kv.get("disabled", "no").lower() != "yes",
                        logging_enabled=kv.get("log", "no").lower() == "yes",
                        comment=kv.get("comment"),
                        source_line=idx,
                        raw_snippet=s,
                    )
                )
            elif section.startswith("/ip firewall nat") and s.startswith("add "):
                nat_rules.append(
                    NatRule(
                        rule_id=f"NAT-{len(nat_rules)+1}",
                        name=kv.get("comment") or f"mt-nat-{len(nat_rules)+1}",
                        nat_type=kv.get("action", "masquerade"),
                        order=len(nat_rules) + 1,
                        translated_destination=[kv["to-addresses"]] if "to-addresses" in kv else [],
                        translated_service=[kv["to-ports"]] if "to-ports" in kv else [],
                    )
                )
            elif section.startswith("/ip service") and s.startswith("set "):
                svc_name = kv.get("numbers", "").lower()
                if not svc_name:
                    m = re.match(r"set\s+(\S+)", s)
                    svc_name = m.group(1).lower() if m else ""
                if kv.get("disabled", "no").lower() != "yes" and svc_name in ("telnet", "ftp", "www", "api"):
                    insecure.add(svc_name)
            elif section.startswith("/user") and s.startswith("add ") and "name" in kv:
                accounts.append(
                    AdminAccount(
                        username=kv["name"],
                        role=kv.get("group", "read"),
                        is_super_admin=kv.get("group", "").lower() == "full",
                        trusted_hosts=kv.get("address", "").split(",") if kv.get("address") else [],
                        is_default_account=kv["name"].lower() == "admin",
                    )
                )
            elif section.startswith("/ip address") and "address" in kv:
                iname = kv.get("interface", "ether1")
                interfaces.append(NetworkInterface(name=iname, ip_addresses=[kv["address"]]))
                zones.setdefault(iname, SecurityZone(name=iname, category=classify_zone_category(iname), interfaces=[iname]))
            elif section.startswith("/system logging action") and "remote" in kv:
                syslog_dests.append(kv["remote"])
            elif section.startswith("/system ntp client") and "servers" in kv:
                ntp_srvs.extend(kv["servers"].split(","))

        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("MikroTik", hostname, source.raw_sha256, source.asset_id),
                vendor="MikroTik",
                platform="RouterOS",
                hostname=hostname,
                firmware_version=fw_ver,
                os_family="RouterOS",
                nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
                environment=source.environment,
                criticality=source.criticality,
            ),
            interfaces=interfaces,
            zones=list(zones.values()),
            address_objects=addr_objs,
            rules=rules,
            nat_rules=nat_rules,
            admin=AdminSecurityConfig(
                accounts=accounts,
                insecure_services_enabled=sorted(insecure),
                secret_indicators=source.secret_indicators,
            ),
            logging=LoggingConfig(
                log_forwarding_enabled=bool(syslog_dests),
                siem_destinations=syslog_dests,
                siem_delivery_verified=None,
                ntp_configured=bool(ntp_srvs),
                ntp_servers=ntp_srvs,
            ),
        )
