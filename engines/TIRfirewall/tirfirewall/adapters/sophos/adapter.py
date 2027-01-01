"""Sophos XG / XGS (SFOS) XML configuration adapter."""

from __future__ import annotations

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
    NetworkInterface,
    NormalizedFirewallConfig,
    SecurityZone,
    VpnTunnel,
)
from tirfirewall.security.safe_io import parse_xml_safe


class SophosAdapter(FirewallAdapter):
    """XML configuration parser (`defusedxml`) for Sophos XG / XGS (SFOS)."""

    adapter_id = "sophos_sfos"
    vendor_name = "Sophos"
    platform_name = "XG / XGS (SFOS)"
    capabilities = AdapterCapabilities(
        vendor="Sophos",
        platform="Sophos XG / XGS (SFOS 18.x–21.x)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["xml"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="planned",
        hit_counters=False,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=True,
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if "<Configuration" in text and ("APIVersion=" in text or "IPSVersion" in text):
            score += 0.65
        if "<FirewallRule" in text:
            score += 0.35
        if "<IPHost" in text or "<AdminSettings" in text or "<Sophos" in text:
            score += 0.25
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        root = parse_xml_safe(source.redacted_text)
        return {"root": root, "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        root: ET.Element = parsed["root"]
        fw_ver = root.attrib.get("APIVersion") or root.findtext(".//FirmwareVersion")
        hostname = root.findtext(".//AdminSettings/Hostname") or root.findtext(".//HostName") or "sophos-xgs"

        interfaces: list[NetworkInterface] = []
        for iel in root.findall(".//Interface"):
            name = iel.findtext("Name", "unknown")
            ip = iel.findtext("IPAddress")
            interfaces.append(
                NetworkInterface(
                    name=name,
                    zone=iel.findtext("NetworkZone"),
                    ip_addresses=[ip] if ip else [],
                )
            )
        zones: list[SecurityZone] = []
        for zel in root.findall(".//Zone"):
            zn = zel.findtext("Name", "unknown")
            zones.append(SecurityZone(name=zn, category=classify_zone_category(zn)))

        addr_objs: dict[str, AddressObject] = {}
        for h in root.findall(".//IPHost"):
            hn = h.findtext("Name", "")
            ip = h.findtext("IPAddress") or h.findtext("Subnet")
            if hn:
                addr_objs[hn] = AddressObject(name=hn, obj_type="subnet", values=[ip] if ip else [])

        rules: list[FirewallRule] = []
        for idx, rel in enumerate(root.findall(".//FirewallRule"), start=1):
            rname = rel.findtext("Name", f"rule-{idx}")
            np_found = rel.find("./NetworkPolicy")
            np_el = np_found if np_found is not None else rel
            act = (np_el.findtext("Action") or rel.findtext("Action") or "Drop").lower()
            action = "allow" if act in ("accept", "allow") else "deny"
            status = (rel.findtext("Status") or "Enable").lower()
            log_t = (np_el.findtext("LogTraffic") or rel.findtext("LogTraffic") or "").lower()
            rules.append(
                FirewallRule(
                    rule_id=str(idx),
                    name=rname,
                    order=idx,
                    source_zones=[e.text.strip() for e in np_el.findall("./SourceZones/Zone") if e.text],
                    destination_zones=[e.text.strip() for e in np_el.findall("./DestinationZones/Zone") if e.text],
                    source_addresses=[e.text.strip() for e in np_el.findall("./SourceNetworks/Network") if e.text] or ["Any"],
                    destination_addresses=[e.text.strip() for e in np_el.findall("./DestinationNetworks/Network") if e.text] or ["Any"],
                    services=[e.text.strip() for e in np_el.findall("./Services/Service") if e.text] or ["Any"],
                    action=action,
                    enabled=status != "disable",
                    logging_enabled=(log_t == "enable") if log_t else None,
                    comment=rel.findtext("Description"),
                    raw_snippet=f"Sophos rule '{rname}' action={action} status={status}",
                )
            )

        accounts: list[AdminAccount] = []
        for u in root.findall(".//User"):
            utype = (u.findtext("UserType") or "").lower()
            if "admin" in utype or u.findtext("Profile"):
                un = u.findtext("Username", "admin")
                accounts.append(
                    AdminAccount(
                        username=un,
                        role=u.findtext("Profile", "admin"),
                        is_super_admin="super" in (u.findtext("Profile") or "").lower() or un.lower() == "admin",
                        is_default_account=un.lower() == "admin",
                    )
                )

        otp = root.findtext(".//OTPSettings/OTPAuth")
        idle_to = parse_int_safe(root.findtext(".//AdminSettings/WebAdminSettings/LogoutTime"))
        syslog_srvs = [e.findtext("IPAddress", "") for e in root.findall(".//SyslogServers") if e.findtext("IPAddress")]
        ntp_on = (root.findtext(".//Time/UseNTP") or "").lower() == "enable" if root.find(".//Time") is not None else None
        ha_on = (root.findtext(".//HAConfigure/HAStatus") or "").lower() == "enable" if root.find(".//HAConfigure") is not None else None
        vpn_tunnels: list[VpnTunnel] = []
        for vp in root.findall(".//IPSecConnection"):
            vpn_tunnels.append(
                VpnTunnel(
                    name=vp.findtext("Name", "ipsec"),
                    ike_version=vp.findtext("IKEVersion", "unknown").lower(),
                    auth_method="psk" if vp.findtext("AuthenticationType", "").lower().startswith("pre") else "certificate",
                )
            )

        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("Sophos", hostname, source.raw_sha256, source.asset_id),
                vendor="Sophos",
                platform="XG / XGS (SFOS)",
                hostname=hostname,
                firmware_version=fw_ver,
                os_family="SFOS",
                nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
                environment=source.environment,
                criticality=source.criticality,
            ),
            interfaces=interfaces,
            zones=zones,
            address_objects=addr_objs,
            rules=rules,
            admin=AdminSecurityConfig(
                accounts=accounts,
                mfa_global_enabled=(otp.lower() == "enable") if otp else None,
                idle_timeout_minutes=idle_to,
                secret_indicators=source.secret_indicators,
            ),
            vpn_tunnels=vpn_tunnels,
            logging=LoggingConfig(
                log_forwarding_enabled=bool(syslog_srvs),
                siem_destinations=syslog_srvs,
                siem_delivery_verified=None,
                ntp_configured=ntp_on,
            ),
            ha_backup=HaBackupConfig(ha_enabled=ha_on),
        )
