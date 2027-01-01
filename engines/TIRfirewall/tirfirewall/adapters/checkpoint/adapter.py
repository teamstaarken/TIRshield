"""Check Point Quantum / CloudGuard adapter (Management JSON export & Gaia clish)."""

from __future__ import annotations

import re
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import classify_zone_category, make_asset_id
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
    VpnTunnel,
)
from tirfirewall.security.safe_io import parse_json_safe


class CheckPointAdapter(FirewallAdapter):
    """Parser for Check Point Quantum / CloudGuard management JSON exports & Gaia clish configs."""

    adapter_id = "checkpoint_quantum"
    vendor_name = "Check Point"
    platform_name = "Quantum / CloudGuard"
    capabilities = AdapterCapabilities(
        vendor="Check Point",
        platform="Check Point Quantum / CloudGuard (R80.x–R82)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["json", "clish", "cfg"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="read_only_connector",
        hit_counters=True,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=True,
        is_virtual=True,
        is_cloud=True,
        known_limitations=[
            "Supports Management API JSON rulebase exports (`show access-rulebase`) and Gaia `clish` configuration exports.",
        ],
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if "checkpoint" in text.lower() or "check point" in text.lower():
            score += 0.4
        if '"rulebase"' in text and ('"objects-dictionary"' in text or '"track"' in text):
            score += 0.55
        if re.search(r"(?m)^set\s+interface\s+eth\d+", text) and "clish" in text.lower():
            score += 0.55
        if "set web ssl-port" in text or "add rba role" in text or "set expert-password" in text:
            score += 0.65
        if re.search(r"R8[012]\.\d+", text):
            score += 0.25
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        stripped = source.redacted_text.lstrip()
        if stripped.startswith("{"):
            return {"mode": "json", "data": parse_json_safe(stripped), "_warnings": [], "_unparsed_sections": []}
        return {"mode": "clish", "lines": source.redacted_text.splitlines(), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(
        self,
        parsed: dict[str, Any],
        source: ConfigSource,
    ) -> NormalizedFirewallConfig:
        if parsed["mode"] == "json":
            return self._norm_json(parsed["data"], source)
        return self._norm_clish(parsed["lines"], source)

    def _norm_json(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        meta = data.get("gateway", data.get("asset", {}))
        hostname = str(meta.get("hostname") or data.get("name") or "checkpoint-gw")
        ver = meta.get("version") or data.get("version")
        take = meta.get("jumbo-hotfix-take") or data.get("jumbo_take")
        is_cg = "cloudguard" in str(meta.get("platform", "")).lower()

        addr_objs: dict[str, AddressObject] = {}
        obj_lookup: dict[str, str] = {}
        for obj in data.get("objects-dictionary", []):
            uid = str(obj.get("uid", ""))
            name = str(obj.get("name", uid))
            if uid:
                obj_lookup[uid] = name
            otype = str(obj.get("type", "")).lower()
            if otype == "host" and obj.get("ipv4-address"):
                addr_objs[name] = AddressObject(name=name, obj_type="ip", values=[obj["ipv4-address"]])
            elif otype == "network" and obj.get("subnet4"):
                mask_len = obj.get("mask-length4", 24)
                addr_objs[name] = AddressObject(name=name, obj_type="subnet", values=[f"{obj['subnet4']}/{mask_len}"])
            elif otype == "group":
                addr_objs[name] = AddressObject(
                    name=name,
                    obj_type="group",
                    members=[obj_lookup.get(m, str(m)) for m in obj.get("members", [])],
                )

        def _names(items: Any) -> list[str]:
            if not isinstance(items, list):
                return []
            out: list[str] = []
            for it in items:
                if isinstance(it, dict):
                    out.append(str(it.get("name") or obj_lookup.get(str(it.get("uid", "")), "")))
                else:
                    out.append(obj_lookup.get(str(it), str(it)))
            return [x for x in out if x]

        rules: list[FirewallRule] = []
        for idx, r in enumerate(data.get("rulebase", []), start=1):
            if r.get("type") == "access-section":
                continue
            act_raw = r.get("action", {})
            act_name = str(act_raw.get("name", "") if isinstance(act_raw, dict) else act_raw).lower()
            action = "allow" if act_name in ("accept", "allow") else "deny"
            track = r.get("track", {})
            track_name = (track.get("type", {}).get("name") if isinstance(track, dict) and isinstance(track.get("type"), dict) else str(track)).lower()
            hits = r.get("hits", {})
            hc = hits.get("value") if isinstance(hits, dict) else None
            rules.append(
                FirewallRule(
                    rule_id=str(r.get("rule-number", idx)),
                    name=str(r.get("name") or f"Rule-{idx}"),
                    order=idx,
                    source_addresses=_names(r.get("source")),
                    destination_addresses=_names(r.get("destination")),
                    services=_names(r.get("service")),
                    action=action,
                    enabled=bool(r.get("enabled", True)),
                    logging_enabled="none" not in track_name if track_name else None,
                    log_setting=track_name or None,
                    hit_count=int(hc) if hc is not None else None,
                    hit_count_available=hc is not None,
                    comment=r.get("comments"),
                    raw_snippet=f"CP Rule {r.get('rule-number', idx)}: src={_names(r.get('source'))} dst={_names(r.get('destination'))} svc={_names(r.get('service'))} action={action}",
                )
            )

        nat_rules: list[NatRule] = []
        for idx, nr in enumerate(data.get("nat-rulebase", []), start=1):
            nat_rules.append(
                NatRule(
                    rule_id=str(nr.get("rule-number", idx)),
                    name=str(nr.get("comments") or f"NAT-{idx}"),
                    nat_type=str(nr.get("method", "static")),
                    order=idx,
                    original_source=_names([nr.get("original-source")]) if nr.get("original-source") else [],
                    original_destination=_names([nr.get("original-destination")]) if nr.get("original-destination") else [],
                    translated_source=_names([nr.get("translated-source")]) if nr.get("translated-source") else [],
                    translated_destination=_names([nr.get("translated-destination")]) if nr.get("translated-destination") else [],
                    enabled=bool(nr.get("enabled", True)),
                )
            )

        accounts: list[AdminAccount] = []
        for adm in data.get("administrators", []):
            accounts.append(
                AdminAccount(
                    username=str(adm.get("name", "unknown")),
                    role=str(adm.get("permissions-profile", "unknown")),
                    is_super_admin="super" in str(adm.get("permissions-profile", "")).lower(),
                    auth_type=str(adm.get("authentication-method", "local")).lower(),
                    mfa_enabled=adm.get("mfa-enabled"),
                    is_default_account=str(adm.get("name", "")).lower() == "admin",
                )
            )

        vpn_tunnels: list[VpnTunnel] = []
        for vc in data.get("vpn-communities", []):
            vpn_tunnels.append(
                VpnTunnel(
                    name=str(vc.get("name", "vpn-community")),
                    ike_version=str(vc.get("ike-version", "unknown")).lower(),
                    phase1_encryption=list(vc.get("ike-phase1", {}).get("encryption-algorithm", [])),
                    phase1_integrity=list(vc.get("ike-phase1", {}).get("data-integrity", [])),
                    phase1_dh_groups=[str(vc.get("ike-phase1", {}).get("diffie-hellman-group", ""))] if vc.get("ike-phase1", {}).get("diffie-hellman-group") else [],
                    pfs_enabled=vc.get("use-pfs"),
                )
            )

        syslog = data.get("logging", {})
        dests = list(syslog.get("syslog-servers", []))
        ha = data.get("ha", {})
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("CheckPoint", hostname, source.raw_sha256, source.asset_id),
                vendor="Check Point",
                platform="CloudGuard" if is_cg else "Quantum",
                model=str(meta.get("model") or ("CloudGuard" if is_cg else "Quantum Gateway")),
                hostname=hostname,
                management_ip=meta.get("management-ip"),
                firmware_version=str(ver) if ver else None,
                hotfix_or_take=str(take) if take else None,
                os_family="Gaia",
                nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
                is_cloud=is_cg,
                is_virtual=is_cg,
                environment=source.environment,
                criticality=source.criticality,
            ),
            address_objects=addr_objs,
            rules=rules,
            nat_rules=nat_rules,
            admin=AdminSecurityConfig(
                accounts=accounts,
                idle_timeout_minutes=data.get("admin_settings", {}).get("idle_timeout_minutes"),
                insecure_services_enabled=list(data.get("admin_settings", {}).get("insecure_services", [])),
                secret_indicators=source.secret_indicators,
            ),
            vpn_tunnels=vpn_tunnels,
            logging=LoggingConfig(
                log_forwarding_enabled=bool(dests),
                siem_destinations=dests,
                siem_transport=list(syslog.get("transports", [])),
                siem_delivery_verified=None,
                ntp_configured=syslog.get("ntp_configured"),
                ntp_servers=list(syslog.get("ntp_servers", [])),
            ),
            ha_backup=HaBackupConfig(
                ha_enabled=ha.get("enabled"),
                ha_mode=ha.get("mode"),
                backup_configured=ha.get("backup_configured"),
                backup_encrypted=ha.get("backup_encrypted"),
            ),
        )

    def _norm_clish(self, lines: list[str], source: ConfigSource) -> NormalizedFirewallConfig:
        hostname = "checkpoint-gaia"
        interfaces: list[NetworkInterface] = []
        zones: dict[str, SecurityZone] = {}
        accounts: list[AdminAccount] = []
        ntp_srvs: list[str] = []
        syslog_dests: list[str] = []
        insecure: set[str] = set()
        idle_to: int | None = None
        for idx, raw in enumerate(lines, start=1):
            s = raw.strip()
            m = re.match(r"set hostname (\S+)", s)
            if m:
                hostname = m.group(1)
            m = re.match(r"set interface (\S+) ipv4-address (\S+) mask-length (\d+)", s)
            if m:
                iname = m.group(1)
                interfaces.append(NetworkInterface(name=iname, ip_addresses=[f"{m.group(2)}/{m.group(3)}"]))
                zones.setdefault(iname, SecurityZone(name=iname, category=classify_zone_category(iname), interfaces=[iname]))
            m = re.match(r"add user (\S+)", s)
            if m:
                accounts.append(AdminAccount(username=m.group(1), is_default_account=m.group(1).lower() == "admin", source_line=idx))
            m = re.match(r"set ntp server (?:primary|secondary) (\S+)", s)
            if m:
                ntp_srvs.append(m.group(1))
            m = re.match(r"add syslog log-remote-address (\S+)", s)
            if m:
                syslog_dests.append(m.group(1))
            if "set telnet on" in s:
                insecure.add("telnet")
            m = re.match(r"set inactivity-timeout (\d+)", s)
            if m:
                idle_to = int(m.group(1))
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("CheckPoint", hostname, source.raw_sha256, source.asset_id),
                vendor="Check Point",
                platform="Quantum (Gaia clish)",
                hostname=hostname,
                os_family="Gaia",
                environment=source.environment,
                criticality=source.criticality,
            ),
            interfaces=interfaces,
            zones=list(zones.values()),
            admin=AdminSecurityConfig(
                accounts=accounts,
                idle_timeout_minutes=idle_to,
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
            parse_warnings=["Gaia clish export does not contain full SmartConsole rulebase; export management JSON rulebase for RB analysis."],
        )
