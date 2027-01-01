"""Fortinet FortiGate / FortiGate-VM CLI configuration adapter."""

from __future__ import annotations

import re
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import (
    cidr_from_ip_mask,
    classify_zone_category,
    make_asset_id,
    parse_int_safe,
    split_tokens,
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

DEFAULT_FORTINET_ADMINS = {"admin"}


class FortinetAdapter(FirewallAdapter):
    """Deep CLI configuration parser for Fortinet FortiGate & FortiGate-VM (FortiOS)."""

    adapter_id = "fortinet_fortigate"
    vendor_name = "Fortinet"
    platform_name = "FortiGate / FortiGate-VM"
    capabilities = AdapterCapabilities(
        vendor="Fortinet",
        platform="FortiGate / FortiGate-VM (FortiOS 6.x–7.x)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["cli", "conf", "cfg"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="read_only_connector",
        netconf_collection="unsupported",
        hit_counters=True,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=True,
        is_virtual=True,
        known_limitations=[
            "Encrypted FortiGate backup files (.conf encrypted with password) must be decrypted offline prior to upload.",
            "Hit counters require `diagnose firewall iprope list` or FortiOS API stats export.",
        ],
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if re.search(r"#config-version=FG", text) or re.search(r"#config-version=FGT", text) or re.search(r"#config-version=FOS", text):
            score += 0.75
        if "config system global" in text:
            score += 0.2
        if "config firewall policy" in text:
            score += 0.25
        if "config system interface" in text:
            score += 0.15
        if "config vpn ipsec phase1-interface" in text:
            score += 0.15
        if re.search(r"edit\s+\S+\n\s+set\s+srcintf", text):
            score += 0.15
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        """Parse nested FortiOS `config ... / edit ... / set ... / next / end` blocks."""
        root: dict[str, Any] = {
            "_header": {},
            "_sections": {},
            "_warnings": [],
            "_unparsed_sections": [],
        }
        lines = source.redacted_text.splitlines()
        if lines and lines[0].startswith("#config-version="):
            hdr = lines[0].strip()
            root["_header"]["raw"] = hdr
            m = re.match(r"#config-version=([A-Za-z0-9_-]+)-([\d.]+)-FW-build(\d+)", hdr)
            if m:
                root["_header"]["model"] = m.group(1)
                root["_header"]["version"] = m.group(2)
                root["_header"]["build"] = m.group(3)
            else:
                m2 = re.search(r"(\d+\.\d+\.\d+)", hdr)
                if m2:
                    root["_header"]["version"] = m2.group(1)

        stack: list[dict[str, Any]] = []
        current_path: list[str] = []
        current_edit: str | None = None
        edit_stack: list[str | None] = []

        sections: dict[str, dict[str, Any]] = {}

        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.startswith("config "):
                sec_name = stripped[7:].strip()
                current_path.append(sec_name)
                edit_stack.append(current_edit)
                current_edit = None
                full_key = " / ".join(current_path)
                sec_obj = sections.setdefault(full_key, {"_kv": {}, "_entries": {}, "_line": lineno})
                stack.append(sec_obj)
            elif stripped.startswith("edit "):
                name = stripped[5:].strip().strip('"')
                current_edit = name
                if stack:
                    entry = stack[-1]["_entries"].setdefault(name, {"_line": lineno, "_kv": {}})
                    entry["_line"] = lineno
            elif stripped == "next":
                current_edit = None
            elif stripped == "end":
                if stack:
                    stack.pop()
                if current_path:
                    current_path.pop()
                current_edit = edit_stack.pop() if edit_stack else None
            elif stripped.startswith("set ") and stack:
                rest = stripped[4:].strip()
                parts = rest.split(None, 1)
                if not parts:
                    continue
                key = parts[0]
                val = parts[1].strip() if len(parts) > 1 else ""
                if current_edit is not None:
                    stack[-1]["_entries"][current_edit]["_kv"][key] = val
                else:
                    stack[-1]["_kv"][key] = val
            elif stripped.startswith("append ") and stack:
                rest = stripped[7:].strip()
                parts = rest.split(None, 1)
                if len(parts) == 2:
                    key, val = parts[0], parts[1].strip()
                    target = stack[-1]["_entries"][current_edit]["_kv"] if current_edit is not None else stack[-1]["_kv"]
                    target[key] = f"{target.get(key, '')} {val}".strip()

        # Track discovered vs parsed vs unsupported FortiOS sections for Parser Coverage Report (Gap 1)
        supported_prefixes = (
            "system global", "system interface", "system zone", "firewall address", "firewall addrgrp",
            "firewall service custom", "firewall service group", "firewall vip", "firewall ippool",
            "firewall policy", "router static", "system admin", "system password-policy",
            "system snmp", "user ldap", "user radius", "user tacacs+", "vpn ipsec", "vpn ssl",
            "log syslogd", "log fortianalyzer", "log memory", "log disk", "system ntp", "system ha",
        )
        discovered_secs = sorted(sections.keys())
        parsed_secs = [k for k in discovered_secs if any(k.startswith(p) for p in supported_prefixes)]
        unsupported_secs = [k for k in discovered_secs if k not in parsed_secs]
        root["_discovered_sections"] = discovered_secs
        root["_parsed_sections"] = parsed_secs
        root["_unsupported_sections"] = unsupported_secs
        root["_partial_sections"] = []
        root["_failed_sections"] = []
        # Check duplicate address object names across case variants
        seen_addr_lower: dict[str, str] = {}
        dups: list[str] = []
        for aname in sections.get("firewall address", {}).get("_entries", {}):
            low = aname.lower()
            if low in seen_addr_lower and seen_addr_lower[low] != aname:
                dups.append(f"address:{seen_addr_lower[low]}/{aname}")
            seen_addr_lower[low] = aname
        root["_duplicate_objects"] = dups
        root["_sections"] = sections
        # Track hit counts if pasted in comments/extension lines
        hit_matches: dict[str, int] = {}
        for m in re.finditer(r"policy[_\s-]?id[=:\s]+(\d+).*?hit[_\s-]?count[=:\s]+(\d+)", source.redacted_text, re.I):
            hit_matches[m.group(1)] = int(m.group(2))
        root["_hit_counts"] = hit_matches
        return root

    def normalize_configuration(
        self,
        parsed: dict[str, Any],
        source: ConfigSource,
    ) -> NormalizedFirewallConfig:
        hdr = parsed.get("_header", {})
        secs: dict[str, dict[str, Any]] = parsed.get("_sections", {})
        hits: dict[str, int] = parsed.get("_hit_counts", {})

        g_kv = secs.get("system global", {}).get("_kv", {})
        hostname = g_kv.get("hostname", "fortigate-fw").strip('"')
        model = hdr.get("model")
        is_vm = bool(model and ("VM" in model.upper()))
        fw_ver = hdr.get("version")
        build = hdr.get("build")

        asset = AssetInfo(
            asset_id=make_asset_id("Fortinet", hostname, source.raw_sha256, source.asset_id),
            vendor="Fortinet",
            platform="FortiGate-VM" if is_vm else "FortiGate",
            model=model or ("FortiGate-VM" if is_vm else "FortiGate"),
            hostname=hostname,
            firmware_version=fw_ver,
            build_number=build,
            os_family="FortiOS",
            assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
            environment=source.environment,
            criticality=source.criticality,
            nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
            is_virtual=is_vm,
            cpe=f"cpe:2.3:o:fortinet:fortios:{fw_ver}:*:*:*:*:*:*:*" if fw_ver else None,
        )

        # Interfaces
        interfaces: list[NetworkInterface] = []
        iface_sec = secs.get("system interface", {}).get("_entries", {})
        ipv6_enabled = False
        mgmt_ip: str | None = None
        mgmt_ifaces: list[str] = []
        insecure_svcs: set[str] = set()
        for name, data in iface_sec.items():
            kv = data["_kv"]
            ips: list[str] = []
            if "ip" in kv:
                toks = split_tokens(kv["ip"])
                if len(toks) >= 2 and toks[0] != "0.0.0.0":  # noqa: S104
                    ips.append(cidr_from_ip_mask(toks[0], toks[1]))
            ipv6s: list[str] = []
            if "ipv6" in kv and kv["ipv6"].strip():
                ipv6_enabled = True
            allow = [t.lower() for t in split_tokens(kv.get("allowaccess", ""))]
            role = kv.get("role", "").strip('"').lower() or None
            if any(s in allow for s in ("http", "telnet", "fgfm")):
                for s in allow:
                    if s in ("http", "telnet"):
                        insecure_svcs.add(s)
            is_mgmt = ("mgmt" in name.lower() or "admin" in name.lower()) or bool(set(allow) & {"https", "ssh", "http", "telnet"})
            if is_mgmt:
                mgmt_ifaces.append(name)
                if not mgmt_ip and ips and ("mgmt" in name.lower() or role == "lan" or not mgmt_ip):
                    mgmt_ip = ips[0].split("/")[0]
            interfaces.append(
                NetworkInterface(
                    name=name,
                    alias=kv.get("alias", "").strip('"') or None,
                    ip_addresses=ips,
                    ipv6_addresses=ipv6s,
                    vlan_id=parse_int_safe(kv.get("vlanid")),
                    parent_interface=kv.get("interface", "").strip('"') or None,
                    allowed_access=allow,
                    status=kv.get("status", "up").strip('"').lower(),
                    role=role,
                    is_management=is_mgmt,
                    anti_spoofing_enabled=kv.get("src-check", "enable").lower() != "disable" if "src-check" in kv else None,
                    description=kv.get("description", "").strip('"') or None,
                )
            )
        asset.management_ip = mgmt_ip

        # Zones
        zones: list[SecurityZone] = []
        iface_to_zone: dict[str, str] = {}
        for zname, zdata in secs.get("system zone", {}).get("_entries", {}).items():
            kv = zdata["_kv"]
            members = split_tokens(kv.get("interface", ""))
            for m in members:
                iface_to_zone[m] = zname
            intrazone = kv.get("intrazone", "deny").strip('"').lower()
            zones.append(
                SecurityZone(
                    name=zname,
                    category=classify_zone_category(zname),
                    interfaces=members,
                    default_intrazone_action=intrazone,
                    description=kv.get("description", "").strip('"') or None,
                )
            )
        # Auto-assign zone names for interfaces without explicit zone
        for iface in interfaces:
            if iface.name in iface_to_zone:
                iface.zone = iface_to_zone[iface.name]
            else:
                iface.zone = iface.name
                if not any(z.name == iface.name for z in zones):
                    zones.append(
                        SecurityZone(
                            name=iface.name,
                            category=classify_zone_category(iface.alias or iface.name, iface.role),
                            interfaces=[iface.name],
                        )
                    )

        # Addresses & Address Groups
        addr_objs: dict[str, AddressObject] = {}
        for aname, adata in secs.get("firewall address", {}).get("_entries", {}).items():
            kv = adata["_kv"]
            atype = kv.get("type", "ipmask").strip('"').lower()
            vals: list[str] = []
            obj_type = "subnet"
            if atype == "fqdn" and "fqdn" in kv:
                obj_type = "fqdn"
                vals.append(kv["fqdn"].strip('"'))
            elif atype == "iprange":
                obj_type = "range"
                start_ip = kv.get("start-ip", "").strip('"')
                end_ip = kv.get("end-ip", "").strip('"')
                if start_ip and end_ip:
                    vals.append(f"{start_ip}-{end_ip}")
            elif "subnet" in kv:
                toks = split_tokens(kv["subnet"])
                if len(toks) >= 2:
                    vals.append(cidr_from_ip_mask(toks[0], toks[1]))
            elif atype == "geography":
                obj_type = "geography"
                vals.append(kv.get("country", "").strip('"'))
            addr_objs[aname] = AddressObject(
                name=aname,
                obj_type="any" if aname.lower() == "all" else obj_type,
                values=vals,
                comment=kv.get("comment", "").strip('"') or None,
                ip_version=4,
            )
        for gname, gdata in secs.get("firewall addrgrp", {}).get("_entries", {}).items():
            kv = gdata["_kv"]
            addr_objs[gname] = AddressObject(
                name=gname,
                obj_type="group",
                members=split_tokens(kv.get("member", "")),
                comment=kv.get("comment", "").strip('"') or None,
            )

        # Services & Service Groups
        svc_objs: dict[str, ServiceObject] = {}
        for sname, sdata in secs.get("firewall service custom", {}).get("_entries", {}).items():
            kv = sdata["_kv"]
            proto = kv.get("protocol", "TCP/UDP/SCTP").strip('"').lower()
            dst_ports: list[str] = []
            if "tcp-portrange" in kv:
                for p in split_tokens(kv["tcp-portrange"]):
                    dst_ports.append(p.split(":")[0])
                proto = "tcp"
            if "udp-portrange" in kv:
                for p in split_tokens(kv["udp-portrange"]):
                    dst_ports.append(p.split(":")[0])
                proto = "tcp/udp" if "tcp-portrange" in kv else "udp"
            if "icmp" in proto:
                proto = "icmp"
            svc_objs[sname] = ServiceObject(
                name=sname,
                obj_type="any" if sname.upper() == "ALL" else "service",
                protocol=proto,
                dst_ports=dst_ports,
                comment=kv.get("comment", "").strip('"') or None,
            )
        for gname, gdata in secs.get("firewall service group", {}).get("_entries", {}).items():
            kv = gdata["_kv"]
            svc_objs[gname] = ServiceObject(
                name=gname,
                obj_type="group",
                members=split_tokens(kv.get("member", "")),
            )

        # NAT Rules (VIPs / IP Pools)
        nat_rules: list[NatRule] = []
        for idx, (vname, vdata) in enumerate(secs.get("firewall vip", {}).get("_entries", {}).items(), start=1):
            kv = vdata["_kv"]
            extip = kv.get("extip", "").strip('"')
            mappedip = kv.get("mappedip", "").strip('"')
            extport = kv.get("extport", "any").strip('"')
            mappedport = kv.get("mappedport", extport).strip('"')
            nat_rules.append(
                NatRule(
                    rule_id=f"VIP-{idx}",
                    name=vname,
                    nat_type="vip",
                    order=idx,
                    source_zones=split_tokens(kv.get("extintf", "any")),
                    original_destination=[extip] if extip else [],
                    translated_destination=[mappedip] if mappedip else [],
                    original_service=[extport],
                    translated_service=[mappedport],
                    comment=kv.get("comment", "").strip('"') or None,
                    source_line=vdata.get("_line"),
                )
            )
        for idx, (pname, pdata) in enumerate(secs.get("firewall ippool", {}).get("_entries", {}).items(), start=1):
            kv = pdata["_kv"]
            start = kv.get("startip", "").strip('"')
            end = kv.get("endip", "").strip('"')
            nat_rules.append(
                NatRule(
                    rule_id=f"POOL-{idx}",
                    name=pname,
                    nat_type="pool",
                    order=len(nat_rules) + 1,
                    translated_source=[f"{start}-{end}" if start and end else start],
                    source_line=pdata.get("_line"),
                )
            )

        # Firewall Policies
        rules: list[FirewallRule] = []
        for order, (pid, pdata) in enumerate(secs.get("firewall policy", {}).get("_entries", {}).items(), start=1):
            kv = pdata["_kv"]
            action_raw = kv.get("action", "deny").strip('"').lower()
            action = "allow" if action_raw == "accept" else ("deny" if action_raw in ("deny", "drop") else action_raw)
            enabled = kv.get("status", "enable").strip('"').lower() != "disable"
            logtraffic = kv.get("logtraffic", "").strip('"').lower()
            log_enabled = None if not logtraffic else logtraffic != "disable"
            log_start = kv.get("logtraffic-start", "").strip('"').lower() == "enable" if "logtraffic-start" in kv else None
            profiles: dict[str, str] = {}
            for pk in ("av-profile", "ips-sensor", "webfilter-profile", "application-list", "ssl-ssh-profile", "dnsfilter-profile"):
                if pk in kv:
                    profiles[pk] = kv[pk].strip('"')
            ssl_insp = None
            if "ssl-ssh-profile" in profiles:
                prof = profiles["ssl-ssh-profile"].lower()
                ssl_insp = "no-inspection" not in prof and "disable" not in prof
            hc = hits.get(pid)
            sched = kv.get("schedule", "").strip('"') or None
            comment = kv.get("comments", kv.get("comment", "")).strip('"') or None
            srcintf = split_tokens(kv.get("srcintf", ""))
            dstintf = split_tokens(kv.get("dstintf", ""))
            rules.append(
                FirewallRule(
                    rule_id=pid,
                    name=kv.get("name", f"Policy-{pid}").strip('"'),
                    policy_table="firewall_policy",
                    order=order,
                    ip_version="ipv4",
                    source_zones=[iface_to_zone.get(i, i) for i in srcintf],
                    destination_zones=[iface_to_zone.get(i, i) for i in dstintf],
                    source_addresses=split_tokens(kv.get("srcaddr", "")),
                    destination_addresses=split_tokens(kv.get("dstaddr", "")),
                    source_negated=kv.get("srcaddr-negate", "disable").lower() == "enable",
                    destination_negated=kv.get("dstaddr-negate", "disable").lower() == "enable",
                    services=split_tokens(kv.get("service", "")),
                    service_negated=kv.get("service-negate", "disable").lower() == "enable",
                    action=action,
                    enabled=enabled,
                    logging_enabled=log_enabled,
                    log_setting=logtraffic or None,
                    log_at_session_start=log_start,
                    nat_enabled=kv.get("nat", "disable").strip('"').lower() == "enable",
                    hit_count=hc,
                    hit_count_available=hc is not None,
                    schedule=sched,
                    comment=comment,
                    security_profiles=profiles,
                    ssl_inspection_enabled=ssl_insp,
                    is_emergency=bool(comment and any(w in comment.lower() for w in ("temp", "emergency", "bypass", "hotfix"))),
                    is_exception=bool(comment and "exception" in comment.lower()),
                    user_identities=split_tokens(kv.get("groups", "")) + split_tokens(kv.get("users", "")),
                    geo_sources=[kv.get("srcaddr", "")] if "geo" in kv.get("srcaddr", "").lower() else [],
                    policy_scope="global" if kv.get("global-label") else "local",
                    source_line=pdata.get("_line"),
                    raw_snippet=f"edit {pid} | srcintf={srcintf} dstintf={dstintf} src={kv.get('srcaddr','')} dst={kv.get('dstaddr','')} svc={kv.get('service','')} action={action}",
                )
            )

        # Static Routes
        routes: list[RouteEntry] = []
        for rdata in secs.get("router static", {}).get("_entries", {}).values():
            kv = rdata["_kv"]
            dst = "0.0.0.0/0"
            if "dst" in kv:
                toks = split_tokens(kv["dst"])
                if len(toks) >= 2:
                    dst = cidr_from_ip_mask(toks[0], toks[1])
            routes.append(
                RouteEntry(
                    destination=dst,
                    gateway=kv.get("gateway", "").strip('"') or None,
                    interface=kv.get("device", "").strip('"') or None,
                    distance=parse_int_safe(kv.get("distance")),
                    enabled=kv.get("status", "enable").lower() != "disable",
                )
            )

        # Admin Accounts
        accounts: list[AdminAccount] = []
        for uname, udata in secs.get("system admin", {}).get("_entries", {}).items():
            kv = udata["_kv"]
            thosts: list[str] = []
            for tk in ("trusthost1", "trusthost2", "trusthost3", "trusthost4"):
                if tk in kv:
                    toks = split_tokens(kv[tk])
                    if len(toks) >= 2:
                        thosts.append(cidr_from_ip_mask(toks[0], toks[1]))
            accprof = kv.get("accprofile", "").strip('"')
            two_fac = kv.get("two-factor", "disable").strip('"').lower() != "disable" if "two-factor" in kv else None
            accounts.append(
                AdminAccount(
                    username=uname,
                    role=accprof or "unknown",
                    is_super_admin=accprof.lower() == "super_admin",
                    auth_type=kv.get("remote-auth", "disable").lower() == "enable" and "remote" or "local",
                    mfa_enabled=two_fac,
                    trusted_hosts=thosts,
                    is_default_account=uname.lower() in DEFAULT_FORTINET_ADMINS,
                    source_line=udata.get("_line"),
                )
            )

        # Global Admin Settings
        idle_to = parse_int_safe(g_kv.get("admintimeout"))
        lock_thresh = parse_int_safe(g_kv.get("admin-lockout-threshold"))
        lock_dur = parse_int_safe(g_kv.get("admin-lockout-duration"))
        pwd_sec = secs.get("system password-policy", {}).get("_kv", {})
        ssh_tls_raw = g_kv.get("admin-https-ssl-versions", "").lower()
        min_tls = "1.1" if "tlsv1-1" in ssh_tls_raw or "tlsv1-0" in ssh_tls_raw else (
            "1.2" if "tlsv1-2" in ssh_tls_raw else ("1.3" if "tlsv1-3" in ssh_tls_raw else None)
        )
        snmp_entries = secs.get("system snmp community", {}).get("_entries", {})
        snmp_vers: list[str] = []
        if snmp_entries:
            snmp_vers.append("v2c")
        if secs.get("system snmp user", {}).get("_entries", {}):
            snmp_vers.append("v3-authpriv")
        if secs.get("user ldap", {}).get("_entries"):
            central_methods = ["ldap"]
        else:
            central_methods = []
        if secs.get("user radius", {}).get("_entries"):
            central_methods.append("radius")
        if secs.get("user tacacs+", {}).get("_entries"):
            central_methods.append("tacacs+")
        admin_cfg = AdminSecurityConfig(
            accounts=accounts,
            management_interfaces=mgmt_ifaces,
            insecure_services_enabled=sorted(insecure_svcs),
            https_enabled=True,
            https_min_tls=min_tls,
            ssh_enabled=True,
            idle_timeout_minutes=idle_to,
            lockout_enabled=lock_thresh is not None and lock_thresh > 0,
            lockout_threshold=lock_thresh,
            lockout_duration_seconds=lock_dur,
            password_policy_enabled=pwd_sec.get("status", "").lower() == "enable" if pwd_sec else None,
            password_min_length=parse_int_safe(pwd_sec.get("minimum-length")),
            password_complexity=(
                pwd_sec.get("change-4-characters", "").lower() == "enable"
                or bool(parse_int_safe(pwd_sec.get("min-upper-case-letter")))
            ) if pwd_sec else None,
            login_banner_configured=g_kv.get("pre-login-banner", "").lower() == "enable" if "pre-login-banner" in g_kv else None,
            snmp_enabled=bool(snmp_vers) or secs.get("system snmp sysinfo", {}).get("_kv", {}).get("status", "").lower() == "enable",
            snmp_versions=snmp_vers,
            central_auth_configured=bool(central_methods),
            central_auth_methods=central_methods,
            secret_indicators=source.secret_indicators,
        )

        # VPN IPsec & SSL-VPN
        vpn_tunnels: list[VpnTunnel] = []
        p2_map = secs.get("vpn ipsec phase2-interface", {}).get("_entries", {})
        for vname, vdata in secs.get("vpn ipsec phase1-interface", {}).get("_entries", {}).items():
            kv = vdata["_kv"]
            ike_ver = kv.get("ike-version", "1").strip('"')
            mode = kv.get("mode", "main").strip('"').lower()
            props = split_tokens(kv.get("proposal", ""))
            encs = [p.split("-")[0] for p in props if "-" in p]
            hashes = [p.split("-")[1] for p in props if "-" in p]
            dh = split_tokens(kv.get("dhgrp", ""))
            p2_enc: list[str] = []
            p2_int: list[str] = []
            pfs_on: bool | None = None
            pfs_dh: list[str] = []
            p2_lt: int | None = None
            for p2data in p2_map.values():
                p2kv = p2data["_kv"]
                if p2kv.get("phase1name", "").strip('"') == vname:
                    p2p = split_tokens(p2kv.get("proposal", ""))
                    p2_enc.extend([p.split("-")[0] for p in p2p if "-" in p])
                    p2_int.extend([p.split("-")[1] for p in p2p if "-" in p])
                    pfs_on = p2kv.get("pfs", "enable").lower() != "disable"
                    pfs_dh.extend(split_tokens(p2kv.get("dhgrp", "")))
                    p2_lt = parse_int_safe(p2kv.get("keylifeseconds"))
            vpn_tunnels.append(
                VpnTunnel(
                    name=vname,
                    vpn_type="ipsec_s2s",
                    ike_version=f"ikev{ike_ver}" if ike_ver in ("1", "2") else "unknown",
                    ike_mode=mode,
                    auth_method=kv.get("authmethod", "psk").strip('"').lower(),
                    phase1_encryption=encs,
                    phase1_integrity=hashes,
                    phase1_dh_groups=dh,
                    phase1_lifetime_seconds=parse_int_safe(kv.get("keylife")),
                    phase2_encryption=p2_enc,
                    phase2_integrity=p2_int,
                    pfs_enabled=pfs_on,
                    pfs_dh_groups=pfs_dh,
                    phase2_lifetime_seconds=p2_lt,
                    dpd_enabled=kv.get("dpd", "on-demand").lower() != "disable",
                    remote_peer=kv.get("remote-gw", "").strip('"') or None,
                    logging_enabled=True,
                    source_line=vdata.get("_line"),
                )
            )
        features: list[str] = []
        ssl_kv = secs.get("vpn ssl settings", {}).get("_kv", {})
        if ssl_kv:
            ssl_port = ssl_kv.get("port")
            if ssl_port or ssl_kv.get("status", "enable").lower() != "disable":
                features.append("ssl-vpn")
                ssl_ver = ssl_kv.get("ssl-min-proto-ver", "").strip('"').lower()
                vpn_tunnels.append(
                    VpnTunnel(
                        name="SSL-VPN",
                        vpn_type="ssl_vpn",
                        min_tls_version=ssl_ver.replace("tls1-", "1.") if ssl_ver else None,
                        split_tunnel_enabled=bool(ssl_kv.get("tunnel-split-tunneling", "")),
                        interface=ssl_kv.get("source-interface", "").strip('"') or None,
                        enabled=ssl_kv.get("status", "enable").lower() != "disable",
                    )
                )
        if vpn_tunnels:
            features.append("ipsec-vpn")

        # Logging & NTP
        sys1 = secs.get("log syslogd setting", {}).get("_kv", {})
        faz = secs.get("log fortianalyzer setting", {}).get("_kv", {})
        ntp = secs.get("system ntp", {}).get("_kv", {})
        ntp_srvs = [e["_kv"].get("server", "").strip('"') for e in secs.get("system ntp / ntpserver", {}).get("_entries", {}).values()]
        siem_dests: list[str] = []
        siem_trans: list[str] = []
        if sys1.get("status", "").lower() == "enable" and sys1.get("server"):
            siem_dests.append(sys1["server"].strip('"'))
            siem_trans.append(sys1.get("mode", "udp").strip('"').lower())
        if faz.get("status", "").lower() == "enable" and faz.get("server"):
            faz_server = faz["server"].strip('"')
            siem_dests.append(f"FortiAnalyzer:{faz_server}")
            siem_trans.append("tls" if faz.get("enc-algorithm", "high").lower() != "none" else "tcp")
        log_cfg = LoggingConfig(
            traffic_logging_enabled=any(r.logging_enabled for r in rules) if rules else None,
            admin_logging_enabled=bool(siem_dests) or secs.get("log memory setting", {}).get("_kv", {}).get("status", "").lower() == "enable",
            deny_logging_enabled=any(r.action == "deny" and r.logging_enabled for r in rules) if any(r.action == "deny" for r in rules) else None,
            log_forwarding_enabled=bool(siem_dests),
            siem_destinations=siem_dests,
            siem_transport=siem_trans,
            siem_delivery_verified=None,  # NEVER assume config == delivery!
            local_disk_logging=secs.get("log disk setting", {}).get("_kv", {}).get("status", "").lower() == "enable" if "log disk setting" in secs else None,
            ntp_configured=(ntp.get("ntpsync", "").lower() == "enable") if ntp else None,
            ntp_servers=[s for s in ntp_srvs if s],
            ntp_authenticated=bool(ntp.get("authentication", "").lower() == "enable") if ntp else None,
            timezone=g_kv.get("timezone", "").strip('"') or None,
        )

        # HA & Backup
        ha_kv = secs.get("system ha", {}).get("_kv", {})
        ha_mode_raw = ha_kv.get("mode", "standalone").strip('"').lower()
        ha_enabled = ha_mode_raw not in ("standalone", "")
        hb_ifaces = split_tokens(ha_kv.get("hbdev", ""))
        ha_cfg = HaBackupConfig(
            ha_enabled=ha_enabled,
            ha_mode="active_passive" if ha_mode_raw == "a-p" else ("active_active" if ha_mode_raw == "a-a" else ha_mode_raw),
            ha_group_name=ha_kv.get("group-name", "").strip('"') or None,
            heartbeat_interfaces=[h for h in hb_ifaces if not h.isdigit()],
            ha_encrypted=ha_kv.get("encryption", "disable").lower() == "enable" if ha_enabled else None,
            ha_authenticated=ha_kv.get("authentication", "disable").lower() == "enable" if ha_enabled else None,
            session_sync_enabled=ha_kv.get("session-pickup", "disable").lower() == "enable" if ha_enabled else None,
            override_preempt_enabled=ha_kv.get("override", "disable").lower() == "enable" if ha_enabled else None,
            monitored_interfaces=split_tokens(ha_kv.get("monitor", "")),
            failover_monitoring_enabled=bool(ha_kv.get("monitor")) if ha_enabled else None,
            config_autosave_enabled=g_kv.get("cfg-save", "").lower() == "automatic" if "cfg-save" in g_kv else None,
        )

        return NormalizedFirewallConfig(
            asset=asset,
            interfaces=interfaces,
            zones=zones,
            address_objects=addr_objs,
            service_objects=svc_objs,
            rules=rules,
            nat_rules=nat_rules,
            routes=routes,
            admin=admin_cfg,
            vpn_tunnels=vpn_tunnels,
            logging=log_cfg,
            ha_backup=ha_cfg,
            features_enabled=features,
            ipv6_enabled_on_interfaces=ipv6_enabled,
        )
