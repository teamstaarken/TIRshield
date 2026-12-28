"""Bounded, rate-limited network isolation, DNS, gateway, and TLS certificate validation probes."""

from __future__ import annotations

import hashlib
import ipaddress
import platform
import re
import shutil
import socket
import ssl
import subprocess
from pathlib import Path
from typing import Any

import httpx

from ..core.safety import SafetyGuard


def parse_netsh_connected_interface_details(output: str) -> dict[str, Any]:
    """Parse connected Wi-Fi identity, BSSID, radio & security from Windows `netsh wlan show interfaces`."""
    details: dict[str, Any] = {
        "connected": False,
        "interface_name": "",
        "ssid": "",
        "bssid": "",
        "network_type": "",
        "radio_type": "",
        "authentication": "",
        "cipher": "",
        "channel": 0,
        "signal_percent": None,
    }
    for line in output.splitlines():
        if re.match(r"^\s*State\s*:\s*connected\b", line, re.IGNORECASE):
            details["connected"] = True
        elif m := re.match(r"^\s*Name\s*:\s*(.+)$", line, re.IGNORECASE):
            details["interface_name"] = m.group(1).strip()
        elif m := re.match(r"^\s*SSID\s*:\s*(.+)$", line, re.IGNORECASE):
            details["ssid"] = m.group(1).strip()
        elif m := re.match(r"^\s*(?:AP\s+)?BSSID\s*:\s*([0-9A-Fa-f:.-]{17})", line, re.IGNORECASE):
            details["bssid"] = m.group(1).replace("-", ":").upper()
        elif m := re.match(r"^\s*Network\s+type\s*:\s*(.+)$", line, re.IGNORECASE):
            details["network_type"] = m.group(1).strip()
        elif m := re.match(r"^\s*Radio\s+type\s*:\s*(.+)$", line, re.IGNORECASE):
            details["radio_type"] = m.group(1).strip()
        elif m := re.match(r"^\s*Authentication\s*:\s*(.+)$", line, re.IGNORECASE):
            details["authentication"] = m.group(1).strip()
        elif m := re.match(r"^\s*Cipher\s*:\s*(.+)$", line, re.IGNORECASE):
            details["cipher"] = m.group(1).strip()
        elif m := re.match(r"^\s*Channel\s*:\s*(\d+)", line, re.IGNORECASE):
            details["channel"] = int(m.group(1))
        elif m := re.match(r"^\s*Signal\s*:\s*(\d+)%", line, re.IGNORECASE):
            details["signal_percent"] = int(m.group(1))
    if not details["connected"]:
        details["ssid"] = ""
        details["bssid"] = ""
    return details


def parse_netsh_connected_ssid(output: str) -> str:
    """Extract currently connected SSID from Windows `netsh wlan show interfaces` output."""
    return str(parse_netsh_connected_interface_details(output).get("ssid", ""))


def _classify_interface_kind(name: str, description: str = "") -> str:
    low = f"{name} {description}".lower()
    if any(k in low for k in ("vpn", "wireguard", "tun", "tap", "anyconnect", "fortissl", "openvpn", "tailscale", "zerotier", "ppp")):
        return "vpn"
    if any(k in low for k in ("vmware", "virtualbox", "vethernet", "hyper-v", "wsl", "docker", "loopback", "teredo", "pseudo")):
        return "virtual"
    if any(k in low for k in ("wi-fi", "wifi", "wlan", "wireless", "802.11")):
        return "wifi"
    return "ethernet"


def _ip_mask_to_cidr(ip_str: str, mask_str: str) -> str:
    try:
        net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
        return str(net)
    except ValueError:
        return ""


def parse_windows_ipconfig_all(output: str) -> dict[str, Any]:
    """Parse Windows `ipconfig /all` into interfaces (wifi/ethernet/vpn/virtual), IPv4/IPv6, subnet, gateway, DNS & DHCP."""
    blocks = re.split(r"(?m)^([^\s].*?adapter\s+[^\r\n:]+)\s*:\s*$", output)
    interfaces: list[dict[str, Any]] = []
    all_v4: list[str] = []
    all_v6: list[str] = []
    subnets: list[str] = []
    gateways: list[str] = []
    dns_servers: list[str] = []
    dns_suffixes: list[str] = []
    dhcp_servers: list[str] = []
    dhcp_leases: list[dict[str, str]] = []

    for i in range(1, len(blocks) - 1, 2):
        header = blocks[i].strip()
        body = blocks[i + 1]
        iface_name = re.sub(r"^.*?adapter\s+", "", header, flags=re.IGNORECASE).strip()
        desc_m = re.search(r"(?im)^[ \t]*Description[ \t.]*:[ \t]*([^\r\n]+)$", body)
        desc = desc_m.group(1).strip() if desc_m else header
        kind = _classify_interface_kind(iface_name, desc)
        mac_m = re.search(r"(?im)^[ \t]*Physical Address[ \t.]*:[ \t]*([0-9A-Fa-f-]{17})", body)
        mac = mac_m.group(1).replace("-", ":").upper() if mac_m else ""
        disconnected = bool(re.search(r"(?im)Media State[ \t.]*:[ \t]*Media disconnected", body))

        v4s = [
            re.sub(r"\(Preferred\)$", "", m.group(1), flags=re.IGNORECASE).strip()
            for m in re.finditer(r"(?im)^[ \t]*IPv4 Address[ \t.]*:[ \t]*([0-9.]+(?:\s*\(Preferred\))?)", body)
        ]
        masks = [m.group(1).strip() for m in re.finditer(r"(?im)^[ \t]*Subnet Mask[ \t.]*:[ \t]*([0-9.]+)", body)]
        v6s = [
            re.sub(r"(?:%\d+|\(Preferred\))$", "", m.group(1), flags=re.IGNORECASE).strip()
            for m in re.finditer(r"(?im)^[ \t]*(?:IPv6|Link-local IPv6|Temporary IPv6) Address[ \t.]*:[ \t]*([0-9a-fA-F:]+)", body)
        ]
        raw_gws = [
            m.group(1).strip()
            for m in re.finditer(r"(?im)^[ \t]*Default Gateway[ \t.]*:[ \t]*([0-9a-fA-F:.]+)", body)
            if m.group(1).strip()
        ]
        gws: list[str] = []
        for g in raw_gws:
            try:
                ipaddress.ip_address(g.split("%")[0])
                gws.append(g)
            except ValueError:
                continue
        dhcp_srv_m = re.search(r"(?im)^[ \t]*DHCP Server[ \t.]*:[ \t]*([0-9.]+)", body)
        dhcp_en_m = re.search(r"(?im)^[ \t]*DHCP Enabled[ \t.]*:[ \t]*(Yes|No)", body)
        lease_obt_m = re.search(r"(?im)^[ \t]*Lease Obtained[ \t.]*:[ \t]*([^\r\n]+)$", body)
        lease_exp_m = re.search(r"(?im)^[ \t]*Lease Expires[ \t.]*:[ \t]*([^\r\n]+)$", body)
        sfx_m = re.search(r"(?im)^[ \t]*Connection-specific DNS Suffix[ \t.]*:[ \t]*([^\r\n]+)$", body)

        # Multi-line DNS Servers block in ipconfig /all
        dns_list: list[str] = []
        dns_block_m = re.search(r"(?is)DNS Servers[ \t.]*:[ \t]*([^\r\n]+(?:\r?\n[ \t]{20,}[0-9a-fA-F:.%]+)*)", body)
        if dns_block_m:
            for tok in re.findall(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]{3,})", dns_block_m.group(1)):
                cand = tok.split("%")[0]
                try:
                    ipaddress.ip_address(cand)
                    dns_list.append(cand)
                except ValueError:
                    continue

        iface_subnets: list[str] = []
        for idx, ip4 in enumerate(v4s):
            mask = masks[idx] if idx < len(masks) else (masks[0] if masks else "")
            if mask:
                cidr = _ip_mask_to_cidr(ip4, mask)
                if cidr:
                    iface_subnets.append(cidr)
                    if cidr not in subnets:
                        subnets.append(cidr)
            if ip4 not in all_v4:
                all_v4.append(ip4)
        for ip6 in v6s:
            if ip6 not in all_v6:
                all_v6.append(ip6)
        for g in gws:
            if g not in gateways:
                gateways.append(g)
        for d in dns_list:
            if d not in dns_servers:
                dns_servers.append(d)
        sfx = sfx_m.group(1).strip() if sfx_m else ""
        if sfx and sfx not in dns_suffixes:
            dns_suffixes.append(sfx)
        dhcp_srv = dhcp_srv_m.group(1).strip() if dhcp_srv_m else ""
        if dhcp_srv and dhcp_srv not in dhcp_servers:
            dhcp_servers.append(dhcp_srv)
        if lease_obt_m or lease_exp_m or dhcp_srv:
            dhcp_leases.append(
                {
                    "interface": iface_name,
                    "dhcp_server": dhcp_srv,
                    "lease_obtained": lease_obt_m.group(1).strip() if lease_obt_m else "",
                    "lease_expires": lease_exp_m.group(1).strip() if lease_exp_m else "",
                }
            )

        interfaces.append(
            {
                "name": iface_name,
                "description": desc,
                "category": kind,
                "mac": mac,
                "status": "down" if disconnected and not v4s else "up",
                "ipv4s": v4s,
                "ipv6s": v6s,
                "subnets": iface_subnets,
                "gateways": gws,
                "dns_servers": dns_list,
                "dhcp_enabled": dhcp_en_m.group(1).lower() == "yes" if dhcp_en_m else None,
                "dhcp_server": dhcp_srv,
            }
        )

    return {
        "interfaces": interfaces,
        "ipv4_addresses": all_v4,
        "ipv6_addresses": all_v6,
        "subnets_cidr": subnets,
        "default_gateways": gateways,
        "dns_servers": dns_servers,
        "dns_suffixes": dns_suffixes,
        "dhcp_servers": dhcp_servers,
        "dhcp_leases": dhcp_leases,
    }


def parse_linux_network_info(
    *,
    ip_addr_out: str = "",
    ip_route_out: str = "",
    resolv_out: str = "",
    iw_link_out: str = "",
) -> dict[str, Any]:
    """Parse Linux `ip addr`, `ip route`, `/etc/resolv.conf`, and `iw link` read-only output."""
    interfaces: list[dict[str, Any]] = []
    all_v4: list[str] = []
    all_v6: list[str] = []
    subnets: list[str] = []
    gateways: list[str] = []
    dns_servers: list[str] = []
    dns_suffixes: list[str] = []

    for m in re.finditer(r"(?m)^\d+:\s+([^:@\s]+)(?:@[^:\s]*)?:\s+<([^>]*)>.*?(?=^\d+:|\Z)", ip_addr_out, re.DOTALL):
        name = m.group(1).strip()
        flags = m.group(2)
        body = m.group(0)
        kind = _classify_interface_kind(name, body)
        mac_m = re.search(r"link/\S+\s+([0-9a-fA-F:]{17})", body)
        v4_cidrs = re.findall(r"inet\s+([0-9.]+/\d+)", body)
        v6_cidrs = re.findall(r"inet6\s+([0-9a-fA-F:]+/\d+)", body)
        v4s = [c.split("/")[0] for c in v4_cidrs]
        v6s = [c.split("/")[0] for c in v6_cidrs]
        iface_nets: list[str] = []
        for c in v4_cidrs:
            try:
                net_s = str(ipaddress.IPv4Network(c, strict=False))
                if net_s not in iface_nets:
                    iface_nets.append(net_s)
                if net_s not in subnets and not net_s.startswith("127."):
                    subnets.append(net_s)
            except ValueError:
                pass
        for v in v4s:
            if not v.startswith("127.") and v not in all_v4:
                all_v4.append(v)
        for v in v6s:
            if v != "::1" and v not in all_v6:
                all_v6.append(v)
        interfaces.append(
            {
                "name": name,
                "description": name,
                "category": kind,
                "mac": mac_m.group(1).upper() if mac_m else "",
                "status": "up" if "UP" in flags else "down",
                "ipv4s": v4s,
                "ipv6s": v6s,
                "subnets": iface_nets,
                "gateways": [],
                "dns_servers": [],
            }
        )

    for gw_m in re.finditer(r"default\s+via\s+([0-9a-fA-F:.]+)", ip_route_out):
        gw = gw_m.group(1).strip()
        if gw not in gateways:
            gateways.append(gw)
    for line in resolv_out.splitlines():
        line = line.strip()
        if line.startswith("nameserver "):
            ns = line.split(None, 1)[1].strip()
            if ns not in dns_servers:
                dns_servers.append(ns)
        elif line.startswith(("search ", "domain ")):
            for dom in line.split()[1:]:
                if dom not in dns_suffixes:
                    dns_suffixes.append(dom)

    ssid = ""
    bssid = ""
    if "Connected to " in iw_link_out:
        bm = re.search(r"Connected to\s+([0-9a-fA-F:]{17})", iw_link_out)
        sm = re.search(r"(?m)^\s*SSID:\s*(.+)$", iw_link_out)
        bssid = bm.group(1).upper() if bm else ""
        ssid = sm.group(1).strip() if sm else ""

    return {
        "interfaces": interfaces,
        "ipv4_addresses": all_v4,
        "ipv6_addresses": all_v6,
        "subnets_cidr": subnets,
        "default_gateways": gateways,
        "dns_servers": dns_servers,
        "dns_suffixes": dns_suffixes,
        "dhcp_servers": [],
        "dhcp_leases": [],
        "wifi_link": {"connected": bool(ssid or bssid), "ssid": ssid, "bssid": bssid},
    }


def get_connected_wifi_ssid() -> str:
    """Best-effort read-only query of the host's currently associated Wi-Fi SSID."""
    sys_name = platform.system()
    try:
        if sys_name == "Windows" and shutil.which("netsh"):
            proc = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            if proc.returncode == 0:
                return parse_netsh_connected_ssid(proc.stdout)
        elif sys_name == "Linux":
            if shutil.which("iwgetid"):
                proc = subprocess.run(
                    ["iwgetid", "-r"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return proc.stdout.strip()
            if shutil.which("nmcli"):
                proc = subprocess.run(
                    ["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        if line.startswith("yes:"):
                            return line.split(":", 1)[1].strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return ""


def compute_network_signature(ctx: dict[str, Any]) -> str:
    """Compute stable SHA-256 network fingerprint for Network Change Detection & Auto-Profile Matching."""
    wifi_id = ctx.get("network_identity", {})
    ip_cfg = ctx.get("ip_configuration", {})
    dns = ctx.get("dns", {})
    raw = "|".join(
        [
            str(wifi_id.get("ssid", "")).strip(),
            str(wifi_id.get("bssid", "")).strip().upper(),
            ",".join(sorted(str(x) for x in ip_cfg.get("subnets_cidr", []))),
            ",".join(sorted(str(x) for x in ip_cfg.get("default_gateways", []))),
            ",".join(sorted(str(x) for x in dns.get("dns_suffixes", []))),
        ]
    )
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def collect_full_network_context(*, allow_subprocess: bool = True) -> dict[str, Any]:
    """Read comprehensive connected network identity, IPv4/IPv6, DNS, DHCP, and interface inventory."""
    hostname = socket.gethostname()
    fallback_ips: list[str] = []
    try:
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = str(info[4][0])
            if ip not in fallback_ips and not ip.startswith("127."):
                fallback_ips.append(ip)
    except OSError:
        pass

    sys_name = platform.system()
    wifi_details: dict[str, Any] = {
        "connected": False,
        "interface_name": "",
        "ssid": "",
        "bssid": "",
        "network_type": "",
        "radio_type": "",
        "authentication": "",
        "cipher": "",
        "channel": 0,
        "signal_percent": None,
    }
    ip_info: dict[str, Any] = {
        "interfaces": [],
        "ipv4_addresses": list(fallback_ips),
        "ipv6_addresses": [],
        "subnets_cidr": [],
        "default_gateways": [],
        "dns_servers": [],
        "dns_suffixes": [],
        "dhcp_servers": [],
        "dhcp_leases": [],
    }

    if allow_subprocess:
        try:
            if sys_name == "Windows":
                if shutil.which("netsh"):
                    p_wifi = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, text=True, timeout=4, check=False)
                    if p_wifi.returncode == 0:
                        wifi_details = parse_netsh_connected_interface_details(p_wifi.stdout or "")
                if shutil.which("ipconfig"):
                    p_ip = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=5, check=False)
                    if p_ip.returncode == 0:
                        parsed = parse_windows_ipconfig_all(p_ip.stdout or "")
                        if parsed["interfaces"] or parsed["ipv4_addresses"]:
                            ip_info = parsed
            elif sys_name == "Linux":
                ip_addr_out = ""
                ip_route_out = ""
                iw_out = ""
                if shutil.which("ip"):
                    ip_addr_out = subprocess.run(["ip", "addr"], capture_output=True, text=True, timeout=4, check=False).stdout or ""
                    ip_route_out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=4, check=False).stdout or ""
                resolv_path = Path("/etc/resolv.conf")
                resolv_out = resolv_path.read_text(encoding="utf-8", errors="ignore") if resolv_path.exists() else ""
                if shutil.which("iw"):
                    iw_out = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=4, check=False).stdout or ""
                parsed = parse_linux_network_info(
                    ip_addr_out=ip_addr_out,
                    ip_route_out=ip_route_out,
                    resolv_out=resolv_out,
                    iw_link_out=iw_out,
                )
                ip_info = parsed
                if parsed["wifi_link"]["connected"]:
                    wifi_details["connected"] = True
                    wifi_details["ssid"] = parsed["wifi_link"]["ssid"]
                    wifi_details["bssid"] = parsed["wifi_link"]["bssid"]
                elif shutil.which("nmcli"):
                    nm_out = subprocess.run(["nmcli", "-t", "-f", "active,ssid,bssid", "dev", "wifi"], capture_output=True, text=True, timeout=4, check=False).stdout or ""
                    for ln in nm_out.splitlines():
                        if ln.startswith("yes:"):
                            parts = ln.split(":", 2)
                            wifi_details["connected"] = True
                            wifi_details["ssid"] = parts[1] if len(parts) > 1 else ""
                            wifi_details["bssid"] = parts[2].replace("\\:", ":").upper() if len(parts) > 2 else ""
                            break
        except (OSError, subprocess.SubprocessError):
            pass

    if not ip_info["ipv4_addresses"] and fallback_ips:
        ip_info["ipv4_addresses"] = fallback_ips

    iface_summary: dict[str, int] = {"wifi": 0, "ethernet": 0, "vpn": 0, "virtual": 0}
    for iface in ip_info["interfaces"]:
        cat = str(iface.get("category", "ethernet"))
        iface_summary[cat] = iface_summary.get(cat, 0) + 1

    ctx: dict[str, Any] = {
        "hostname": hostname,
        "local_ipv4s": list(ip_info["ipv4_addresses"]),
        "connected_ssid": str(wifi_details.get("ssid", "")),
        "connected_bssid": str(wifi_details.get("bssid", "")),
        "network_identity": wifi_details,
        "ip_configuration": {
            "ipv4_addresses": ip_info["ipv4_addresses"],
            "ipv6_addresses": ip_info["ipv6_addresses"],
            "subnets_cidr": ip_info["subnets_cidr"],
            "default_gateways": ip_info["default_gateways"],
        },
        "dns": {
            "dns_servers": ip_info["dns_servers"],
            "dns_suffixes": ip_info["dns_suffixes"],
        },
        "dhcp": {
            "dhcp_servers": ip_info["dhcp_servers"],
            "dhcp_leases": ip_info["dhcp_leases"],
        },
        "interfaces": ip_info["interfaces"],
        "interface_summary": iface_summary,
    }
    ctx["network_signature"] = compute_network_signature(ctx)
    return ctx


def get_local_network_context() -> dict[str, Any]:
    """Read local connected network IP, hostname, and associated Wi-Fi SSID without active probes."""
    ctx = collect_full_network_context(allow_subprocess=True)
    return {
        "hostname": ctx["hostname"],
        "local_ipv4s": ctx["local_ipv4s"],
        "connected_ssid": ctx["connected_ssid"],
        "connected_bssid": ctx["connected_bssid"],
        "default_gateways": ctx["ip_configuration"]["default_gateways"],
        "subnets_cidr": ctx["ip_configuration"]["subnets_cidr"],
        "network_signature": ctx["network_signature"],
    }


def parse_arp_table_anomalies(arp_text: str) -> dict[str, Any]:
    """Inspect OS ARP table text read-only to detect multiple IPs mapping to duplicate dynamic MACs."""
    mac_to_ips: dict[str, list[str]] = {}
    for line in arp_text.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+(?:.*\s)?([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})", line)
        if not m:
            continue
        ip_str = m.group(1)
        mac = m.group(2).replace("-", ":").upper()
        if mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00") or ip_str.startswith(("224.", "239.", "255.")):
            continue
        mac_to_ips.setdefault(mac, []).append(ip_str)
    duplicates = {mac: ips for mac, ips in mac_to_ips.items() if len(set(ips)) > 1}
    return {"entries_count": sum(len(v) for v in mac_to_ips.values()), "duplicate_mac_bindings": duplicates}


def inspect_local_host_network_services(*, allow_subprocess: bool = True) -> dict[str, Any]:
    """Collect read-only host ARP/DNS/IPv6 state without transmitting spoofing or flood traffic."""
    sys_name = platform.system()
    arp_info: dict[str, Any] = {"entries_count": 0, "duplicate_mac_bindings": {}}
    ipv6_ra = False

    if allow_subprocess:
        if sys_name == "Windows" and shutil.which("arp"):
            p = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5, check=False)
            arp_info = parse_arp_table_anomalies(p.stdout or "")
            p6 = subprocess.run(["netsh", "interface", "ipv6", "show", "route"], capture_output=True, text=True, timeout=5, check=False)
            ipv6_ra = "router" in (p6.stdout or "").lower() or "::/0" in (p6.stdout or "")
        elif sys_name == "Linux":
            arp_file = Path("/proc/net/arp")
            if arp_file.exists():
                arp_info = parse_arp_table_anomalies(arp_file.read_text(encoding="utf-8", errors="ignore"))
            if shutil.which("ip"):
                p6 = subprocess.run(["ip", "-6", "route", "show"], capture_output=True, text=True, timeout=5, check=False)
                ipv6_ra = "ra" in (p6.stdout or "").lower() or "default" in (p6.stdout or "")

    return {
        "local_context": get_local_network_context(),
        "arp_inspection": arp_info,
        "ipv6_ra_observed": ipv6_ra,
    }


class BoundedNetworkProber:
    """Executes non-destructive, scope-checked, rate-limited TCP/DNS/TLS checks."""

    def __init__(self, guard: SafetyGuard, *, timeout_sec: float = 1.5) -> None:
        self.guard = guard
        self.timeout_sec = timeout_sec

    def probe_tcp_port(self, host: str, port: int, *, require_scope: bool = True) -> dict[str, Any]:
        self.guard.check_stop_procedure()
        if require_scope:
            self.guard.scope.assert_target_in_scope(host, kind="ip")
        self.guard.rate_limiter.acquire()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_sec)
        try:
            err = sock.connect_ex((host, port))
            return {"host": host, "port": port, "reachable": err == 0, "errno": err}
        except OSError as exc:
            return {"host": host, "port": port, "reachable": False, "error": str(exc)}
        finally:
            sock.close()

    def check_dns_resolution(self, fqdn: str) -> dict[str, Any]:
        self.guard.check_stop_procedure()
        self.guard.rate_limiter.acquire()
        try:
            answers = sorted({info[4][0] for info in socket.getaddrinfo(fqdn, None)})
            is_private = any(ipaddress.ip_address(ip).is_private for ip in answers)
            return {"fqdn": fqdn, "resolved": True, "ips": answers, "resolved_private_ip": is_private}
        except OSError as exc:
            return {"fqdn": fqdn, "resolved": False, "ips": [], "error": str(exc)}

    def inspect_tls_endpoint(
        self,
        host: str,
        port: int,
        *,
        ca_file: str | None = None,
        server_hostname: str | None = None,
        require_scope: bool = True,
    ) -> dict[str, Any]:
        """Verify TLS certificate trust and extract non-sensitive certificate metadata."""
        self.guard.check_stop_procedure()
        if require_scope:
            self.guard.scope.assert_target_in_scope(host, kind="ip")
        self.guard.rate_limiter.acquire()

        trusted_by_ca = False
        verify_error = ""
        cert_info: dict[str, Any] = {}

        # Step 1: Test strict certificate validation
        strict_ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
        strict_ctx.check_hostname = bool(server_hostname)
        try:
            with socket.create_connection((host, port), timeout=self.timeout_sec) as raw_sock:
                with strict_ctx.wrap_socket(raw_sock, server_hostname=server_hostname or host) as tls_sock:
                    trusted_by_ca = True
                    cert_info = dict(tls_sock.getpeercert() or {})
                    proto = tls_sock.version()
        except ssl.SSLCertVerificationError as exc:
            verify_error = str(exc)
            proto = ""
        except OSError as exc:
            return {"host": host, "port": port, "connected": False, "error": str(exc)}

        # Step 2: If verification failed, fetch raw cert metadata read-only for forensic evidence
        if not cert_info:
            obs_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            obs_ctx.check_hostname = False
            obs_ctx.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection((host, port), timeout=self.timeout_sec) as raw_sock:
                    with obs_ctx.wrap_socket(raw_sock, server_hostname=server_hostname or host) as tls_sock:
                        proto = tls_sock.version() or ""
                        der = tls_sock.getpeercert(binary_form=True)
                        if der:
                            from cryptography import x509

                            cert = x509.load_der_x509_certificate(der)
                            cert_info = {
                                "subject": cert.subject.rfc4514_string(),
                                "issuer": cert.issuer.rfc4514_string(),
                                "not_after": cert.not_valid_after_utc.isoformat(),
                                "self_signed": cert.subject == cert.issuer,
                            }
            except OSError:
                pass

        return {
            "host": host,
            "port": port,
            "connected": True,
            "trusted_by_ca": trusted_by_ca,
            "verify_error": verify_error,
            "tls_version": proto,
            "certificate": cert_info,
        }

    def check_captive_portal_security(
        self,
        portal_url: str,
        *,
        dns_probe_fqdn: str = "captive-check.example.com",
        transport: httpx.BaseTransport | None = None,
    ) -> dict[str, Any]:
        """Non-destructive read-only HTTP/HTTPS transport & pre-auth DNS check on a scoped captive portal."""
        self.guard.check_stop_procedure()
        self.guard.rate_limiter.acquire()
        http_only = portal_url.strip().lower().startswith("http://")
        dns_res = self.check_dns_resolution(dns_probe_fqdn)
        status_code = 0
        redirects_to_https = False
        try:
            with httpx.Client(timeout=self.timeout_sec, follow_redirects=False, transport=transport) as client:
                resp = client.get(portal_url)
                status_code = resp.status_code
                loc = resp.headers.get("location", "").lower()
                redirects_to_https = loc.startswith("https://")
        except Exception as exc:
            return {
                "url": portal_url,
                "reachable": False,
                "error": str(exc),
                "http_only": http_only,
                "dns_tunnel_possible_pre_auth": bool(dns_res.get("resolved")),
            }
        return {
            "url": portal_url,
            "reachable": True,
            "status_code": status_code,
            "http_only": http_only and not redirects_to_https,
            "dns_tunnel_possible_pre_auth": bool(dns_res.get("resolved")),
        }
