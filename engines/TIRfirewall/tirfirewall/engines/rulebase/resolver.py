"""Cycle-safe object/service expander and exact CIDR/port-interval set algebra."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from tirfirewall.core.constants import ANY_TOKENS
from tirfirewall.core.models import AddressObject, ServiceObject

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Well-known service name -> (protocol, port_range) mappings
KNOWN_SERVICES: dict[str, tuple[str, int, int]] = {
    "http": ("tcp", 80, 80),
    "https": ("tcp", 443, 443),
    "ssh": ("tcp", 22, 22),
    "telnet": ("tcp", 23, 23),
    "ftp": ("tcp", 21, 21),
    "tftp": ("udp", 69, 69),
    "dns": ("udp", 53, 53),
    "smtp": ("tcp", 25, 25),
    "smtps": ("tcp", 465, 465),
    "pop3": ("tcp", 110, 110),
    "imap": ("tcp", 143, 143),
    "snmp": ("udp", 161, 161),
    "ntp": ("udp", 123, 123),
    "ldap": ("tcp", 389, 389),
    "ldaps": ("tcp", 636, 636),
    "smb": ("tcp", 445, 445),
    "rdp": ("tcp", 3389, 3389),
    "syslog": ("udp", 514, 514),
    "mysql": ("tcp", 3306, 3306),
    "mssql": ("tcp", 1433, 1433),
    "postgres": ("tcp", 5432, 5432),
    "winrm": ("tcp", 5985, 5986),
    "vnc": ("tcp", 5900, 5900),
    "ping": ("icmp", 0, 0),
    "icmp": ("icmp", 0, 65535),
    "all_icmp": ("icmp", 0, 65535),
    "junos-https": ("tcp", 443, 443),
    "junos-http": ("tcp", 80, 80),
    "junos-ssh": ("tcp", 22, 22),
    "junos-telnet": ("tcp", 23, 23),
    "junos-rdp": ("tcp", 3389, 3389),
    "junos-dns-udp": ("udp", 53, 53),
    "application-default": ("app-default", 0, 65535),
}


@dataclass
class ExpandedAddressSet:
    is_any: bool = False
    is_dynamic: bool = False
    networks: list[IPNetwork] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    truncated: bool = False
    cycle_detected: bool = False


@dataclass
class PortInterval:
    protocol: str  # tcp | udp | icmp | ip | any | app-default
    start: int
    end: int

    def covers(self, other: PortInterval) -> bool:
        if self.protocol in ("any", "ip"):
            return True
        if other.protocol in ("any", "ip"):
            return False
        if self.protocol != other.protocol and self.protocol != "tcp/udp":
            return False
        return self.start <= other.start and self.end >= other.end

    def overlaps(self, other: PortInterval) -> bool:
        if self.protocol in ("any", "ip") or other.protocol in ("any", "ip"):
            return True
        if self.protocol != other.protocol and "tcp/udp" not in (self.protocol, other.protocol):
            return False
        return not (self.end < other.start or other.end < self.start)


@dataclass
class ExpandedServiceSet:
    is_any: bool = False
    is_app_default: bool = False
    intervals: list[PortInterval] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    cycle_detected: bool = False


def _parse_network_token(token: str) -> IPNetwork | None:
    t = token.strip()
    if not t:
        return None
    if "-" in t and "/" not in t:
        parts = t.split("-", 1)
        try:
            start = ipaddress.ip_address(parts[0].strip())
            end = ipaddress.ip_address(parts[1].strip())
            nets = list(ipaddress.summarize_address_range(start, end))  # type: ignore[arg-type]
            if len(nets) == 1 and isinstance(nets[0], (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                return nets[0]
            return None
        except ValueError:
            return None
    try:
        return ipaddress.ip_network(t, strict=False)
    except ValueError:
        return None


def expand_addresses(
    tokens: list[str],
    objects: dict[str, AddressObject],
    max_depth: int = 32,
    max_items: int = 50_000,
) -> ExpandedAddressSet:
    """Recursively expand nested address groups with cycle and item-count guards."""
    result = ExpandedAddressSet()
    visited_path: set[str] = set()
    emitted = 0

    def _visit(name: str, depth: int) -> None:
        nonlocal emitted
        if emitted >= max_items:
            result.truncated = True
            return
        if depth > max_depth:
            result.truncated = True
            return
        clean = name.strip()
        if not clean:
            return
        if clean.lower() in ANY_TOKENS:
            result.is_any = True
            return
        if clean in visited_path:
            result.cycle_detected = True
            return

        # Direct IP/CIDR check first
        direct = _parse_network_token(clean)
        if direct is not None:
            if (direct.version == 4 and direct.prefixlen == 0) or (direct.version == 6 and direct.prefixlen == 0):
                result.is_any = True
            result.networks.append(direct)
            emitted += 1
            return

        obj = objects.get(clean)
        if obj is None:
            result.unresolved.append(clean)
            if any(h in clean.lower() for h in ("fqdn", "dynamic", "geo", "country", ".com", ".net", ".org")):
                result.is_dynamic = True
            return

        if obj.obj_type == "any":
            result.is_any = True
            return
        if obj.obj_type in ("fqdn", "dynamic", "geography", "wildcard"):
            result.is_dynamic = True
            result.unresolved.append(clean)
            return

        visited_path.add(clean)
        try:
            for val in obj.values:
                if val.lower() in ANY_TOKENS:
                    result.is_any = True
                    continue
                net = _parse_network_token(val)
                if net is not None:
                    if net.prefixlen == 0:
                        result.is_any = True
                    result.networks.append(net)
                    emitted += 1
                else:
                    # Handle ranges summarizing to multiple CIDRs
                    if "-" in val and "/" not in val:
                        parts = val.split("-", 1)
                        try:
                            s_ip = ipaddress.ip_address(parts[0].strip())
                            e_ip = ipaddress.ip_address(parts[1].strip())
                            for n in ipaddress.summarize_address_range(s_ip, e_ip):  # type: ignore[arg-type]
                                result.networks.append(n)
                                emitted += 1
                                if emitted >= max_items:
                                    result.truncated = True
                                    return
                            continue
                        except ValueError:
                            pass
                    result.unresolved.append(val)
            for member in obj.members:
                _visit(member, depth + 1)
        finally:
            visited_path.discard(clean)

    for tok in tokens:
        _visit(tok, 0)
    if not tokens:
        result.unresolved.append("<empty>")
    return result


def _parse_port_token(proto: str, port_str: str) -> list[PortInterval]:
    out: list[PortInterval] = []
    ps = port_str.strip().lower()
    if not ps or ps in ANY_TOKENS:
        out.append(PortInterval(proto, 0, 65535))
        return out
    for part in ps.split(","):
        p = part.strip()
        if not p:
            continue
        if p in KNOWN_SERVICES:
            _, s, e = KNOWN_SERVICES[p]
            out.append(PortInterval(proto, s, e))
            continue
        m_range = re.fullmatch(r"(\d+)\s*-\s*(\d+)", p)
        if m_range:
            s, e = int(m_range.group(1)), int(m_range.group(2))
            if 0 <= s <= e <= 65535:
                out.append(PortInterval(proto, s, e))
            continue
        if p.isdigit():
            val = int(p)
            if 0 <= val <= 65535:
                out.append(PortInterval(proto, val, val))
    return out


def expand_services(
    tokens: list[str],
    objects: dict[str, ServiceObject],
    max_depth: int = 32,
) -> ExpandedServiceSet:
    """Recursively expand service objects/groups into normalized protocol/port intervals."""
    res = ExpandedServiceSet()
    visited: set[str] = set()

    def _visit(name: str, depth: int) -> None:
        if depth > max_depth:
            return
        clean = name.strip()
        low = clean.lower()
        if not clean:
            return
        if low in ANY_TOKENS or low in ("ip", "ip/any", "all_tcp_udp", "tcp/any", "udp/any", "tcp/0-65535", "udp/0-65535", "0-65535"):
            res.is_any = True
            res.intervals.append(PortInterval("any", 0, 65535))
            return
        if low == "application-default":
            res.is_app_default = True
            return
        if clean in visited:
            res.cycle_detected = True
            return

        if "/" in low and clean not in objects:
            proto, port_part = low.split("/", 1)
            proto = proto.strip()
            if proto in ("any", "ip") and port_part.strip() in ANY_TOKENS:
                res.is_any = True
                res.intervals.append(PortInterval("any", 0, 65535))
                return
            parsed = _parse_port_token(proto, port_part)
            if parsed:
                res.intervals.extend(parsed)
                if any(iv.start == 0 and iv.end == 65535 for iv in parsed):
                    if proto in ("any", "ip"):
                        res.is_any = True
                return

        if low in KNOWN_SERVICES:
            proto, s, e = KNOWN_SERVICES[low]
            res.intervals.append(PortInterval(proto, s, e))
            return

        if low in ("tcp", "udp", "sctp"):
            res.intervals.append(PortInterval(low, 0, 65535))
            return

        if low.isdigit():
            val = int(low)
            res.intervals.append(PortInterval("tcp/udp", val, val))
            return

        obj = objects.get(clean)
        if obj is None:
            res.unresolved.append(clean)
            return
        if obj.obj_type == "any":
            res.is_any = True
            res.intervals.append(PortInterval("any", 0, 65535))
            return

        visited.add(clean)
        try:
            proto = (obj.protocol or "tcp").lower()
            if obj.dst_ports:
                for p in obj.dst_ports:
                    res.intervals.extend(_parse_port_token(proto, p))
            elif obj.obj_type == "service":
                if proto in ("any", "ip", "tcp/udp/sctp"):
                    res.is_any = True
                    res.intervals.append(PortInterval("any", 0, 65535))
                else:
                    res.intervals.append(PortInterval(proto, 0, 65535))
            for member in obj.members:
                _visit(member, depth + 1)
        finally:
            visited.discard(clean)

    for t in tokens:
        _visit(t, 0)
    return res


def address_set_covers(sup: ExpandedAddressSet, sub: ExpandedAddressSet) -> bool:
    """Return True if `sup` provably covers every address represented by `sub`."""
    if sup.is_any:
        return True
    if sub.is_any or sub.is_dynamic or sub.unresolved:
        return False
    if not sub.networks or not sup.networks:
        return False
    for sn in sub.networks:
        covered = any(
            pn.version == sn.version and sn.subnet_of(pn)  # type: ignore[arg-type]
            for pn in sup.networks
        )
        if not covered:
            return False
    return True


def address_sets_overlap(a: ExpandedAddressSet, b: ExpandedAddressSet) -> bool:
    if a.is_any or b.is_any:
        return True
    for na in a.networks:
        for nb in b.networks:
            if na.version == nb.version and na.overlaps(nb):  # type: ignore[arg-type]
                return True
    return False


def service_set_covers(sup: ExpandedServiceSet, sub: ExpandedServiceSet) -> bool:
    if sup.is_any:
        return True
    if sub.is_any or sub.unresolved or sub.is_app_default:
        return False
    if not sub.intervals or not sup.intervals:
        return False
    for si in sub.intervals:
        if not any(pi.covers(si) for pi in sup.intervals):
            return False
    return True


def service_sets_overlap(a: ExpandedServiceSet, b: ExpandedServiceSet) -> bool:
    if a.is_any or b.is_any:
        return True
    for ia in a.intervals:
        for ib in b.intervals:
            if ia.overlaps(ib):
                return True
    return False


def max_network_width(addr_set: ExpandedAddressSet) -> int:
    """Return largest IP host count represented (used for broadness/RB-003 checks)."""
    if addr_set.is_any:
        return 2**32
    best = 0
    for net in addr_set.networks:
        best = max(best, net.num_addresses)
    return best


def matching_ports(svc_set: ExpandedServiceSet, port_map: dict[int, str]) -> list[str]:
    """Return names of ports from `port_map` reachable under `svc_set`."""
    if svc_set.is_any:
        return sorted(set(port_map.values()))
    hits: set[str] = set()
    for iv in svc_set.intervals:
        if iv.protocol == "icmp":
            continue
        for port, label in port_map.items():
            if iv.start <= port <= iv.end:
                hits.add(label)
    return sorted(hits)
