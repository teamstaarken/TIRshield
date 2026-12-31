from __future__ import annotations

"""
TIRad v1.0.0 Centralized Scope Validation Engine.

Guarantees:
  - Explicit deny/exclusion rules ALWAYS override allow rules.
  - Supports CIDRs, single IPs, IP ranges (start-end), and hostname wildcards.
  - Normalizes IPv4-mapped IPv6 addresses (::ffff:10.0.0.5 -> 10.0.0.5).
  - Extracts hosts from URLs (ldap://host:389), host:port, and [ipv6]:port inputs.
  - Re-validates DNS-resolved IPs and returns the validated IP to prevent DNS
    rebinding / scope-escape between check time and socket connection.
  - Fails closed when unconfigured, empty, or containing invalid scope files.
  - Exports timestamped, SHA-256-hashed audit evidence.
"""

import fnmatch
import hashlib
import ipaddress
import json
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
NetworkType = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPRange = Tuple[IPAddress, IPAddress]
DnsResolver = Callable[[str], List[str]]


class ScopeViolationError(PermissionError):
    """Raised when an active network operation targets an excluded or out-of-scope host."""

    def __init__(self, decision: "ScopeDecision") -> None:
        self.decision = decision
        super().__init__(
            f"Scope validation blocked target '{decision.target}' "
            f"(caller={decision.caller}, reason={decision.reason})"
        )


@dataclass
class ScopeDecision:
    target: str
    allowed: bool
    reason: str
    rule: str = ""
    caller: str = "unknown"
    normalized_host: str = ""
    resolved_ips: List[str] = field(default_factory=list)
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _normalize_ip(addr: IPAddress) -> IPAddress:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _extract_host(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
        return (parsed.hostname or "").strip().lower().rstrip(".")
    if s.startswith("[") and "]" in s:
        return s[1 : s.index("]")].strip().lower().rstrip(".")
    if s.count(":") == 1 and "/" not in s:
        host_part, maybe_port = s.split(":", 1)
        if maybe_port.isdigit():
            return host_part.strip().lower().rstrip(".")
    return s.lower().rstrip(".")


def _parse_ip_range(expr: str) -> Optional[IPRange]:
    if "-" not in expr or "/" in expr:
        return None
    parts = [p.strip() for p in expr.split("-", 1)]
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    try:
        start = _normalize_ip(ipaddress.ip_address(parts[0]))
        end = _normalize_ip(ipaddress.ip_address(parts[1]))
        if type(start) is not type(end) or int(start) > int(end):
            return None
        return (start, end)
    except ValueError:
        return None


def _default_dns_resolver(host: str) -> List[str]:
    ips: List[str] = []
    seen: set[str] = set()
    for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            norm = str(_normalize_ip(ipaddress.ip_address(raw_ip)))
        except ValueError:
            continue
        if norm not in seen:
            seen.add(norm)
            ips.append(norm)
    return ips


class ScopeEngine:
    """Centralized allowlist + exclusion/denylist validator with audit logging."""

    def __init__(
        self,
        scope_file: Optional[Path] = None,
        *,
        allowlist: Optional[Sequence[str]] = None,
        denylist: Optional[Sequence[str]] = None,
        max_hosts: Optional[int] = None,
        dns_resolver: Optional[DnsResolver] = None,
        require_resolved_ip_in_allowlist: bool = True,
        audit_max_entries: int = 5000,
    ) -> None:
        self.configured: bool = (
            scope_file is not None or allowlist is not None or denylist is not None
        )
        self.scope_file: Optional[Path] = Path(scope_file) if scope_file is not None else None
        self.allowlist_explicit: bool = (scope_file is not None) or (allowlist is not None)
        self.max_hosts: Optional[int] = max_hosts
        self._dns_resolver: DnsResolver = dns_resolver or _default_dns_resolver
        self.require_resolved_ip_in_allowlist: bool = require_resolved_ip_in_allowlist
        self._audit_max_entries: int = max(100, audit_max_entries)

        self.host_patterns: List[str] = []
        self.cidrs: List[NetworkType] = []
        self.ip_ranges: List[IPRange] = []

        self.exclude_host_patterns: List[str] = []
        self.exclude_cidrs: List[NetworkType] = []
        self.exclude_ip_ranges: List[IPRange] = []

        self.invalid_entries: List[str] = []
        self.audit_log: List[ScopeDecision] = []
        self._pinned_dns: Dict[str, set[str]] = {}
        self.rebinding_events: List[Dict[str, Any]] = []

        if self.scope_file is not None:
            if not self.scope_file.exists():
                self.invalid_entries.append(f"missing_scope_file:{self.scope_file}")
            else:
                for raw_line in self.scope_file.read_text(encoding="utf-8-sig", errors="replace").splitlines():
                    self._parse_rule_line(raw_line)

        for item in allowlist or []:
            self._add_rule(item, is_deny=False)
        for item in denylist or []:
            self._add_rule(item, is_deny=True)

    @classmethod
    def from_lists(
        cls,
        allowlist: Optional[Sequence[str]] = None,
        denylist: Optional[Sequence[str]] = None,
        max_hosts: Optional[int] = None,
        dns_resolver: Optional[DnsResolver] = None,
    ) -> "ScopeEngine":
        return cls(
            scope_file=None,
            allowlist=list(allowlist) if allowlist is not None else None,
            denylist=list(denylist) if denylist is not None else None,
            max_hosts=max_hosts,
            dns_resolver=dns_resolver,
        )

    @classmethod
    def merged(
        cls,
        base_scope: Optional["ScopeEngine"],
        allowlist: Optional[Sequence[str]] = None,
        denylist: Optional[Sequence[str]] = None,
        max_hosts: Optional[int] = None,
    ) -> Optional["ScopeEngine"]:
        if base_scope is None and not allowlist and not denylist:
            return None
        merged_allow: List[str] = []
        merged_deny: List[str] = []
        resolver: Optional[DnsResolver] = None
        eff_max = max_hosts

        if base_scope is not None:
            merged_allow.extend(str(c) for c in base_scope.cidrs)
            merged_allow.extend(f"{a}-{b}" for a, b in base_scope.ip_ranges)
            merged_allow.extend(base_scope.host_patterns)
            merged_deny.extend(str(c) for c in base_scope.exclude_cidrs)
            merged_deny.extend(f"{a}-{b}" for a, b in base_scope.exclude_ip_ranges)
            merged_deny.extend(base_scope.exclude_host_patterns)
            resolver = base_scope._dns_resolver
            if eff_max is None:
                eff_max = base_scope.max_hosts

        if allowlist:
            merged_allow.extend(str(x) for x in allowlist if str(x).strip())
        if denylist:
            merged_deny.extend(str(x) for x in denylist if str(x).strip())

        has_allow = (base_scope is not None and base_scope.allowlist_explicit) or bool(allowlist)
        merged = cls(
            scope_file=None,
            allowlist=merged_allow if has_allow else None,
            denylist=merged_deny,
            max_hosts=eff_max,
            dns_resolver=resolver,
        )
        if base_scope is not None and base_scope.invalid_entries:
            merged.invalid_entries.extend(base_scope.invalid_entries)
        return merged

    def _parse_rule_line(self, raw_line: str) -> None:
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            return
        low = line.lower()
        is_deny = False
        if line.startswith("!"):
            is_deny = True
            line = line[1:].strip()
        elif low.startswith("exclude:") or low.startswith("deny:"):
            is_deny = True
            line = line.split(":", 1)[1].strip()
        elif low.startswith("allow:"):
            is_deny = False
            line = line.split(":", 1)[1].strip()
        self._add_rule(line, is_deny=is_deny)

    def _add_rule(self, raw_entry: str, *, is_deny: bool) -> None:
        entry = str(raw_entry or "").split("#", 1)[0].strip()
        if not entry:
            return
        if not is_deny and entry.startswith("!"):
            is_deny = True
            entry = entry[1:].strip()
        if not entry:
            return
        if "://" in entry or (entry.startswith("[") and "]" in entry and "/" not in entry):
            entry = _extract_host(entry)
        elif entry.count(":") == 1 and "/" not in entry and "-" not in entry:
            host_part, maybe_port = entry.split(":", 1)
            if maybe_port.isdigit():
                entry = host_part.strip()

        ip_range = _parse_ip_range(entry)
        if ip_range is not None:
            (self.exclude_ip_ranges if is_deny else self.ip_ranges).append(ip_range)
            return

        try:
            net = ipaddress.ip_network(entry, strict=False)
            if isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128:
                mapped = _normalize_ip(net.network_address)
                if isinstance(mapped, ipaddress.IPv4Address):
                    net = ipaddress.ip_network(f"{mapped}/32", strict=False)
            (self.exclude_cidrs if is_deny else self.cidrs).append(net)
            return
        except ValueError:
            pass

        host_pat = entry.lower().rstrip(".")
        if not host_pat or any(ch.isspace() for ch in host_pat):
            self.invalid_entries.append(f"invalid_rule:{raw_entry}")
            return
        (self.exclude_host_patterns if is_deny else self.host_patterns).append(host_pat)

    def _match_ip(self, addr: IPAddress, *, deny: bool) -> Optional[str]:
        norm = _normalize_ip(addr)
        for net in (self.exclude_cidrs if deny else self.cidrs):
            if type(norm) is type(net.network_address) and norm in net:
                return f"{'deny' if deny else 'allow'}:cidr:{net}"
        for start, end in (self.exclude_ip_ranges if deny else self.ip_ranges):
            if type(norm) is type(start) and int(start) <= int(norm) <= int(end):
                return f"{'deny' if deny else 'allow'}:range:{start}-{end}"
        return None

    def _match_hostname(self, host: str, *, deny: bool) -> Optional[str]:
        for pat in (self.exclude_host_patterns if deny else self.host_patterns):
            if fnmatch.fnmatch(host, pat):
                return f"{'deny' if deny else 'allow'}:pattern:{pat}"
        return None

    def has_allow_rules(self) -> bool:
        return bool(self.cidrs or self.ip_ranges or self.host_patterns)

    def _record(self, decision: ScopeDecision) -> ScopeDecision:
        if len(self.audit_log) >= self._audit_max_entries:
            self.audit_log.pop(0)
        self.audit_log.append(decision)
        return decision

    def evaluate(
        self,
        host: str,
        *,
        resolve_dns: bool = False,
        caller: str = "unspecified",
        record_audit: bool = True,
    ) -> ScopeDecision:
        raw = str(host or "").strip()
        norm_host = _extract_host(raw)

        def _finish(allowed: bool, reason: str, rule: str = "", resolved: Optional[List[str]] = None) -> ScopeDecision:
            dec = ScopeDecision(
                target=raw,
                allowed=allowed,
                reason=reason,
                rule=rule,
                caller=caller,
                normalized_host=norm_host,
                resolved_ips=resolved or [],
            )
            return self._record(dec) if record_audit else dec

        if not norm_host:
            return _finish(False, "empty_target")
        if not self.configured:
            return _finish(False, "scope_not_configured")
        if self.allowlist_explicit and not self.has_allow_rules() and self.invalid_entries:
            return _finish(False, "invalid_or_missing_scope_configuration", self.invalid_entries[0])

        literal_ip: Optional[IPAddress] = None
        try:
            literal_ip = _normalize_ip(ipaddress.ip_address(norm_host))
        except ValueError:
            literal_ip = None

        # 1. Exclusion rules ALWAYS win (including embedded IPv4 in ::ffff:/6to4/Teredo).
        if literal_ip is not None:
            deny_hit = self._match_ip(literal_ip, deny=True)
            if deny_hit:
                return _finish(False, "matched_exclusion_rule", deny_hit, [str(literal_ip)])
            if isinstance(literal_ip, ipaddress.IPv6Address):
                emb = literal_ip.sixtofour or (literal_ip.teredo[1] if literal_ip.teredo else None)
                if emb is not None:
                    emb_deny = self._match_ip(emb, deny=True)
                    if emb_deny:
                        return _finish(False, "matched_exclusion_rule_embedded_ipv4", emb_deny, [str(literal_ip), str(emb)])
            deny_pat = self._match_hostname(str(literal_ip), deny=True)
            if deny_pat:
                return _finish(False, "matched_exclusion_pattern", deny_pat, [str(literal_ip)])
            if (literal_ip.is_unspecified or literal_ip.is_multicast or literal_ip.is_link_local) and not (
                self.allowlist_explicit and self._match_ip(literal_ip, deny=False)
            ):
                return _finish(False, "blocked_special_use_ip", "", [str(literal_ip)])
        else:
            deny_pat = self._match_hostname(norm_host, deny=True)
            if deny_pat:
                return _finish(False, "matched_exclusion_pattern", deny_pat)

        # 2. Literal IP allowlist check.
        if literal_ip is not None:
            if not self.allowlist_explicit:
                return _finish(True, "permitted_not_excluded", "default:no_allowlist_configured", [str(literal_ip)])
            if not self.has_allow_rules():
                return _finish(False, "empty_allowlist_fail_closed", "", [str(literal_ip)])
            allow_hit = self._match_ip(literal_ip, deny=False) or self._match_hostname(str(literal_ip), deny=False)
            if allow_hit:
                return _finish(True, "matched_allowlist_rule", allow_hit, [str(literal_ip)])
            return _finish(False, "outside_authorized_allowlist", "", [str(literal_ip)])

        # 3. Hostname check + optional DNS re-validation.
        allow_pat = self._match_hostname(norm_host, deny=False)
        resolved_ips: List[str] = []
        if resolve_dns:
            try:
                resolved_ips = [
                    str(_normalize_ip(ipaddress.ip_address(ip)))
                    for ip in (self._dns_resolver(norm_host) or [])
                ]
            except (OSError, ValueError):
                resolved_ips = []
            for rip in resolved_ips:
                rip_obj = _normalize_ip(ipaddress.ip_address(rip))
                deny_hit = self._match_ip(rip_obj, deny=True)
                if deny_hit:
                    return _finish(False, "resolved_ip_matched_exclusion_rule", deny_hit, resolved_ips)
                if isinstance(rip_obj, ipaddress.IPv6Address):
                    emb = rip_obj.sixtofour or (rip_obj.teredo[1] if rip_obj.teredo else None)
                    if emb is not None:
                        emb_deny = self._match_ip(emb, deny=True)
                        if emb_deny:
                            return _finish(False, "resolved_ip_matched_exclusion_rule", emb_deny, resolved_ips)
            if resolved_ips:
                curr_set = set(resolved_ips)
                prev_set = self._pinned_dns.get(norm_host)
                if prev_set is None:
                    self._pinned_dns[norm_host] = curr_set
                elif curr_set != prev_set:
                    self.rebinding_events.append({
                        "hostname": norm_host,
                        "previous_ips": sorted(prev_set),
                        "current_ips": sorted(curr_set),
                        "detected_at_utc": datetime.now(timezone.utc).isoformat(),
                    })
                    return _finish(False, "dns_rebinding_detected", "pin_mismatch", resolved_ips)

        if not self.allowlist_explicit:
            return _finish(True, "permitted_not_excluded", "default:no_allowlist_configured", resolved_ips)
        if not self.has_allow_rules():
            return _finish(False, "empty_allowlist_fail_closed", "", resolved_ips)

        has_ip_allow = bool(self.cidrs or self.ip_ranges)
        if resolve_dns:
            if not resolved_ips:
                if allow_pat and not has_ip_allow:
                    return _finish(True, "matched_allowlist_pattern", allow_pat, [])
                return _finish(False, "dns_resolution_failed_fail_closed", allow_pat or "", [])
            if has_ip_allow and (self.require_resolved_ip_in_allowlist or not allow_pat):
                for rip in resolved_ips:
                    if not self._match_ip(_normalize_ip(ipaddress.ip_address(rip)), deny=False):
                        return _finish(False, "resolved_ip_outside_authorized_allowlist", allow_pat or "", resolved_ips)
                return _finish(True, "resolved_ip_matched_allowlist", allow_pat or "allow:cidr_or_range", resolved_ips)
            if allow_pat:
                return _finish(True, "matched_allowlist_pattern", allow_pat, resolved_ips)
            return _finish(False, "outside_authorized_allowlist", "", resolved_ips)

        if allow_pat:
            return _finish(True, "matched_allowlist_pattern", allow_pat, [])
        if has_ip_allow:
            return _finish(False, "non_ip_hostname_blocked_under_ip_allowlist", "", [])
        return _finish(False, "outside_authorized_allowlist", "", [])

    def is_allowed(self, host: str, *, resolve_dns: bool = False, caller: str = "unspecified") -> bool:
        return self.evaluate(host, resolve_dns=resolve_dns, caller=caller).allowed

    def assert_allowed(self, host: str, *, resolve_dns: bool = True, caller: str = "unspecified") -> ScopeDecision:
        dec = self.evaluate(host, resolve_dns=resolve_dns, caller=caller)
        if not dec.allowed:
            raise ScopeViolationError(dec)
        return dec

    def resolve_and_validate(self, host: str, *, caller: str = "unspecified") -> Tuple[Optional[str], ScopeDecision]:
        dec = self.evaluate(host, resolve_dns=True, caller=caller)
        if not dec.allowed:
            return None, dec
        return (dec.resolved_ips[0] if dec.resolved_ips else dec.normalized_host), dec

    def filter_targets(
        self,
        targets: Iterable[str],
        *,
        max_hosts: Optional[int] = None,
        resolve_dns: bool = False,
        caller: str = "target_filter",
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        cap = max_hosts if max_hosts is not None else self.max_hosts
        permitted: List[str] = []
        blocked: List[Dict[str, Any]] = []
        for t in targets:
            if cap is not None and len(permitted) >= cap:
                dec = ScopeDecision(
                    target=str(t),
                    allowed=False,
                    reason=f"max_hosts_cap ({cap}) exceeded",
                    rule=f"cap:{cap}",
                    caller=caller,
                    normalized_host=_extract_host(str(t)),
                )
                self._record(dec)
                blocked.append({"target": str(t), "reason": dec.reason, "rule": dec.rule})
                continue
            dec = self.evaluate(str(t), resolve_dns=resolve_dns, caller=caller)
            if dec.allowed:
                permitted.append(str(t))
            else:
                blocked.append({"target": str(t), "reason": dec.reason, "rule": dec.rule})
        return permitted, blocked

    def audit_summary(self) -> Dict[str, Any]:
        allowed_cnt = sum(1 for d in self.audit_log if d.allowed)
        return {
            "configured": self.configured,
            "allowlist_explicit": self.allowlist_explicit,
            "allow_cidr_count": len(self.cidrs),
            "allow_range_count": len(self.ip_ranges),
            "allow_pattern_count": len(self.host_patterns),
            "deny_cidr_count": len(self.exclude_cidrs),
            "deny_range_count": len(self.exclude_ip_ranges),
            "deny_pattern_count": len(self.exclude_host_patterns),
            "invalid_entries": list(self.invalid_entries),
            "decisions_total": len(self.audit_log),
            "allowed_count": allowed_cnt,
            "blocked_count": len(self.audit_log) - allowed_cnt,
        }

    def export_audit_evidence(self, out_path: Path) -> Dict[str, Any]:
        payload = {
            "schema": "tirad.scope_audit.v1",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "summary": self.audit_summary(),
            "decisions": [d.to_dict() for d in self.audit_log],
        }
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        content_sha = hashlib.sha256(raw).hexdigest()
        payload["sha256"] = content_sha
        final_bytes = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(final_bytes)
        return {
            "path": str(out_p),
            "sha256": hashlib.sha256(final_bytes).hexdigest(),
            "content_sha256": content_sha,
            "generated_at_utc": payload["generated_at_utc"],
            "decisions_total": len(self.audit_log),
            "blocked_count": payload["summary"]["blocked_count"],
        }


def guard_network_target(
    host: str,
    scope: Optional[ScopeEngine],
    *,
    caller: str = "network_probe",
    require_scope: bool = True,
) -> Tuple[Optional[str], Optional[ScopeDecision]]:
    """
    Fail-closed pre-connect guard for every active TIRad probe.

    Standalone default sets `require_scope=True`: unconfigured live probes are
    always blocked rather than silently connecting.
    """
    if scope is None:
        if require_scope:
            return None, ScopeDecision(
                target=str(host),
                allowed=False,
                reason="scope_required_but_missing",
                caller=caller,
                normalized_host=_extract_host(str(host)),
            )
        return host, None
    return scope.resolve_and_validate(host, caller=caller)
