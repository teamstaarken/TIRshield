"""Fail-closed scope allowlist, SSRF guard, and offline egress enforcer."""

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlparse

from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import OfflinePolicy, ScopeRuleType
from tirai.domain.exceptions import OfflinePolicyError, ScopeViolationError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
ResolverFn = Callable[[str, int], list[str]]

# Always denied — cloud instance metadata and link-local control-plane endpoints.
_HARD_DENY_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
)


def _system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def _parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _matches_rule(rule: ScopeRule, host: str, port: int, path: str, ips: list[IPAddress]) -> bool:
    pattern = rule.pattern.strip().lower()
    if rule.rule_type == ScopeRuleType.HOST_EXACT:
        return host == pattern
    if rule.rule_type == ScopeRuleType.HOST_SUFFIX:
        suffix = pattern if pattern.startswith(".") else f".{pattern}"
        return host == pattern.lstrip(".") or host.endswith(suffix)
    if rule.rule_type == ScopeRuleType.PORT:
        try:
            return port == int(pattern)
        except ValueError:
            return False
    if rule.rule_type == ScopeRuleType.PATH_PREFIX:
        normalized_prefix = pattern if pattern.startswith("/") else f"/{pattern}"
        return path.startswith(normalized_prefix)
    if rule.rule_type == ScopeRuleType.CIDR:
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
        return any(ip in network for ip in ips)
    return False


class DefaultScopeGuard:
    """Enforces target allowlists, DNS-resolved SSRF checks, and offline policy."""

    def __init__(self, resolver: ResolverFn | None = None) -> None:
        self._resolver = resolver or _system_resolver

    def check_target(self, target: TargetSpec, offline_policy: OfflinePolicy) -> list[str]:
        parsed = urlparse(target.base_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeViolationError(f"Unsupported URL scheme: {scheme!r}")
        if parsed.username or parsed.password:
            raise ScopeViolationError("Embedded credentials in target URL are forbidden")
        if not parsed.hostname:
            raise ScopeViolationError(f"Target URL missing hostname: {target.base_url!r}")

        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port or (443 if scheme == "https" else 80)
        path = (parsed.path or "/").lower()

        resolved_ips = self._resolve_ips(host, port)
        ip_objs = [ip for ip in (_parse_ip(r) for r in resolved_ips) if ip is not None]
        if not ip_objs:
            raise ScopeViolationError(f"Host {host!r} did not resolve to any valid IP address")

        # 1. Hard-denied control-plane/metadata addresses can NEVER be overridden.
        for ip in ip_objs:
            for denied_net in _HARD_DENY_NETWORKS:
                if ip in denied_net:
                    raise ScopeViolationError(
                        f"Resolved IP {ip} is blocked by mandatory SSRF protection ({denied_net})"
                    )

        # 2. Explicit deny rules always take precedence over allow rules.
        deny_rules = [r for r in target.scope_rules if not r.allow]
        for rule in deny_rules:
            if _matches_rule(rule, host, port, path, ip_objs):
                raise ScopeViolationError(
                    f"Target blocked by explicit deny rule: {rule.rule_type}={rule.pattern}"
                )

        allow_rules = [r for r in target.scope_rules if r.allow]
        explicit_cidr_allows = [r for r in allow_rules if r.rule_type == ScopeRuleType.CIDR]
        host_or_cidr_allows = [
            r
            for r in allow_rules
            if r.rule_type
            in (ScopeRuleType.HOST_EXACT, ScopeRuleType.HOST_SUFFIX, ScopeRuleType.CIDR)
        ]

        # 3. Enforce offline/egress policy across ALL resolved IPs.
        for ip in ip_objs:
            self._enforce_offline_policy(ip, host, offline_policy, explicit_cidr_allows)

        # 4. Enforce explicit allowlist semantics.
        if host_or_cidr_allows and not any(
            _matches_rule(r, host, port, path, ip_objs) for r in host_or_cidr_allows
        ):
            raise ScopeViolationError(
                f"Target host {host!r} does not match any configured scope allow rule"
            )
        port_allows = [r for r in allow_rules if r.rule_type == ScopeRuleType.PORT]
        if port_allows and not any(
            _matches_rule(r, host, port, path, ip_objs) for r in port_allows
        ):
            raise ScopeViolationError(f"Target port {port} is outside configured scope allow rules")
        path_allows = [r for r in allow_rules if r.rule_type == ScopeRuleType.PATH_PREFIX]
        if path_allows and not any(
            _matches_rule(r, host, port, path, ip_objs) for r in path_allows
        ):
            raise ScopeViolationError(
                f"Target path {path!r} is outside configured scope allow rules"
            )

        if offline_policy == OfflinePolicy.APPROVED_EGRESS and any(
            ip.is_global for ip in ip_objs
        ) and not host_or_cidr_allows:
            raise ScopeViolationError(
                "External targets under approved_egress require an explicit host or CIDR allow rule"
            )

        return [str(ip) for ip in ip_objs]

    def _resolve_ips(self, host: str, port: int) -> list[str]:
        literal = _parse_ip(host)
        if literal is not None:
            return [str(literal)]
        try:
            return self._resolver(host, port)
        except OSError as exc:
            raise ScopeViolationError(f"Failed to resolve target host {host!r}: {exc}") from exc

    def _enforce_offline_policy(
        self,
        ip: IPAddress,
        host: str,
        offline_policy: OfflinePolicy,
        explicit_cidr_allows: list[ScopeRule],
    ) -> None:
        if offline_policy == OfflinePolicy.OFFLINE_STRICT:
            if not ip.is_loopback:
                raise OfflinePolicyError(
                    f"offline_strict allows loopback targets only; rejected {host!r} ({ip})"
                )
            return

        if offline_policy == OfflinePolicy.LOCAL_ONLY:
            if ip.is_loopback:
                return
            if ip.is_private and any(
                _matches_rule(rule, host, 0, "/", [ip]) for rule in explicit_cidr_allows
            ):
                return
            if ip.is_private:
                raise ScopeViolationError(
                    f"Private IP {ip} requires an explicit CIDR allow rule under local_only"
                )
            raise OfflinePolicyError(
                f"local_only forbids non-local target {host!r} ({ip})"
            )

        # APPROVED_EGRESS: private non-loopback IPs still require explicit CIDR allowlist.
        if ip.is_private and not ip.is_loopback and not any(
            _matches_rule(rule, host, 0, "/", [ip]) for rule in explicit_cidr_allows
        ):
            raise ScopeViolationError(
                f"Private IP {ip} requires an explicit CIDR allow rule (SSRF safeguard)"
            )
