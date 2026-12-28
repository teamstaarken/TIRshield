"""Machine-enforced Rules of Engagement (RoE) scope validation (IPv4 + IPv6).

Exclusions ALWAYS override allowlists. Active assessment modes require explicit
authorization approval and a valid UTC time window.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml

from tirinfra.core.enums import ExecutionProfile, SkipReason, ZoneType
from tirinfra.core.models import ScopeDefinition
from tirinfra.core.security import canonical_json_bytes, sha256_bytes, validate_identifier

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass
class ScopeValidationResult:
    valid: bool
    scope: ScopeDefinition | None = None
    digest: str = ""
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    allowed_networks: list[IPNetwork] = field(default_factory=list)
    excluded_networks: list[IPNetwork] = field(default_factory=list)

    def _parse_ip(self, target_ip: str) -> IPAddress | None:
        try:
            return ipaddress.ip_address(target_ip.strip())
        except ValueError:
            return None

    def is_excluded(self, target_ip: str) -> bool:
        addr = self._parse_ip(target_ip)
        if addr is None:
            return True
        return any(addr in net for net in self.excluded_networks)

    def is_in_allowlist(self, target_ip: str) -> bool:
        addr = self._parse_ip(target_ip)
        if addr is None:
            return False
        return any(addr in net for net in self.allowed_networks)

    def is_target_authorized(self, target_ip: str) -> tuple[bool, SkipReason | None, str]:
        """Evaluate whether a target IP is permitted (exclusion always wins)."""
        addr = self._parse_ip(target_ip)
        if addr is None:
            return False, SkipReason.EXCLUDED_BY_SCOPE, f"Invalid IP address: {target_ip!r}"
        if any(addr in net for net in self.excluded_networks):
            return False, SkipReason.EXCLUDED_BY_SCOPE, f"Target {target_ip} matches explicit exclusion list"
        if not self.allowed_networks:
            return False, SkipReason.EXCLUDED_BY_SCOPE, "Scope defines no allowed IP/CIDR targets"
        if not any(addr in net for net in self.allowed_networks):
            return False, SkipReason.EXCLUDED_BY_SCOPE, f"Target {target_ip} is outside allowed CIDRs/IPs"
        return True, None, "Target authorized"

    def resolve_vlan_zone(self, target_ip: str) -> tuple[str, ZoneType]:
        """Map an IP address to its declared VLAN and ZoneType if declared in scope."""
        addr = self._parse_ip(target_ip)
        if addr is None or not self.scope:
            return "", ZoneType.UNKNOWN
        for vlan_id, info in self.scope.vlans.items():
            cidr = info.get("cidr", "")
            if not cidr:
                continue
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if addr in net:
                raw_zone = str(info.get("zone", "unknown")).lower()
                try:
                    zone = ZoneType(raw_zone)
                except ValueError:
                    zone = ZoneType.UNKNOWN
                return str(vlan_id), zone
        return "", ZoneType.UNKNOWN


def _parse_network(entry: str) -> IPNetwork:
    text = entry.strip()
    if "/" in text:
        return ipaddress.ip_network(text, strict=False)
    addr = ipaddress.ip_address(text)
    prefix = 32 if isinstance(addr, ipaddress.IPv4Address) else 128
    return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)


def _parse_iso_dt(value: str) -> datetime:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def compute_scope_digest(scope: ScopeDefinition) -> str:
    payload = scope.model_dump(mode="json")
    return sha256_bytes(canonical_json_bytes(payload))


def load_scope_file(path: Path) -> ScopeDefinition:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Scope file must be a YAML mapping object.")
    return ScopeDefinition.model_validate(raw)


def validate_scope(
    scope: ScopeDefinition,
    now_utc: datetime | None = None,
    requested_profile: ExecutionProfile | None = None,
) -> ScopeValidationResult:
    """Validate RoE scope syntax, CIDR overlap, authorization status, and active time window."""
    errors: list[str] = []
    warnings: list[str] = []
    allowed_nets: list[IPNetwork] = []
    excluded_nets: list[IPNetwork] = []
    profile = requested_profile or scope.profile

    try:
        validate_identifier(scope.engagement_id, "engagement_id")
    except ValueError as exc:
        errors.append(str(exc))

    if not scope.client_name.strip():
        errors.append("client_name is required.")
    if not scope.assessment_name.strip():
        errors.append("assessment_name is required.")

    for entry in [*scope.allowed_cidrs, *scope.allowed_ips]:
        try:
            net = _parse_network(entry)
            allowed_nets.append(net)
            if net.num_addresses > 65536 and profile != ExecutionProfile.PASSIVE:
                warnings.append(
                    f"Large CIDR {net} ({net.num_addresses} addresses) authorized; verify rate limits."
                )
            if net.is_global:
                warnings.append(
                    f"Public/global network {net} in scope; confirm written third-party authorization."
                )
        except ValueError as exc:
            errors.append(f"Invalid allowlist entry {entry!r}: {exc}")

    if not allowed_nets:
        errors.append("At least one valid entry in allowed_cidrs or allowed_ips is required.")

    for entry in scope.exclusions:
        try:
            excluded_nets.append(_parse_network(entry))
        except ValueError as exc:
            errors.append(f"Invalid exclusion entry {entry!r}: {exc}")

    for vlan_id, info in scope.vlans.items():
        cidr = info.get("cidr", "")
        if cidr:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                errors.append(f"Invalid VLAN {vlan_id!r} CIDR {cidr!r}: {exc}")

    for port in scope.ports:
        if not (1 <= port <= 65535):
            errors.append(f"Invalid port {port} in scope.ports.")

    # Authorization gate: mandatory for non-passive profiles
    now = now_utc or datetime.now(UTC)
    auth = scope.authorization
    if profile != ExecutionProfile.PASSIVE:
        if not auth.approved:
            errors.append(
                f"authorization.approved must be true before executing profile '{profile.value}'."
            )
        if not auth.ticket_id.strip():
            errors.append(
                f"authorization.ticket_id is required before executing profile '{profile.value}'."
            )
        if not auth.approved_by.strip():
            warnings.append("authorization.approved_by is empty; record approving signatory.")

    if auth.valid_from and auth.valid_until:
        try:
            start = _parse_iso_dt(auth.valid_from)
            end = _parse_iso_dt(auth.valid_until)
            if end <= start:
                errors.append("authorization.valid_until must be later than authorization.valid_from.")
            elif profile != ExecutionProfile.PASSIVE and not (start <= now <= end):
                errors.append(
                    f"Current time {now.isoformat()} is outside authorized window "
                    f"[{start.isoformat()} .. {end.isoformat()}]."
                )
        except ValueError as exc:
            errors.append(f"Invalid authorization date window: {exc}")
    elif profile != ExecutionProfile.PASSIVE:
        warnings.append("No authorization UTC start/end window specified; recommended for RoE enforcement.")

    if auth.signed_digest:
        unsigned = scope.model_copy(
            update={"authorization": scope.authorization.model_copy(update={"signed_digest": ""})}
        )
        computed = compute_scope_digest(unsigned)
        if computed != auth.signed_digest:
            errors.append("Scope integrity check failed: signed_digest does not match scope contents.")

    digest = compute_scope_digest(scope)
    return ScopeValidationResult(
        valid=not errors,
        scope=scope,
        digest=digest,
        errors=errors,
        warnings=warnings,
        allowed_networks=allowed_nets,
        excluded_networks=excluded_nets,
    )
