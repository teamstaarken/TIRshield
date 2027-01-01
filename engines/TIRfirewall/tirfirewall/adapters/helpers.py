"""Shared helper utilities for vendor adapters (zone classification, asset IDs, defaults)."""

from __future__ import annotations

import hashlib
import re

from tirfirewall.core.constants import (
    CRITICAL_ZONE_HINTS,
    DMZ_ZONE_HINTS,
    GUEST_ZONE_HINTS,
    MGMT_ZONE_HINTS,
    OT_ZONE_HINTS,
    UNTRUST_ZONE_HINTS,
    VPN_ZONE_HINTS,
    ZoneCategory,
)


def make_asset_id(vendor: str, hostname: str, raw_sha256: str, override: str | None = None) -> str:
    if override:
        return override
    slug = re.sub(r"[^a-zA-Z0-9_-]", "-", f"{vendor[:4]}-{hostname}").strip("-").lower()
    h = hashlib.sha256(f"{vendor}|{hostname}|{raw_sha256[:16]}".encode()).hexdigest()[:6]
    return f"{slug[:24]}-{h}"


def classify_zone_category(name: str, role: str | None = None) -> ZoneCategory:
    low = f"{name} {role or ''}".lower()
    tokens = re.split(r"[^a-z0-9]+", low)
    if any(h in tokens or h in low for h in UNTRUST_ZONE_HINTS):
        return ZoneCategory.UNTRUST
    if any(h in tokens or h in low for h in DMZ_ZONE_HINTS):
        return ZoneCategory.DMZ
    if any(h in tokens or h in low for h in MGMT_ZONE_HINTS):
        return ZoneCategory.MANAGEMENT
    if any(h in tokens or h in low for h in GUEST_ZONE_HINTS):
        return ZoneCategory.GUEST
    if any(h in tokens or h in low for h in OT_ZONE_HINTS):
        return ZoneCategory.OT
    if any(h in tokens or h in low for h in VPN_ZONE_HINTS):
        return ZoneCategory.VPN
    if any(h in tokens or h in low for h in CRITICAL_ZONE_HINTS):
        return ZoneCategory.CRITICAL
    if any(t in ("lan", "trust", "inside", "internal", "corp", "user", "users", "office") for t in tokens):
        return ZoneCategory.INTERNAL
    return ZoneCategory.UNKNOWN


def split_tokens(value: str) -> list[str]:
    """Split CLI quoted or whitespace-separated token lists safely."""
    tokens: list[str] = []
    for m in re.finditer(r'"([^"]*)"|\'([^\']*)\'|(\S+)', value.strip()):
        tok = m.group(1) if m.group(1) is not None else (m.group(2) if m.group(2) is not None else m.group(3))
        if tok:
            tokens.append(tok)
    return tokens


def cidr_from_ip_mask(ip_str: str, mask_str: str) -> str:
    """Convert '192.168.1.0' + '255.255.255.0' to '192.168.1.0/24' safely."""
    import ipaddress

    try:
        net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
        return str(net)
    except ValueError:
        return f"{ip_str}/{mask_str}"


def parse_int_safe(val: str | None) -> int | None:
    if val is None:
        return None
    m = re.search(r"-?\d+", str(val))
    return int(m.group(0)) if m else None
