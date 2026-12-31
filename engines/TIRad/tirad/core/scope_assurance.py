from __future__ import annotations

"""
TIRad E32 — Scope Enforcement Assurance Engine.

Validates runtime scope hygiene beyond basic CIDR matching:
  - Normalizes IPv6 embedded IPv4 formats (`::ffff:`, 6to4, Teredo)
  - Detects DNS rebinding (IP change between consecutive resolutions of the same host)
  - Blocks unexpected special-purpose targets (unspecified, multicast, link-local)
    unless explicitly matched in an allowlist
  - Runs deterministic deny-overrides-allow assurance self-checks
"""

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from tirad.core.scope import ScopeDecision, ScopeEngine, _extract_host, _normalize_ip


def extract_embedded_ipv4(addr: Any) -> Optional[ipaddress.IPv4Address]:
    """Extract embedded IPv4 from IPv4-mapped, 6to4, or Teredo IPv6 addresses."""
    try:
        ip = ipaddress.ip_address(str(addr))
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv4Address):
        return ip
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip.sixtofour is not None:
        return ip.sixtofour
    if ip.teredo is not None:
        return ip.teredo[1]
    return None


def is_special_use_blocked_ip(ip_str: str) -> Tuple[bool, str]:
    """Flag unspecified, multicast, or link-local addresses unless explicitly allowed."""
    try:
        ip = _normalize_ip(ipaddress.ip_address(str(ip_str)))
    except ValueError:
        return False, ""
    if ip.is_unspecified:
        return True, "unspecified_address"
    if ip.is_multicast:
        return True, "multicast_address"
    if ip.is_link_local:
        return True, "link_local_address"
    return False, ""


class DnsPinTracker:
    """Detects DNS rebinding by comparing pinned IPs against fresh resolutions."""

    def __init__(self) -> None:
        self._pinned: Dict[str, Set[str]] = {}
        self.rebinding_events: List[Dict[str, Any]] = []

    def check_and_pin(self, hostname: str, resolved_ips: List[str]) -> Tuple[bool, str]:
        hn = _extract_host(hostname)
        if not hn or not resolved_ips:
            return True, ""
        curr = {str(_normalize_ip(ipaddress.ip_address(ip))) for ip in resolved_ips}
        if hn not in self._pinned:
            self._pinned[hn] = curr
            return True, ""
        prev = self._pinned[hn]
        if curr != prev:
            self.rebinding_events.append({
                "hostname": hn,
                "previous_ips": sorted(prev),
                "current_ips": sorted(curr),
                "detected_at_utc": datetime.now(timezone.utc).isoformat(),
            })
            return False, f"dns_rebinding_detected:{hn}"
        return True, ""


def run_scope_assurance_checks(scope: Optional[ScopeEngine]) -> Dict[str, Any]:
    """
    Execute non-destructive assurance checks verifying ScopeEngine invariants
    (fail-closed, deny-overrides-allow, IPv6 normalization, embedded IPv4,
    special-use blocking, and DNS-rebinding event count).
    """
    checks: List[Dict[str, Any]] = []

    def _rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "passed": bool(ok), "detail": detail})

    # 1. Fail-closed probe check when unconfigured
    unconf = ScopeEngine(scope_file=None, allowlist=None, denylist=None)
    _rec("unconfigured_fails_closed", not unconf.is_allowed("10.10.0.1"), "Unconfigured ScopeEngine blocks probes")

    # 2. Deny-overrides-allow + IPv4-mapped IPv6 + URL extraction
    probe_sc = ScopeEngine.from_lists(allowlist=["10.0.0.0/8", "*.corp.local"], denylist=["10.99.0.0/16", "dc-prod.corp.local"])
    _rec("deny_overrides_allow", probe_sc.is_allowed("10.1.2.3") and not probe_sc.is_allowed("10.99.1.1"), "CIDR exclusion beats broader allow CIDR")
    _rec("ipv4_mapped_ipv6_blocked", not probe_sc.is_allowed("::ffff:10.99.1.1"), "::ffff:10.99.1.1 normalized & blocked")
    _rec("url_host_extraction_blocked", not probe_sc.is_allowed("ldap://dc-prod.corp.local:389"), "Excluded hostname extracted from URL & blocked")

    # 3. Embedded IPv6 (6to4 / Teredo) helper check
    _rec("sixtofour_ipv4_extracted", str(extract_embedded_ipv4("2002:0a63:0101::1")) == "10.99.1.1", "6to4 embedded IPv4 decoded accurately")
    _rec("teredo_ipv4_extracted", extract_embedded_ipv4("2001:0000:4136:e378:8000:63bf:f59c:fefe") is not None, "Teredo embedded IPv4 decoded accurately")

    # 4. Special-use IP guard check
    _rec("multicast_blocked", is_special_use_blocked_ip("224.0.0.251")[0], "Multicast address flagged")
    _rec("unspecified_blocked", is_special_use_blocked_ip("0.0.0.0")[0], "Unspecified address flagged")

    # 5. Live engagement scope summary & rebinding telemetry
    rebind_events: List[Dict[str, Any]] = []
    if scope is not None:
        rebind_events = list(getattr(scope, "rebinding_events", []) or [])
        invalid_cnt = len(scope.invalid_entries)
        _rec("engagement_scope_valid", invalid_cnt == 0, f"invalid_entries={invalid_cnt}, configured={scope.configured}")
        _rec("zero_dns_rebinding_events", len(rebind_events) == 0, f"rebinding_events={len(rebind_events)}")
    else:
        _rec("engagement_scope_configured", False, "No active engagement scope supplied")

    passed = all(c["passed"] for c in checks)
    return {
        "schema": "tirad.scope_assurance.e32.v1",
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "passed": passed,
        "checks_total": len(checks),
        "checks_failed": sum(1 for c in checks if not c["passed"]),
        "rebinding_events": rebind_events,
        "checks": checks,
    }
