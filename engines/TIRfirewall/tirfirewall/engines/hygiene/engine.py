"""Unused, duplicate, empty & mergeable firewall object/rule hygiene engine (Nipper/NSPM-class).

Purely read-only analysis over `NormalizedFirewallConfig`; never mutates configurations.
"""

from __future__ import annotations

from typing import Any

from tirfirewall.core.constants import ANY_TOKENS
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.resolver import expand_addresses, expand_services


def _collect_object_refs(norm: NormalizedFirewallConfig) -> tuple[set[str], set[str]]:
    """Collect every address and service object name referenced directly or via nested groups."""
    used_addr: set[str] = set()
    used_svc: set[str] = set()

    def _walk_addr(name: str, seen: set[str]) -> None:
        if name in seen or name not in norm.address_objects:
            return
        seen.add(name)
        used_addr.add(name)
        for m in norm.address_objects[name].members:
            _walk_addr(m, seen)

    def _walk_svc(name: str, seen: set[str]) -> None:
        if name in seen or name not in norm.service_objects:
            return
        seen.add(name)
        used_svc.add(name)
        for m in norm.service_objects[name].members:
            _walk_svc(m, seen)

    for r in norm.rules:
        for a in (*r.source_addresses, *r.destination_addresses):
            _walk_addr(a, set())
        for s in r.services:
            _walk_svc(s, set())
    for nr in norm.nat_rules:
        for a in (*nr.original_source, *nr.original_destination, *nr.translated_source, *nr.translated_destination):
            _walk_addr(a, set())
        for s in (*nr.original_service, *nr.translated_service):
            _walk_svc(s, set())
    return used_addr, used_svc


def analyze_hygiene(norm: NormalizedFirewallConfig) -> dict[str, Any]:
    """Identify unused, empty, duplicate objects and mergeable/duplicate rules."""
    used_addr, used_svc = _collect_object_refs(norm)

    # 1. Unused address & service objects
    unused_addr = sorted(
        name for name, obj in norm.address_objects.items()
        if name not in used_addr and obj.obj_type != "any" and name.lower() not in ANY_TOKENS
    )
    unused_svc = sorted(
        name for name, obj in norm.service_objects.items()
        if name not in used_svc and obj.obj_type != "any" and name.lower() not in ANY_TOKENS
    )

    # 2. Empty groups / valueless objects
    empty_addr = sorted(
        name for name, obj in norm.address_objects.items()
        if obj.obj_type == "group" and not obj.members and not obj.values
    )
    empty_svc = sorted(
        name for name, obj in norm.service_objects.items()
        if obj.obj_type == "group" and not obj.members and not obj.dst_ports
    )

    # 3. Duplicate address objects (different names resolving to identical sorted CIDRs!)
    addr_by_sig: dict[tuple[str, ...], list[str]] = {}
    for name, obj in norm.address_objects.items():
        if obj.obj_type in ("fqdn", "dynamic", "geography", "any"):
            continue
        exp = expand_addresses([name], norm.address_objects)
        if exp.networks and not exp.unresolved and not exp.cycle_detected:
            sig = tuple(sorted({str(n) for n in exp.networks}))
            addr_by_sig.setdefault(sig, []).append(name)
    duplicate_addr = [
        {"resolved_values": list(sig), "object_names": sorted(names)}
        for sig, names in addr_by_sig.items()
        if len(names) >= 2
    ]

    # 4. Duplicate service objects (identical expanded protocol/port intervals!)
    svc_by_sig: dict[tuple[tuple[str, int, int], ...], list[str]] = {}
    for name, svc_obj in norm.service_objects.items():
        if svc_obj.obj_type == "any":
            continue
        exp_s = expand_services([name], norm.service_objects)
        if exp_s.intervals and not exp_s.unresolved and not exp_s.cycle_detected:
            sig_s = tuple(sorted({(iv.protocol, iv.start, iv.end) for iv in exp_s.intervals}))
            svc_by_sig.setdefault(sig_s, []).append(name)
    duplicate_svc = [
        {"resolved_intervals": [f"{p}:{s}-{e}" for p, s, e in sig], "object_names": sorted(names)}
        for sig, names in svc_by_sig.items()
        if len(names) >= 2
    ]

    # 5. Mergeable rules (same policy_table, zones, action, logging, profiles & differing in EXACTLY 1 of src/dst/svc!)
    mergeable_rules: list[dict[str, Any]] = []
    enabled_rules = [r for r in norm.rules if r.enabled]
    for i in range(len(enabled_rules)):
        a = enabled_rules[i]
        for j in range(i + 1, len(enabled_rules)):
            b = enabled_rules[j]
            if (
                a.policy_table != b.policy_table
                or a.action != b.action
                or a.logging_enabled != b.logging_enabled
                or a.source_negated != b.source_negated
                or a.destination_negated != b.destination_negated
                or a.service_negated != b.service_negated
                or a.security_profiles != b.security_profiles
                or sorted(a.source_zones) != sorted(b.source_zones)
                or sorted(a.destination_zones) != sorted(b.destination_zones)
                or a.schedule != b.schedule
            ):
                continue
            same_src = sorted(a.source_addresses) == sorted(b.source_addresses)
            same_dst = sorted(a.destination_addresses) == sorted(b.destination_addresses)
            same_svc = sorted(a.services) == sorted(b.services)
            diff_dims = [dim for dim, same in (("source", same_src), ("destination", same_dst), ("service", same_svc)) if not same]
            if len(diff_dims) == 1:
                mergeable_rules.append({
                    "rule_a": f"{a.rule_id} ({a.name})",
                    "rule_b": f"{b.rule_id} ({b.name})",
                    "merge_dimension": diff_dims[0],
                    "action": a.action,
                    "suggestion": (
                        f"Consider merging rules '{a.name}' and '{b.name}' along '{diff_dims[0]}' "
                        "(validate no intervening opposite-action rule changes precedence before merging)."
                    ),
                })

    # Exact duplicate rules (differing in 0 dimensions)
    duplicate_rules: list[dict[str, Any]] = []
    seen_rule_sig: dict[tuple[Any, ...], str] = {}
    for r in enabled_rules:
        sig_r = (
            r.policy_table, r.action,
            tuple(sorted(r.source_zones)), tuple(sorted(r.destination_zones)),
            tuple(sorted(r.source_addresses)), tuple(sorted(r.destination_addresses)),
            tuple(sorted(r.services)), r.source_negated, r.destination_negated, r.service_negated,
        )
        if sig_r in seen_rule_sig:
            duplicate_rules.append({
                "earlier_rule": seen_rule_sig[sig_r],
                "duplicate_rule": f"{r.rule_id} ({r.name})",
            })
        else:
            seen_rule_sig[sig_r] = f"{r.rule_id} ({r.name})"

    return {
        "summary": {
            "unused_address_objects": len(unused_addr),
            "unused_service_objects": len(unused_svc),
            "empty_address_groups": len(empty_addr),
            "empty_service_groups": len(empty_svc),
            "duplicate_address_sets": len(duplicate_addr),
            "duplicate_service_sets": len(duplicate_svc),
            "duplicate_rules": len(duplicate_rules),
            "mergeable_rule_pairs": len(mergeable_rules),
        },
        "unused_address_objects": unused_addr,
        "unused_service_objects": unused_svc,
        "empty_address_groups": empty_addr,
        "empty_service_groups": empty_svc,
        "duplicate_address_objects": duplicate_addr,
        "duplicate_service_objects": duplicate_svc,
        "duplicate_rules": duplicate_rules,
        "mergeable_rule_pairs": mergeable_rules[:100],
        "disclaimer": "Review business justification, rule precedence, and HA/DR context via change control before removing or merging objects/rules.",
    }
