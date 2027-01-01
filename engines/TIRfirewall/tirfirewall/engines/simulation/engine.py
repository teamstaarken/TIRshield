"""Configuration-based Policy Simulation Engine (Module M29).

Allows an analyst to test a hypothetical flow (src IP, dst IP, protocol, port,
ingress zone/interface, optional user/app) against normalized rules, NAT, and routes.
Clearly distinguishes simulated decisions from live packet delivery!
"""

from __future__ import annotations

import ipaddress

from tirfirewall.core.constants import ANY_TOKENS, SimulationOutcome
from tirfirewall.core.finding import PolicySimulationResult
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.resolver import (
    PortInterval,
    address_set_covers,
    expand_addresses,
    expand_services,
    service_set_covers,
)


def _best_route(dst_ip: str, norm: NormalizedFirewallConfig) -> str | None:
    try:
        ip_obj = ipaddress.ip_address(dst_ip)
    except ValueError:
        return None
    best_prefix = -1
    best_desc: str | None = None
    for rt in norm.routes:
        if not rt.enabled:
            continue
        try:
            net = ipaddress.ip_network(rt.destination, strict=False)
        except ValueError:
            continue
        if net.version == ip_obj.version and ip_obj in net and net.prefixlen > best_prefix:
            best_prefix = net.prefixlen
            best_desc = f"{rt.destination} via {rt.gateway or 'connected'} ({rt.interface or rt.zone or 'n/a'})"
    return best_desc


def simulate_flow(
    norm: NormalizedFirewallConfig,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    port: int,
    ingress_zone: str | None = None,
    egress_zone: str | None = None,
    user: str | None = None,
    application: str | None = None,
    dst_is_post_nat: bool | None = None,
) -> PolicySimulationResult:
    """Simulate firewall decision for a single hypothetical packet flow (IPv4/IPv6)."""
    nat_mode = "post_nat" if dst_is_post_nat else (
        "pre_nat" if norm.asset.nat_policy_order.value == "pre_nat_dest" else "post_nat_or_vendor_default"
    )
    query = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol.lower(),
        "port": port,
        "ingress_zone": ingress_zone,
        "egress_zone": egress_zone,
        "user": user,
        "application": application,
        "dst_nat_perspective": nat_mode,
    }
    reasons: list[str] = []

    if not norm.rules:
        return PolicySimulationResult(
            query=query,
            outcome=SimulationOutcome.INDETERMINATE.value,
            reasons=["No firewall security rules are present in the normalized configuration."],
        )

    # Check DNAT match (pre-NAT dest lookup)
    matched_nat: str | None = None
    translated_dst: str | None = None
    eff_dst = dst_ip
    for nr in norm.nat_rules:
        if not nr.enabled or nr.nat_type.lower() not in ("dnat", "vip", "static"):
            continue
        if any(dst_ip == od.split("/")[0] for od in nr.original_destination):
            matched_nat = f"{nr.rule_id} ({nr.name})"
            translated_dst = nr.translated_destination[0] if nr.translated_destination else None
            reasons.append(f"Matched NAT rule {matched_nat}: {dst_ip} -> {translated_dst} (order={norm.asset.nat_policy_order.value}).")
            if translated_dst and norm.asset.nat_policy_order.value in ("post_nat_dest", "mapped_vs_real"):
                eff_dst = translated_dst.split("/")[0]
            break

    matched_route = _best_route(eff_dst, norm)
    if matched_route:
        reasons.append(f"Longest-prefix route match: {matched_route}.")

    q_src = expand_addresses([src_ip], {})
    q_dst = expand_addresses([eff_dst], {})
    q_svc = expand_services([f"{protocol.lower()}/{port}"], {})
    q_iv = PortInterval(protocol.lower(), port, port)

    for rule in sorted(norm.rules, key=lambda r: r.order):
        if not rule.enabled:
            continue
        if ingress_zone and rule.source_zones:
            sz_l = {z.lower() for z in rule.source_zones}
            if not (sz_l & ANY_TOKENS) and ingress_zone.lower() not in sz_l:
                continue
        if egress_zone and rule.destination_zones:
            dz_l = {z.lower() for z in rule.destination_zones}
            if not (dz_l & ANY_TOKENS) and egress_zone.lower() not in dz_l:
                continue

        r_src = expand_addresses(rule.source_addresses, norm.address_objects)
        r_dst = expand_addresses(rule.destination_addresses, norm.address_objects)
        r_svc = expand_services(rule.services, norm.service_objects)

        if r_src.is_dynamic or r_dst.is_dynamic or r_src.unresolved or r_dst.unresolved:
            reasons.append(
                f"Rule {rule.rule_id} ({rule.name}) contains FQDN/dynamic/unresolved address objects "
                f"(src_dyn={r_src.is_dynamic}, dst_dyn={r_dst.is_dynamic}, unresolved={r_src.unresolved + r_dst.unresolved}); "
                "cannot reliably evaluate match statically."
            )
            return PolicySimulationResult(
                query=query, outcome=SimulationOutcome.INDETERMINATE.value,
                matched_rule_id=rule.rule_id, matched_rule_name=rule.name,
                matched_nat_rule=matched_nat, matched_route=matched_route,
                translated_destination=translated_dst, reasons=reasons,
            )

        src_ok = address_set_covers(r_src, q_src)
        dst_ok = address_set_covers(r_dst, q_dst)
        svc_ok = service_set_covers(r_svc, q_svc) or any(iv.covers(q_iv) for iv in r_svc.intervals)
        if rule.source_negated:
            src_ok = not src_ok
        if rule.destination_negated:
            dst_ok = not dst_ok
        if rule.service_negated:
            svc_ok = not svc_ok

        if src_ok and dst_ok and svc_ok:
            # Verify explicit user / application match when caller supplies them (bug fix!)
            if rule.user_identities and user:
                allowed_u = {u.lower() for u in rule.user_identities}
                if not (allowed_u & ANY_TOKENS) and user.lower() not in allowed_u:
                    reasons.append(f"Rule {rule.rule_id} skipped: user '{user}' not in allowed identities {rule.user_identities}.")
                    continue
            if rule.applications and not any(a.lower() in ANY_TOKENS for a in rule.applications) and application:
                allowed_a = {a.lower() for a in rule.applications}
                if application.lower() not in allowed_a:
                    reasons.append(f"Rule {rule.rule_id} skipped: app '{application}' not in allowed applications {rule.applications}.")
                    continue

            # Conditional check: identity, schedule, or App-ID restriction
            is_cond = False
            if rule.user_identities and not user:
                reasons.append(f"Rule {rule.rule_id} requires user identity {rule.user_identities}; supply --user to resolve.")
                is_cond = True
            if rule.applications and not any(a.lower() in ANY_TOKENS for a in rule.applications) and not application:
                reasons.append(f"Rule {rule.rule_id} restricts applications {rule.applications}; supply --app to resolve.")
                is_cond = True
            if rule.schedule and rule.schedule.lower() not in ("always", "permanent"):
                reasons.append(f"Rule {rule.rule_id} is time-scheduled ('{rule.schedule}').")
                is_cond = True

            if is_cond:
                outcome = SimulationOutcome.CONDITIONAL.value
            elif rule.action == "allow" and matched_nat:
                outcome = SimulationOutcome.NAT_TRANSLATED.value
            elif rule.action == "allow":
                outcome = SimulationOutcome.ALLOWED.value
            else:
                outcome = SimulationOutcome.DENIED.value
            reasons.append(f"First matching rule: {rule.rule_id} ({rule.name}), action={rule.action}, order={rule.order}.")
            return PolicySimulationResult(
                query=query, outcome=outcome,
                matched_rule_id=rule.rule_id, matched_rule_name=rule.name,
                matched_nat_rule=matched_nat, matched_route=matched_route,
                translated_destination=translated_dst, reasons=reasons,
            )

    reasons.append("No explicit rule matched; implicit vendor default-deny assumed (verify intra-zone defaults manually).")
    return PolicySimulationResult(
        query=query, outcome=SimulationOutcome.DENIED.value,
        matched_nat_rule=matched_nat, matched_route=matched_route,
        translated_destination=translated_dst, reasons=reasons,
    )
