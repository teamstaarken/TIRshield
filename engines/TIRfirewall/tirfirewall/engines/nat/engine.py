"""Dedicated NAT Security Assessment Engine (Gap 3 / Module M26).

Covers static NAT, dynamic NAT, DNAT, SNAT, port forwarding, NAT shadowing,
NAT overlap, overly broad mappings, NAT-to-management exposure, hairpin NAT,
NAT ↔ security-policy mismatch correlation, and IPv4/IPv6 translation notes.
"""

from __future__ import annotations

from tirfirewall.core.constants import ANY_TOKENS, MANAGEMENT_PORTS, RiskDomain, Severity, ZoneCategory
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.engine import _zone_categories
from tirfirewall.engines.rulebase.resolver import expand_services, matching_ports


def _mk(
    norm: NormalizedFirewallConfig,
    check_id: str,
    title: str,
    severity: Severity,
    target: str,
    obs: str,
    ev: str,
    impact: str,
    rec: str,
    cwe: str = "CWE-284",
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M26",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        asset_ip=norm.asset.management_ip,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.RULEBASE,
        cwe=cwe,
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact="Unintended inbound exposure or broken audit attribution via misconfigured address translation.",
        recommendation=rec,
        remediation_priority="P0 - Emergency" if severity == Severity.CRITICAL else (
            "P1 - Immediate" if severity == Severity.HIGH else "P2 - Scheduled"
        ),
        metadata={"nat_policy_order": norm.asset.nat_policy_order.value},
    )


def analyze_nat_security(norm: NormalizedFirewallConfig) -> list[Finding]:
    """Deep NAT analysis correlated against security policies & management ports."""
    findings: list[Finding] = []
    if not norm.nat_rules:
        return findings

    seen_dnat_ext: dict[tuple[str, str], str] = {}
    seen_mappings: dict[str, str] = {}

    for nr in norm.nat_rules:
        if not nr.enabled:
            continue
        ntype = nr.nat_type.lower()
        orig_svc_str = ",".join(nr.original_service) or "any"
        trans_svc_str = ",".join(nr.translated_service) or "any"
        svc_exp = expand_services(nr.original_service or ["any"], norm.service_objects)
        mgmt_hits = matching_ports(svc_exp, MANAGEMENT_PORTS)

        # NAT-001: Management port exposed via DNAT/VIP/static NAT
        if ntype in ("dnat", "vip", "static", "port-forward") and mgmt_hits and not svc_exp.is_any:
            findings.append(_mk(
                norm, "NAT-001", f"NAT Exposes Management Service ({nr.name})", Severity.CRITICAL,
                f"nat_mgmt:{nr.rule_id}",
                f"NAT rule '{nr.name}' ({ntype}) forwards management port(s) {', '.join(mgmt_hits)} to {nr.translated_destination}.",
                f"orig_dst={nr.original_destination}, trans_dst={nr.translated_destination}, svc={orig_svc_str}, nat_order={norm.asset.nat_policy_order.value}",
                "Publishes sensitive administrative ports directly across the NAT boundary.",
                "Remove public management port-forwards immediately; use MFA VPN + dedicated OOB management.",
            ))

        # NAT-002: Static 1:1 / All-port inbound NAT
        if ntype in ("dnat", "vip", "static") and (svc_exp.is_any or any(s.lower() in ANY_TOKENS for s in nr.original_service)):
            findings.append(_mk(
                norm, "NAT-002", f"Overly Broad Static/All-Port NAT Mapping ({nr.name})", Severity.HIGH,
                f"nat_broad:{nr.rule_id}",
                f"NAT rule '{nr.name}' translates all ports/services ({orig_svc_str}) to {nr.translated_destination}.",
                f"nat_type={ntype}, orig_dst={nr.original_destination}, trans_dst={nr.translated_destination}",
                "Any new listening port on the internal host becomes externally reachable if policy permits.",
                "Replace 1:1 all-port NAT with explicit port-specific translation.",
            ))

        # NAT-003: Hairpin NAT detection (same source and dest zone)
        if nr.source_zones and nr.destination_zones and set(nr.source_zones) == set(nr.destination_zones):
            findings.append(_mk(
                norm, "NAT-003", f"Hairpin NAT Rule Detected ({nr.name})", Severity.LOW,
                f"nat_hairpin:{nr.rule_id}",
                f"NAT rule '{nr.name}' reflects traffic within the same zone ({nr.source_zones}).",
                f"src_zones={nr.source_zones}, dst_zones={nr.destination_zones}, orig={nr.original_destination}, trans={nr.translated_destination}",
                "Hairpin NAT obscures original client source IPs in backend logs and complicates segmentation.",
                "Use split-horizon internal DNS to resolve internal hosts directly where possible.",
                cwe="CWE-778",
            ))

        # NAT-004: NAT shadowing / duplicate external VIP+port
        if ntype in ("dnat", "vip", "static"):
            for od in nr.original_destination:
                key = (od.lower(), orig_svc_str.lower())
                if key in seen_dnat_ext:
                    findings.append(_mk(
                        norm, "NAT-004", f"Overlapping / Shadowed NAT Mapping ({nr.name} vs {seen_dnat_ext[key]})", Severity.MEDIUM,
                        f"nat_shadow:{nr.rule_id}",
                        f"NAT rule '{nr.name}' overlaps external mapping {key} already declared by '{seen_dnat_ext[key]}'.",
                        f"Earlier={seen_dnat_ext[key]}, Later={nr.name}, external={od}:{orig_svc_str}",
                        "NAT shadowing causes unpredictable translation precedence or orphaned rules.",
                        "Consolidate or remove duplicate/overlapping external NAT mappings.",
                        cwe="CWE-1059",
                    ))
                else:
                    seen_dnat_ext[key] = nr.name
            for td in nr.translated_destination:
                if td in seen_mappings and seen_mappings[td] != nr.name:
                    findings.append(_mk(
                        norm, "NAT-005", f"Multiple External NATs Target Same Internal Host ({td})", Severity.INFORMATIONAL,
                        f"nat_multi_ext:{td}",
                        f"Internal host '{td}' is targeted by both '{seen_mappings[td]}' and '{nr.name}'.",
                        f"target={td}, rules=[{seen_mappings[td]}, {nr.name}]",
                        "May indicate unnecessary duplicate exposure or legacy cutover residue.",
                        "Verify whether both public NAT mappings remain required.",
                    ))
                seen_mappings[td] = nr.name

        # NAT-006: NAT ↔ Security-Policy mismatch correlation
        if ntype in ("dnat", "vip", "static") and nr.translated_destination:
            trans_targets = {t.lower() for t in nr.translated_destination}
            orig_targets = {o.lower() for o in nr.original_destination}
            matched_policy = False
            for rule in norm.rules:
                if not rule.enabled or rule.action != "allow":
                    continue
                rdst = {d.lower() for d in rule.destination_addresses}
                if (rdst & trans_targets) or (rdst & orig_targets) or (nr.name.lower() in rdst) or bool(rdst & ANY_TOKENS):
                    matched_policy = True
                    break
            if not matched_policy and norm.rules:
                findings.append(_mk(
                    norm, "NAT-006", f"Orphaned / Unmatched Inbound NAT Rule ({nr.name})", Severity.LOW,
                    f"nat_orphan:{nr.rule_id}",
                    f"Inbound NAT '{nr.name}' translates {nr.original_destination} -> {nr.translated_destination} ({trans_svc_str}), but no matching active allow policy was correlated (NAT order: {norm.asset.nat_policy_order.value}).",
                    f"nat={nr.rule_id}, orig={nr.original_destination}, trans={nr.translated_destination}",
                    "Stale NAT entries increase risk of accidental exposure if a broad policy is later added.",
                    "Confirm business requirement; retire unused NAT mappings through change control.",
                    cwe="CWE-1059",
                ))

        # NAT-007: Broad SNAT masquerade hiding internal source attribution
        if ntype in ("snat", "masquerade", "pool") and any(z in _zone_categories(nr.source_zones, norm) for z in (ZoneCategory.INTERNAL, ZoneCategory.DMZ)):
            if any(o.lower() in ANY_TOKENS for o in nr.original_source):
                findings.append(_mk(
                    norm, "NAT-007", f"Overly Broad Source NAT Hides Internal Attribution ({nr.name})", Severity.LOW,
                    f"nat_snat_broad:{nr.rule_id}",
                    f"Source NAT rule '{nr.name}' translates broad/ANY internal sources.",
                    f"nat_type={ntype}, orig_src={nr.original_source}, trans_src={nr.translated_source}",
                    "Backend servers and SIEM lose real internal client IP attribution without session-start NAT logs.",
                    "Enable NAT translation start/end logging and scope SNAT strictly to outbound internet traffic.",
                    cwe="CWE-778",
                ))

    # NAT-008: IPv6 translation check note when IPv6 active alongside NAT
    if norm.ipv6_enabled_on_interfaces:
        findings.append(_mk(
            norm, "NAT-008", "Verify IPv6 / NAT64 Translation Security Parity", Severity.INFORMATIONAL,
            "nat64_parity",
            "IPv6 is enabled alongside IPv4 NAT rules; verify that NAT64/NPTv6 translations enforce equivalent security policies.",
            "ipv6_enabled_on_interfaces=True, nat_rules_present=True",
            "Security controls applied only to IPv4 NAT may be bypassed over native or translated IPv6 paths.",
            "Audit IPv6 routing/NAT64 policies for parity with IPv4 ingress/egress controls.",
        ))

    return findings
