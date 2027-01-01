"""Deep firewall rulebase security assessment & optimization engine (RB-001 through RB-028)."""

from __future__ import annotations

from datetime import UTC, datetime

from tirfirewall.core.constants import (
    ANY_TOKENS,
    INSECURE_PLAINTEXT_PORTS,
    MANAGEMENT_PORTS,
    RISKY_DATABASE_PORTS,
    RISKY_EGRESS_PORTS,
    RiskDomain,
    RuleUsageStatus,
    Severity,
    ZoneCategory,
)
from tirfirewall.core.finding import (
    Finding,
    OptimizationRecommendation,
    RuleUsageAssessment,
)
from tirfirewall.core.models import FirewallRule, NormalizedFirewallConfig
from tirfirewall.engines.rulebase.resolver import (
    ExpandedAddressSet,
    ExpandedServiceSet,
    address_set_covers,
    address_sets_overlap,
    expand_addresses,
    expand_services,
    matching_ports,
    max_network_width,
    service_set_covers,
    service_sets_overlap,
)


def _zone_categories(zone_names: list[str], norm: NormalizedFirewallConfig) -> set[ZoneCategory]:
    zmap = {z.name.lower(): z.category for z in norm.zones}
    cats: set[ZoneCategory] = set()
    for zn in zone_names:
        low = zn.lower()
        if low in ANY_TOKENS:
            cats.add(ZoneCategory.UNTRUST)
            cats.add(ZoneCategory.INTERNAL)
        elif low in zmap:
            cats.add(zmap[low])
        else:
            if any(h in low for h in ("wan", "untrust", "outside", "ext", "inet")):
                cats.add(ZoneCategory.UNTRUST)
            elif "dmz" in low:
                cats.add(ZoneCategory.DMZ)
            elif any(h in low for h in ("mgmt", "admin", "oob")):
                cats.add(ZoneCategory.MANAGEMENT)
            elif "guest" in low:
                cats.add(ZoneCategory.GUEST)
            elif any(h in low for h in ("db", "pci", "core", "prod")):
                cats.add(ZoneCategory.CRITICAL)
            elif any(h in low for h in ("ot", "ics", "scada", "iot")):
                cats.add(ZoneCategory.OT)
            elif any(h in low for h in ("lan", "trust", "inside", "corp")):
                cats.add(ZoneCategory.INTERNAL)
    return cats


def _zones_cover(sup: list[str], sub: list[str]) -> bool:
    sup_l = {z.lower() for z in sup}
    sub_l = {z.lower() for z in sub}
    if not sup_l or sup_l & ANY_TOKENS:
        return True
    if not sub_l or sub_l & ANY_TOKENS:
        return False
    return sub_l.issubset(sup_l)


def _zones_overlap(a: list[str], b: list[str]) -> bool:
    al = {z.lower() for z in a}
    bl = {z.lower() for z in b}
    if not al or not bl or (al & ANY_TOKENS) or (bl & ANY_TOKENS):
        return True
    return bool(al & bl)


def _mk(
    norm: NormalizedFirewallConfig,
    check_id: str,
    title: str,
    severity: Severity,
    rule: FirewallRule | None,
    target: str,
    obs: str,
    evidence: str,
    impact: str,
    biz_impact: str,
    rec: str,
    cwe: str = "CWE-284",
    cis: list[str] | None = None,
    prio: str = "P2 - Scheduled",
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M06",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        asset_ip=norm.asset.management_ip,
        target=target,
        rule_id=rule.rule_id if rule else None,
        severity=severity,
        risk_domain=RiskDomain.RULEBASE,
        cwe=cwe,
        cis_references=cis or [],
        nist_800_41_references=["NIST SP 800-41 Sec 4.1"],
        observation=obs,
        technical_evidence=evidence,
        security_impact=impact,
        business_impact=biz_impact,
        recommendation=rec,
        remediation_priority=prio,
    )


def analyze_rulebase(
    norm: NormalizedFirewallConfig,
) -> tuple[list[Finding], list[OptimizationRecommendation], list[RuleUsageAssessment]]:
    """Run deep rulebase analysis (RB-001..RB-028), NAT correlation, usage & optimization."""
    findings: list[Finding] = []
    opts: list[OptimizationRecommendation] = []
    usages: list[RuleUsageAssessment] = []

    if norm.asset.assessment_profile.value == "waf":
        return findings, opts, usages
    if not norm.rules:
        return findings, opts, usages

    now = datetime.now(UTC)
    expanded_cache: list[tuple[FirewallRule, ExpandedAddressSet, ExpandedAddressSet, ExpandedServiceSet]] = []
    seen_tables: dict[str, list[tuple[FirewallRule, ExpandedAddressSet, ExpandedAddressSet, ExpandedServiceSet]]] = {}
    has_ipv6_rules = False
    has_default_deny: dict[str, bool] = {}

    for rule in norm.rules:
        if rule.ip_version in ("ipv6", "dual"):
            has_ipv6_rules = True
        src_exp = expand_addresses(rule.source_addresses, norm.address_objects)
        dst_exp = expand_addresses(rule.destination_addresses, norm.address_objects)
        svc_exp = expand_services(rule.services, norm.service_objects)
        expanded_cache.append((rule, src_exp, dst_exp, svc_exp))
        seen_tables.setdefault(rule.policy_table, [])

        # Track cyclic object references (DoS/config integrity)
        if src_exp.cycle_detected or dst_exp.cycle_detected or svc_exp.cycle_detected:
            findings.append(_mk(
                norm, "RB-019", "Cyclic Nested Object Group Detected", Severity.MEDIUM, rule,
                f"cycle:{rule.rule_id}",
                f"Rule '{rule.name}' references a cyclic nested address or service group.",
                rule.raw_snippet or rule.name,
                "Group expansion aborted safely to prevent resource exhaustion; rule scope may behave unpredictably.",
                "Audit accuracy and policy predictability are degraded.",
                "Remove circular references inside nested address/service groups and verify effective rule membership.",
                cwe="CWE-674",
            ))

        # RB-010: Disabled rules
        if not rule.enabled:
            findings.append(_mk(
                norm, "RB-010", f"Disabled Firewall Rule Retained ({rule.name})", Severity.LOW, rule,
                f"disabled:{rule.rule_id}",
                f"Rule ID '{rule.rule_id}' ({rule.name}) is disabled and retained in policy table '{rule.policy_table}'.",
                rule.raw_snippet or f"rule_id={rule.rule_id}, enabled=False",
                "Stale disabled rules increase rulebase clutter and risk accidental re-enablement.",
                "Operational overhead and higher likelihood of policy administration mistakes.",
                "Validate business need; archive and remove obsolete disabled rules via change control.",
                cwe="CWE-1059",
                prio="P3 - Backlog",
            ))
            opts.append(OptimizationRecommendation(
                rule_id=rule.rule_id,
                category="review_unused",
                current_condition="Rule is disabled in active policy table",
                recommended_improvement="Confirm retirement and remove via documented change control",
                expected_benefit="Reduce policy complexity and accidental re-enablement risk",
                confidence="medium",
            ))
            continue

        # Track explicit default deny per policy table
        if rule.action == "deny" and src_exp.is_any and dst_exp.is_any and svc_exp.is_any:
            has_default_deny[rule.policy_table] = True

        # Nuanced Rule Usage Assessment (never recommend blind deletion solely from hit=0!)
        if not rule.hit_count_available or rule.hit_count is None:
            usages.append(RuleUsageAssessment(
                rule_id=rule.rule_id, rule_name=rule.name,
                status=RuleUsageStatus.NO_HIT_DATA.value,
                rationale="Configuration export does not include hit-counter telemetry; usage cannot be determined.",
            ))
        elif rule.hit_count == 0:
            obs_win = rule.observation_window_days
            if obs_win is not None and obs_win >= 90 and not norm.ha_backup.ha_enabled:
                usages.append(RuleUsageAssessment(
                    rule_id=rule.rule_id, rule_name=rule.name,
                    status=RuleUsageStatus.CONFIRMED_UNUSED.value,
                    hit_count=0, observation_window_days=obs_win,
                    rationale=f"Zero hits over {obs_win:.0f} days on standalone device; validate seasonal/DR purpose before removal.",
                ))
                findings.append(_mk(
                    norm, "RB-004", f"Confirmed Unused Rule ({rule.name})", Severity.LOW, rule,
                    f"unused:{rule.rule_id}",
                    f"Rule '{rule.name}' recorded 0 hits over {obs_win:.0f} days.",
                    f"hit_count=0, observation_window_days={obs_win}",
                    "Unnecessary active rules broaden the attack surface and complicate audits.",
                    "Elevated exposure if legacy services are later brought online.",
                    "Confirm with rule owner whether rule supports DR/annual processes; disable then remove under change control.",
                    cwe="CWE-284", prio="P3 - Backlog",
                ))
            else:
                caveat = "HA failover may reset peer hit counters; " if norm.ha_backup.ha_enabled else ""
                usages.append(RuleUsageAssessment(
                    rule_id=rule.rule_id, rule_name=rule.name,
                    status=RuleUsageStatus.POTENTIALLY_UNUSED.value,
                    hit_count=0, observation_window_days=obs_win,
                    rationale=f"{caveat}Zero hits observed, but observation window is insufficient/unknown ({obs_win}). Do NOT delete solely on hit=0.",
                ))
                findings.append(_mk(
                    norm, "RB-004", f"Potentially Unused Rule — Needs Observation ({rule.name})", Severity.INFORMATIONAL, rule,
                    f"pot_unused:{rule.rule_id}",
                    f"Rule '{rule.name}' shows hit_count=0, but observation period or HA sync limits certainty.",
                    f"hit_count=0, observation_window_days={obs_win}, ha_enabled={norm.ha_backup.ha_enabled}",
                    "Rule may be obsolete or reserved for failover/seasonal traffic.",
                    "Avoid premature deletion that could break DR or infrequent critical workflows.",
                    "Monitor across a full business/quarterly cycle and obtain owner sign-off prior to retirement.",
                    cwe="CWE-284", prio="P4 - Informational",
                ))
        else:
            usages.append(RuleUsageAssessment(
                rule_id=rule.rule_id, rule_name=rule.name,
                status=RuleUsageStatus.ACTIVE.value,
                hit_count=rule.hit_count, observation_window_days=rule.observation_window_days,
                rationale=f"Active rule with {rule.hit_count} recorded hits.",
            ))

        src_cats = _zone_categories(rule.source_zones, norm)
        dst_cats = _zone_categories(rule.destination_zones, norm)
        is_inbound_untrust = ZoneCategory.UNTRUST in src_cats
        is_outbound_untrust = ZoneCategory.UNTRUST in dst_cats
        is_allow = rule.action == "allow"

        # RB-011: Expired rules
        if rule.expires_at is not None:
            exp_dt = rule.expires_at if rule.expires_at.tzinfo else rule.expires_at.replace(tzinfo=UTC)
            if exp_dt < now:
                findings.append(_mk(
                    norm, "RB-011", f"Expired Rule Still Active ({rule.name})", Severity.MEDIUM, rule,
                    f"expired:{rule.rule_id}",
                    f"Rule '{rule.name}' expired on {exp_dt.date().isoformat()} but remains enabled.",
                    rule.raw_snippet,
                    "Temporary access left past expiry persists unnecessary exposure.",
                    "Violates least-privilege lifecycle governance.",
                    "Revoke or formally re-approve with a new expiration date and ticket reference.",
                ))

        # RB-014 / RB-027: Temporary / Emergency / Scheduled rules
        comment_l = (rule.comment or "").lower()
        if rule.is_emergency or any(k in comment_l for k in ("temp", "temporary", "bypass", "emergency", "test")):
            if not rule.expires_at:
                findings.append(_mk(
                    norm, "RB-014", f"Temporary/Emergency Rule Without Expiry ({rule.name})", Severity.MEDIUM, rule,
                    f"temp:{rule.rule_id}",
                    f"Rule '{rule.name}' appears temporary/emergency without an expiry timestamp or owner sign-off.",
                    f"{rule.raw_snippet} | comment={rule.comment}",
                    "Temporary bypasses frequently become permanent backdoors.",
                    "Long-term erosion of firewall security posture.",
                    "Assign an owner, ticket ID, and mandatory expiry date; remove once resolved.",
                ))
        if rule.schedule and rule.schedule.lower() in ("always", "permanent") and rule.is_emergency:
            findings.append(_mk(
                norm, "RB-027", f"Emergency Rule Permanently Scheduled ({rule.name})", Severity.HIGH, rule,
                f"sched_emerg:{rule.rule_id}",
                f"Emergency rule '{rule.name}' uses schedule '{rule.schedule}'.",
                f"schedule={rule.schedule} | {rule.raw_snippet}",
                "Emergency bypass remains continuously active.",
                "Unrestricted persistent bypass around standard policy controls.",
                "Restrict schedule to approved window or revoke immediately.",
                prio="P1 - Immediate",
            ))

        # RB-012: Missing logging
        if rule.logging_enabled is False:
            sev = Severity.MEDIUM if is_allow else Severity.LOW
            findings.append(_mk(
                norm, "RB-012", f"Traffic Logging Disabled on Policy ({rule.name})", sev, rule,
                f"nolog:{rule.rule_id}",
                f"Rule '{rule.name}' ({rule.action}) has logging explicitly disabled.",
                rule.raw_snippet or "logging_enabled=False",
                "Connections matching this rule leave no audit trail for detection or forensics.",
                "Blind spot during incident response and non-compliance with retention mandates.",
                "Enable session logging (all/start+end for allow rules; log denies) forwarding to central SIEM.",
                cwe="CWE-778",
                cis=["CIS-FW-LOG-01"],
            ))
            opts.append(OptimizationRecommendation(
                rule_id=rule.rule_id, category="logging",
                current_condition="Logging disabled on active rule",
                recommended_improvement="Enable traffic logging and forward to SIEM",
                expected_benefit="Restores forensic visibility and audit compliance",
            ))

        # RB-028: Missing metadata/justification on allow rules
        if is_allow and not rule.comment and not rule.owner and not rule.ticket_ref:
            findings.append(_mk(
                norm, "RB-028", f"Allow Rule Missing Business Justification ({rule.name})", Severity.INFORMATIONAL, rule,
                f"meta:{rule.rule_id}",
                f"Rule '{rule.name}' lacks description/comment, owner, and change-ticket reference.",
                rule.raw_snippet,
                "Rules without ownership cannot be safely reviewed or recertified.",
                "Policy drift and orphaned access persist across audit cycles.",
                "Document rule owner, business purpose, and change ticket ID in policy comments.",
                cwe="CWE-1059", prio="P4 - Informational",
            ))

        # RB-005 / RB-006 / RB-018: Exact Shadowing, Redundancy & Conflict Analysis (for BOTH allow and deny rules!)
        # Note: A deny rule shadowed by an earlier allow rule is a critical fail-open defect!
        for prev_rule, prev_src, prev_dst, prev_svc in seen_tables[rule.policy_table]:
            if not prev_rule.enabled:
                continue
            zones_cov = _zones_cover(prev_rule.source_zones, rule.source_zones) and _zones_cover(prev_rule.destination_zones, rule.destination_zones)
            zones_ov = _zones_overlap(prev_rule.source_zones, rule.source_zones) and _zones_overlap(prev_rule.destination_zones, rule.destination_zones)
            if zones_cov and address_set_covers(prev_src, src_exp) and address_set_covers(prev_dst, dst_exp) and service_set_covers(prev_svc, svc_exp):
                if prev_rule.action == rule.action:
                    findings.append(_mk(
                        norm, "RB-005", f"Redundant / Shadowed Rule ({rule.name} shadowed by {prev_rule.name})", Severity.LOW, rule,
                        f"shadow_same:{prev_rule.rule_id}:{rule.rule_id}",
                        f"Rule '{rule.name}' (order {rule.order}) is functionally shadowed by earlier identical-action rule '{prev_rule.name}' (order {prev_rule.order}).",
                        f"Earlier: {prev_rule.raw_snippet}\nLater: {rule.raw_snippet}",
                        "Rule can never match traffic because the preceding rule captures it first.",
                        "Increases policy bloat and maintenance errors.",
                        f"Consolidate or remove shadowed rule '{rule.name}' after owner confirmation.",
                        cwe="CWE-1059", prio="P3 - Backlog",
                    ))
                    opts.append(OptimizationRecommendation(
                        rule_id=rule.rule_id, category="consolidate",
                        current_condition=f"Shadowed by earlier rule {prev_rule.rule_id} ({prev_rule.name})",
                        recommended_improvement=f"Merge comments/purpose into {prev_rule.rule_id} and retire {rule.rule_id}",
                        expected_benefit="Streamlines rulebase and improves audit clarity",
                    ))
                else:
                    sev_shadow = Severity.HIGH if (prev_rule.action == "allow" and rule.action == "deny") else Severity.MEDIUM
                    findings.append(_mk(
                        norm, "RB-018", f"Conflicting Shadowed Rule ({rule.name} overridden by {prev_rule.name})", sev_shadow, rule,
                        f"shadow_diff:{prev_rule.rule_id}:{rule.rule_id}",
                        f"Rule '{rule.name}' ({rule.action}, order {rule.order}) is completely shadowed by earlier '{prev_rule.name}' ({prev_rule.action}, order {prev_rule.order}).",
                        f"Earlier: {prev_rule.raw_snippet}\nLater: {rule.raw_snippet}",
                        "Intended policy behavior (e.g., an intended deny or allow) is silently overridden by rule precedence.",
                        "Security controls may fail open or cause broken access assumptions.",
                        "Reorder rules from most-specific to least-specific and remove unintended override.",
                        cwe="CWE-284",
                        prio="P1 - Immediate" if sev_shadow == Severity.HIGH else "P2 - Scheduled",
                    ))
                break
            elif prev_rule.action != rule.action and zones_ov and address_sets_overlap(prev_src, src_exp) and address_sets_overlap(prev_dst, dst_exp) and service_sets_overlap(prev_svc, svc_exp):
                findings.append(_mk(
                    norm, "RB-006", f"Overlapping Conflicting Rules ({rule.name} vs {prev_rule.name})", Severity.LOW, rule,
                    f"conflict:{prev_rule.rule_id}:{rule.rule_id}",
                    f"Rule '{rule.name}' ({rule.action}) partially overlaps earlier rule '{prev_rule.name}' ({prev_rule.action}).",
                    f"Earlier: {prev_rule.raw_snippet}\nLater: {rule.raw_snippet}",
                    "Partial overlap creates ambiguous policy intent and brittle rule ordering.",
                    "Future edits can inadvertently expose or block services.",
                    "Clarify object boundaries so allow and deny rules are explicit and non-ambiguous.",
                    cwe="CWE-284", prio="P3 - Backlog",
                ))
                break

        if not is_allow:
            seen_tables[rule.policy_table].append((rule, src_exp, dst_exp, svc_exp))
            continue

        # RB-025: Negation pitfalls
        if rule.source_negated or rule.destination_negated or rule.service_negated:
            findings.append(_mk(
                norm, "RB-025", f"Negation Logic Used in Allow Rule ({rule.name})", Severity.MEDIUM, rule,
                f"negate:{rule.rule_id}",
                f"Rule '{rule.name}' uses negated match criteria (src={rule.source_negated}, dst={rule.destination_negated}, svc={rule.service_negated}).",
                rule.raw_snippet,
                "Negated allow rules inadvertently match unintended external/public or future subnets.",
                "High risk of accidental over-exposure when network topology changes.",
                "Replace negated allow logic with explicit positive allowlists.",
                cwe="CWE-863",
            ))

        # RB-001: Any-to-Any Allow Rule
        if src_exp.is_any and dst_exp.is_any and svc_exp.is_any:
            findings.append(_mk(
                norm, "RB-001", f"Unrestricted Any-to-Any Allow Rule ({rule.name})", Severity.CRITICAL, rule,
                f"anyany:{rule.rule_id}",
                f"Active allow rule '{rule.name}' permits ANY source, ANY destination, and ANY service.",
                rule.raw_snippet,
                "Completely bypasses stateful network access control for matching zones.",
                "Severe risk of unauthorized access, lateral movement, ransomware propagation, and data exfiltration.",
                "Decompose into granular least-privilege rules specifying exact source/destination subnets and required ports/apps.",
                cwe="CWE-284", cis=["CIS-FW-RB-01"], prio="P0 - Emergency",
            ))
            opts.append(OptimizationRecommendation(
                rule_id=rule.rule_id, category="restrict_source",
                current_condition="Any source -> Any destination -> Any service (ALLOW)",
                recommended_improvement="Replace with explicit least-privilege subnet and port policies",
                expected_benefit="Eliminates unrestricted network exposure",
            ))
        else:
            # RB-007: Broad service access (ANY service)
            if svc_exp.is_any:
                sev = Severity.HIGH if is_inbound_untrust else Severity.MEDIUM
                findings.append(_mk(
                    norm, "RB-007", f"Unrestricted Service (ANY/ALL) Allowed ({rule.name})", sev, rule,
                    f"anysvc:{rule.rule_id}",
                    f"Rule '{rule.name}' allows unrestricted protocols/ports (service ANY/ALL).",
                    rule.raw_snippet,
                    "Exposes all listening services including unintended management or database ports.",
                    "Dramatically enlarges the reachable attack surface.",
                    "Restrict service field strictly to required TCP/UDP ports or App-IDs.",
                    cwe="CWE-284", prio="P1 - Immediate" if is_inbound_untrust else "P2 - Scheduled",
                ))
                opts.append(OptimizationRecommendation(
                    rule_id=rule.rule_id, category="restrict_service",
                    current_condition="Service set to ANY / ALL",
                    recommended_improvement="Restrict to explicitly approved TCP/UDP ports",
                    expected_benefit="Reduces exposed service attack surface",
                ))

            # RB-003: Excessive source/destination IP breadth (e.g., /8 or wider when not pure WAN)
            src_w = max_network_width(src_exp)
            dst_w = max_network_width(dst_exp)
            if (dst_w >= 65536 or src_w >= 16_777_216) and not (is_outbound_untrust and dst_exp.is_any and not is_inbound_untrust):
                findings.append(_mk(
                    norm, "RB-003", f"Excessively Broad Address Scope ({rule.name})", Severity.HIGH if is_inbound_untrust else Severity.MEDIUM, rule,
                    f"broad:{rule.rule_id}",
                    f"Rule '{rule.name}' permits overly broad address ranges (src_max_ips={src_w:,}, dst_max_ips={dst_w:,}).",
                    rule.raw_snippet,
                    "Broader-than-needed subnets grant access to unintended hosts and servers.",
                    "Facilitates scanning and lateral movement across internal tiers.",
                    "Narrow source and destination address objects to specific hosts or minimal CIDR prefixes.",
                    cwe="CWE-284",
                ))

        # RB-002: Internet-to-Management Exposure
        mgmt_hits = matching_ports(svc_exp, MANAGEMENT_PORTS)
        if is_inbound_untrust and (ZoneCategory.MANAGEMENT in dst_cats or mgmt_hits):
            if ZoneCategory.MANAGEMENT in dst_cats or (mgmt_hits and (dst_exp.is_any or ZoneCategory.INTERNAL in dst_cats or ZoneCategory.CRITICAL in dst_cats)):
                findings.append(_mk(
                    norm, "RB-002", f"Internet-Exposed Management Access ({rule.name})", Severity.CRITICAL, rule,
                    f"inet_mgmt:{rule.rule_id}",
                    f"Rule '{rule.name}' allows untrusted/internet traffic toward management zone or management ports ({', '.join(mgmt_hits[:6]) or 'zone-wide'}).",
                    rule.raw_snippet,
                    "Exposes administrative consoles/SSH/RDP/WinRM/SNMP directly to internet brute-force and 0-day exploits.",
                    "High probability of full firewall or server compromise.",
                    "Remove public exposure immediately; mandate dedicated OOB management VLAN accessible only via MFA VPN/jump host.",
                    cwe="CWE-284", cis=["CIS-FW-ADM-01"], prio="P0 - Emergency",
                ))

        # RB-008: Risky inbound rules (database or plaintext services from untrusted zone)
        db_hits = matching_ports(svc_exp, RISKY_DATABASE_PORTS)
        plain_hits = matching_ports(svc_exp, INSECURE_PLAINTEXT_PORTS)
        if is_inbound_untrust and db_hits:
            findings.append(_mk(
                norm, "RB-008", f"Internet-Exposed Database Service ({rule.name})", Severity.CRITICAL, rule,
                f"inet_db:{rule.rule_id}",
                f"Inbound rule '{rule.name}' exposes database ports ({', '.join(db_hits)}) from untrusted sources.",
                rule.raw_snippet,
                "Direct exposure of database listeners enables credential attacks and SQL/RCE exploitation.",
                "Critical data breach and regulatory liability risk.",
                "Block direct database ingress immediately; place databases inside isolated internal/critical tier.",
                cwe="CWE-284", prio="P0 - Emergency",
            ))
        elif is_inbound_untrust and (src_exp.is_any or ZoneCategory.INTERNAL in dst_cats or ZoneCategory.CRITICAL in dst_cats):
            if not (src_exp.is_any and dst_exp.is_any and svc_exp.is_any):
                findings.append(_mk(
                    norm, "RB-008", f"Risky Inbound Access From Untrusted Zone ({rule.name})", Severity.HIGH, rule,
                    f"risky_in:{rule.rule_id}",
                    f"Rule '{rule.name}' permits inbound access from untrusted source ({rule.source_zones}) to '{rule.destination_zones}'.",
                    rule.raw_snippet,
                    "Broad inbound reachability exposes internal assets to external probing and exploitation.",
                    "Increases likelihood of perimeter breach.",
                    "Restrict ingress strictly to DMZ reverse-proxy/WAF VIPs and approved source IP ranges.",
                    prio="P1 - Immediate",
                ))

        # RB-017: Insecure plaintext service exposure
        if plain_hits and not (svc_exp.is_any and dst_exp.is_any and src_exp.is_any):
            sev = Severity.HIGH if is_inbound_untrust else Severity.MEDIUM
            findings.append(_mk(
                norm, "RB-017", f"Insecure Plaintext Protocol Permitted ({rule.name})", sev, rule,
                f"insecure_svc:{rule.rule_id}",
                f"Rule '{rule.name}' permits cleartext/legacy protocols: {', '.join(plain_hits[:8])}.",
                rule.raw_snippet,
                "Credentials and payloads traversing plaintext protocols can be intercepted or tampered with.",
                "Credential theft and man-in-the-middle exposure.",
                "Replace Telnet/HTTP/FTP/LDAP/SNMPv2c with SSH/HTTPS/SFTP/LDAPS/SNMPv3 authPriv.",
                cwe="CWE-319",
            ))

        # RB-009 / RB-022: Risky outbound egress & C2/lateral movement ports
        egress_hits = matching_ports(svc_exp, RISKY_EGRESS_PORTS)
        if is_outbound_untrust and (svc_exp.is_any or "SMB" in egress_hits or "RDP" in egress_hits or "Common-C2/Metasploit" in egress_hits or "IRC" in egress_hits):
            findings.append(_mk(
                norm, "RB-022" if egress_hits and not svc_exp.is_any else "RB-009",
                f"Excessive Outbound Egress / C2 Ports Allowed ({rule.name})",
                Severity.MEDIUM if "SMB" not in egress_hits else Severity.HIGH,
                rule,
                f"egress:{rule.rule_id}",
                f"Outbound rule '{rule.name}' permits broad egress or high-risk C2/exfiltration ports ({', '.join(egress_hits[:8]) or 'ALL'}).",
                rule.raw_snippet,
                "Compromised hosts can leak NTLM hashes (SMB 445), establish reverse shells, or exfiltrate data freely.",
                "Amplifies post-exploitation impact of malware or phishing.",
                "Restrict outbound egress to proxy/approved SaaS & DNS; block outbound SMB, WinRM, RDP, IRC, and unknown ports.",
                cwe="CWE-284",
            ))

        # RB-015: Unrestricted inter-zone trust (e.g., DMZ->Internal, Guest->Internal, OT->Untrust)
        if (
            (ZoneCategory.DMZ in src_cats and (ZoneCategory.INTERNAL in dst_cats or ZoneCategory.CRITICAL in dst_cats) and svc_exp.is_any)
            or (ZoneCategory.GUEST in src_cats and (ZoneCategory.INTERNAL in dst_cats or ZoneCategory.CRITICAL in dst_cats or ZoneCategory.MANAGEMENT in dst_cats))
            or (ZoneCategory.OT in src_cats and ZoneCategory.UNTRUST in dst_cats)
            or (ZoneCategory.INTERNAL in src_cats and ZoneCategory.CRITICAL in dst_cats and svc_exp.is_any)
        ):
            findings.append(_mk(
                norm, "RB-015", f"Unrestricted Inter-Zone Trust ({rule.name})", Severity.HIGH, rule,
                f"interzone:{rule.rule_id}",
                f"Rule '{rule.name}' grants excessive trust between zones {rule.source_zones} -> {rule.destination_zones}.",
                rule.raw_snippet,
                "Weakens lateral-movement boundaries between sensitive security zones.",
                "Compromise in lower-trust tier (DMZ/Guest/LAN) can pivot directly into core/critical assets.",
                "Apply zero-trust micro-segmentation allowing only exact application ports and hosts between tiers.",
                cwe="CWE-284", prio="P1 - Immediate",
            ))

        # RB-016 / RB-024: Application bypass & missing UTM/IPS/SSL inspection on internet rules
        if (is_inbound_untrust or is_outbound_untrust) and not rule.security_profiles and not rule.applications:
            findings.append(_mk(
                norm, "RB-024", f"Missing Security/IPS Inspection Profile ({rule.name})", Severity.MEDIUM, rule,
                f"no_utm:{rule.rule_id}",
                f"Internet-facing rule '{rule.name}' has no IPS/AV/App-Control/WebFilter security profiles attached.",
                rule.raw_snippet,
                "Traffic matches L3/L4 policy without deep packet or threat-prevention inspection.",
                "Higher risk of undetected exploits, malware downloads, and C2 callbacks.",
                "Attach IPS, AV, App-Control, and appropriate SSL/TLS inspection profiles to internet-bound policies.",
                cwe="CWE-693",
            ))
        if rule.applications and any(a.lower() in ANY_TOKENS for a in rule.applications) and (is_inbound_untrust or is_outbound_untrust):
            findings.append(_mk(
                norm, "RB-016", f"Application Control Bypass (application=ANY) ({rule.name})", Severity.MEDIUM, rule,
                f"app_bypass:{rule.rule_id}",
                f"Rule '{rule.name}' permits application='any', bypassing L7 App-ID enforcement.",
                rule.raw_snippet,
                "Allows tunneling arbitrary applications (e.g., SSH/proxy/VPN) over permitted ports.",
                "Undermines NGFW L7 visibility and DLP enforcement.",
                "Replace application='any' with explicit approved App-IDs.",
                cwe="CWE-284",
            ))

        seen_tables[rule.policy_table].append((rule, src_exp, dst_exp, svc_exp))

    # RB-013: Unrestricted NAT / Overly broad DNAT/VIP exposure
    for nr in norm.nat_rules:
        if not nr.enabled:
            continue
        if nr.nat_type in ("dnat", "vip", "static"):
            orig_svc = [s.lower() for s in nr.original_service]
            if any(s in ANY_TOKENS or s in ("0-65535", "1-65535") for s in orig_svc):
                findings.append(_mk(
                    norm, "RB-013", f"Unrestricted DNAT / Port-All VIP ({nr.name})", Severity.HIGH, None,
                    f"nat:{nr.rule_id}",
                    f"NAT rule '{nr.name}' ({nr.nat_type}) maps all ports/services to internal target {nr.translated_destination}.",
                    nr.raw_snippet or f"orig_dst={nr.original_destination} -> {nr.translated_destination} svc={nr.original_service}",
                    f"NAT order is '{norm.asset.nat_policy_order.value}'; broad 1:1 port forwarding risks exposing unintended internal services.",
                    "Widens external attack surface beyond intended application ports.",
                    "Restrict DNAT/VIP to exact required public/local ports and enforce matching strict security policies.",
                    cwe="CWE-284", prio="P1 - Immediate",
                ))

    # RB-020: Policy consistency across comparable zone pairs (e.g., DMZ rules with inconsistent logging)
    zone_log_state: dict[str, set[bool]] = {}
    for rule in norm.rules:
        if rule.enabled and rule.action == "allow" and rule.logging_enabled is not None:
            for sz in rule.source_zones:
                zone_log_state.setdefault(sz, set()).add(rule.logging_enabled)
    inconsistent_zones = [z for z, states in zone_log_state.items() if len(states) > 1]
    if inconsistent_zones:
        findings.append(_mk(
            norm, "RB-020", "Inconsistent Policy Logging Across Zone Rules", Severity.LOW, None,
            "zone_consistency",
            f"Zones {sorted(inconsistent_zones)[:6]} mix logged and unlogged active allow rules.",
            f"Inconsistent zones: {sorted(inconsistent_zones)}",
            "Selective logging produces gaps across comparable network segments.",
            "Hinders correlation and incident investigation.",
            "Standardize logging baselines across all rules serving the same security zone.",
            cwe="CWE-778", prio="P3 - Backlog",
        ))

    # RB-021: Missing explicit default-deny rule
    for table, has_deny in [(t, has_default_deny.get(t, False)) for t in seen_tables]:
        if not has_deny and seen_tables[table]:
            findings.append(_mk(
                norm, "RB-021", f"Missing Explicit Default-Deny Rule in '{table}'", Severity.MEDIUM, None,
                f"default_deny:{table}",
                f"Policy table '{table}' has no explicit trailing deny-all rule with logging.",
                f"Table '{table}' contains {len(seen_tables[table])} enabled rules; last rule is not a full deny-all.",
                "Relies on implicit vendor default behavior, which typically omits deny logging or allows intra-zone traffic.",
                "Blocked/reconnaissance traffic goes unnoticed in SIEM.",
                "Add an explicit logged 'Deny Any-Any' cleanup rule at the bottom of the policy table.",
                cwe="CWE-276", cis=["CIS-FW-RB-02"],
            ))

    # RB-023: Anti-spoofing / uRPF on untrusted interfaces
    for iface in norm.interfaces:
        zcat = _zone_categories([iface.zone or iface.name], norm)
        if ZoneCategory.UNTRUST in zcat and iface.anti_spoofing_enabled is False:
            findings.append(_mk(
                norm, "RB-023", f"Anti-Spoofing / uRPF Disabled on Untrusted Interface ({iface.name})", Severity.MEDIUM, None,
                f"antispoof:{iface.name}",
                f"External interface '{iface.name}' has source-IP anti-spoofing/uRPF explicitly disabled.",
                f"interface={iface.name}, anti_spoofing_enabled=False",
                "Permits spoofed-source packets (RFC 1918/internal spoofing) from entering the perimeter.",
                "Enables DDoS reflection and spoofing-based trust bypass.",
                "Enable strict/feasible uRPF or explicit anti-spoofing ingress filters on WAN interfaces.",
                cwe="CWE-290",
            ))

    # RB-026: IPv6 policy parity gap
    if norm.ipv6_enabled_on_interfaces and not has_ipv6_rules:
        findings.append(_mk(
            norm, "RB-026", "IPv6 Enabled Without IPv6 Security Policy Parity", Severity.HIGH, None,
            "ipv6_parity",
            "IPv6 is configured on one or more interfaces, but no IPv6 firewall rules were found in the export.",
            "ipv6_enabled_on_interfaces=True, ipv6_rules=0",
            "Dual-stack hosts may bypass IPv4-only firewall controls if IPv6 routing is active.",
            "Shadow perimeter exposure via unmonitored IPv6 path.",
            "Either disable unused IPv6 or enforce full policy parity and logging on IPv6 traffic.",
            cwe="CWE-284", prio="P1 - Immediate",
        ))

    # --- Gap 2 Advanced Rulebase Checks (RB-029 .. RB-042) ---
    allow_pairs: dict[tuple[str, str], list[FirewallRule]] = {}
    for rule, src_exp, dst_exp, svc_exp in expanded_cache:
        if not rule.enabled or rule.action != "allow":
            continue
        scats = _zone_categories(rule.source_zones, norm)
        dcats = _zone_categories(rule.destination_zones, norm)
        for sz in rule.source_zones or ["any"]:
            for dz in rule.destination_zones or ["any"]:
                allow_pairs.setdefault((sz.lower(), dz.lower()), []).append(rule)

        # RB-030: Stateless rule bypass
        if rule.stateful is False:
            findings.append(_mk(
                norm, "RB-030", f"Stateless Firewall Rule Configured ({rule.name})", Severity.MEDIUM, rule,
                f"stateless:{rule.rule_id}",
                f"Rule '{rule.name}' uses stateless evaluation rather than stateful connection tracking.",
                rule.raw_snippet,
                "Stateless rules cannot verify TCP handshake/session context and risk spoofing/return-path exposure.",
                "Weakened perimeter assurance against crafted packets.",
                "Use stateful inspection unless a documented high-throughput exception exists with compensating ACLs.",
                cwe="CWE-284",
            ))

        # RB-031: Broad Application-ID permission
        if rule.applications and any(a.lower() in ("any", "all", "unknown-tcp", "unknown-udp", "web-browsing-all") for a in rule.applications):
            findings.append(_mk(
                norm, "RB-031", f"Broad Application Identification Rule ({rule.name})", Severity.MEDIUM, rule,
                f"broad_app:{rule.rule_id}",
                f"Rule '{rule.name}' allows broad/unknown application classification: {rule.applications}.",
                rule.raw_snippet,
                "Permits evasive or unapproved L7 apps inside allowed ports.",
                "Reduces App-ID control effectiveness.",
                "Restrict applications to explicit business-approved App-IDs and block unknown-tcp/udp at the edge.",
                cwe="CWE-284",
            ))

        # RB-032: FQDN-based rule risk
        has_fqdn = any(
            norm.address_objects.get(a) is not None and norm.address_objects[a].obj_type == "fqdn"
            for a in (*rule.source_addresses, *rule.destination_addresses)
        )
        if has_fqdn:
            findings.append(_mk(
                norm, "RB-032", f"FQDN-Based Policy Dependency ({rule.name})", Severity.INFORMATIONAL, rule,
                f"fqdn:{rule.rule_id}",
                f"Rule '{rule.name}' relies on FQDN resolution; effective IPs depend on DNS answers at runtime.",
                rule.raw_snippet,
                "DNS poisoning, CDN IP sharing, or TTL churn can widen effective reachability unexpectedly.",
                "Audit certainty requires DNS proxy/logging visibility.",
                "Pin to dedicated DNS proxy/threat-intel enforcement and avoid wildcards on sensitive inbound rules.",
                cwe="CWE-350", prio="P4 - Informational",
            ))

        # RB-033: Dynamic / unresolved address uncertainty
        if src_exp.is_dynamic or dst_exp.is_dynamic:
            findings.append(_mk(
                norm, "RB-033", f"Dynamic Address Object Uncertainty ({rule.name})", Severity.INFORMATIONAL, rule,
                f"dynamic_obj:{rule.rule_id}",
                f"Rule '{rule.name}' references dynamic/FQDN/geo objects whose exact runtime CIDRs cannot be statically expanded.",
                rule.raw_snippet,
                "Static shadowing/coverage proofs are incomplete for dynamic feeds.",
                "Potential unexpected exposure if external dynamic feed is compromised or stale.",
                "Validate dynamic feed provenance, update frequency, and enforce change monitoring.",
                cwe="CWE-1188", prio="P4 - Informational",
            ))

        # RB-034: Identity/user-based policy broad group check
        if rule.user_identities and any(u.lower() in ("any", "all", "known-user", "domain users", "everyone") for u in rule.user_identities):
            findings.append(_mk(
                norm, "RB-034", f"Overly Broad Identity-Based Policy ({rule.name})", Severity.MEDIUM, rule,
                f"identity_broad:{rule.rule_id}",
                f"Identity-based rule '{rule.name}' grants access to broad group(s): {rule.user_identities}.",
                rule.raw_snippet,
                "All authenticated users/guests receive elevated network access regardless of role.",
                "Lateral movement enabled from any single phished user account.",
                "Bind identity policies to least-privilege role-specific AD/IdP security groups.",
                cwe="CWE-269",
            ))

        # RB-035: Time-based schedule review (non-emergency persistent schedule)
        if rule.schedule and rule.schedule.lower() not in ("always", "permanent") and not rule.expires_at:
            findings.append(_mk(
                norm, "RB-035", f"Time-Based Rule Missing Expiry Review ({rule.name})", Severity.INFORMATIONAL, rule,
                f"schedule_review:{rule.rule_id}",
                f"Rule '{rule.name}' uses recurring schedule '{rule.schedule}' without an overall lifecycle expiry date.",
                f"schedule={rule.schedule} | {rule.raw_snippet}",
                "Recurring schedules may remain active after the business window ends.",
                "Policy drift over time.",
                "Verify schedule timezone alignment (NTP/UTC) and assign periodic recertification.",
                cwe="CWE-1059", prio="P4 - Informational",
            ))

        # RB-036: Geographic restriction sanity check
        if rule.geo_sources and ZoneCategory.UNTRUST in scats and ZoneCategory.CRITICAL in dcats:
            findings.append(_mk(
                norm, "RB-036", f"Geo-IP Restriction Alone Protects Critical Tier ({rule.name})", Severity.MEDIUM, rule,
                f"geo_crit:{rule.rule_id}",
                f"Rule '{rule.name}' uses geographic filtering ({rule.geo_sources}) for critical-tier inbound access.",
                rule.raw_snippet,
                "Geo-IP databases can be bypassed effortlessly via VPNs, cloud proxies, or botnets inside permitted countries.",
                "False sense of perimeter security around sensitive systems.",
                "Treat Geo-IP strictly as defense-in-depth; enforce mTLS/VPN/MFA and strict CIDR allowlists.",
                cwe="CWE-284",
            ))

        # RB-037: Security profile bypass on critical/DMZ east-west rules
        if not rule.security_profiles and (ZoneCategory.DMZ in dcats or ZoneCategory.CRITICAL in dcats) and ZoneCategory.UNTRUST not in scats and ZoneCategory.UNTRUST not in dcats:
            findings.append(_mk(
                norm, "RB-037", f"Missing Threat-Prevention Profile on Internal Sensitive Rule ({rule.name})", Severity.LOW, rule,
                f"prof_bypass_int:{rule.rule_id}",
                f"Rule '{rule.name}' permits access to DMZ/critical tier without IPS/AV inspection profile.",
                rule.raw_snippet,
                "Lateral exploitation traffic traverses internal firewall without L7 signature inspection.",
                "Slower detection of internal ransomware or exploit propagation.",
                "Attach appropriate IPS/inspection profiles on high-value tier boundaries.",
                cwe="CWE-693", prio="P3 - Backlog",
            ))

        # RB-038: Inbound service exposure correlated with asset sensitivity (Sec 3.3!)
        if ZoneCategory.UNTRUST in scats and norm.asset.context.data_sensitivity.lower() == "restricted":
            findings.append(_mk(
                norm, "RB-038", f"Inbound Exposure on Restricted-Sensitivity Asset ({rule.name})", Severity.HIGH, rule,
                f"asset_sens:{rule.rule_id}",
                f"Rule '{rule.name}' permits untrusted inbound traffic on an asset classified '{norm.asset.context.data_sensitivity}' ({norm.asset.context.asset_class.value}).",
                rule.raw_snippet,
                "Elevated business risk due to high data sensitivity classification.",
                "Breach could trigger major regulatory fines and customer impact.",
                "Minimize direct exposure via WAF/reverse proxy and mandate executive risk sign-off.",
                prio="P1 - Immediate",
            ))

        # RB-039: Unrestricted outbound rule check (explicit any dst + any svc)
        if ZoneCategory.UNTRUST in dcats and dst_exp.is_any and svc_exp.is_any and not rule.security_profiles:
            findings.append(_mk(
                norm, "RB-039", f"Unrestricted Outbound Internet Access ({rule.name})", Severity.HIGH, rule,
                f"egress_unrest:{rule.rule_id}",
                f"Rule '{rule.name}' permits ANY destination and ANY service outbound to untrusted zone without inspection profiles.",
                rule.raw_snippet,
                "Provides unrestricted C2, tunneling, and data exfiltration paths.",
                "Amplifies breach dwell time and data-loss impact.",
                "Restrict egress to approved proxy/SaaS/ports with TLS/Web/IPS inspection.",
                prio="P1 - Immediate",
            ))

        # RB-040: Management-plane separation from non-mgmt zones (fixed dead ternary + covers OT/UNTRUST/INTERNAL/DMZ/GUEST)
        if ZoneCategory.MANAGEMENT in dcats and (
            ZoneCategory.GUEST in scats
            or ZoneCategory.DMZ in scats
            or ZoneCategory.OT in scats
            or ZoneCategory.UNTRUST in scats
        ):
            findings.append(_mk(
                norm, "RB-040", f"Management Plane Reachable From Lower-Trust Zone ({rule.name})", Severity.HIGH, rule,
                f"mgmt_sep:{rule.rule_id}",
                f"Rule '{rule.name}' allows traffic from lower-trust zone {rule.source_zones} into management zone {rule.destination_zones}.",
                rule.raw_snippet,
                "Breaks out-of-band management isolation boundary.",
                "Compromised DMZ/Guest/OT/External system can attack administrative infrastructure.",
                "Restrict management zone access exclusively to privileged bastion/PAM jump hosts.",
                prio="P1 - Immediate",
            ))

        # --- 2026/2027 Threat-Landscape Checks (RB-043 .. RB-045) ---
        # RB-043: Shadow AI / Uncontrolled LLM API Egress
        ai_domains = ("openai", "anthropic", "claude.ai", "gemini", "chatgpt", "huggingface", "deepseek", "cohere", "perplexity", "ollama")
        rule_targets_l = " ".join((*rule.destination_addresses, rule.name, rule.comment or "")).lower()
        if ZoneCategory.UNTRUST in dcats and any(d in rule_targets_l for d in ai_domains) and not rule.security_profiles:
            findings.append(_mk(
                norm, "RB-043", f"Uninspected External AI / LLM Service Egress ({rule.name})", Severity.MEDIUM, rule,
                f"shadow_ai:{rule.rule_id}",
                f"Outbound rule '{rule.name}' permits access to external AI/LLM service indicators without TLS/DLP/IPS inspection profiles.",
                rule.raw_snippet,
                "Employees or compromised agents may exfiltrate source code, PII, or credentials into third-party AI prompts without visibility.",
                "Data leakage, IP loss, and AI-governance/DPDP/GDPR regulatory exposure.",
                "Enforce TLS inspection, DLP policies, approved enterprise AI gateway allowlists, and prompt-audit logging.",
                cwe="CWE-359", prio="P2 - Scheduled",
            ))

        # RB-044: DoT (TCP/853) or QUIC (UDP/443) Evasion Without Inspection
        has_dot = any(iv.protocol in ("tcp", "any", "tcp/udp") and iv.start <= 853 <= iv.end for iv in svc_exp.intervals) and not svc_exp.is_any
        has_quic = any(iv.protocol in ("udp", "any", "tcp/udp") and iv.start <= 443 <= iv.end for iv in svc_exp.intervals) and not svc_exp.is_any
        if ZoneCategory.UNTRUST in dcats and (has_dot or has_quic) and not rule.security_profiles:
            evade_list = ", ".join([x for x, flag in (("DoT TCP/853", has_dot), ("QUIC UDP/443", has_quic)) if flag])
            findings.append(_mk(
                norm, "RB-044", f"Encrypted Visibility Bypass ({evade_list}) Without Inspection ({rule.name})", Severity.LOW, rule,
                f"enc_evasion:{rule.rule_id}",
                f"Outbound rule '{rule.name}' permits {evade_list} to untrusted zone without inspection/App-ID profiles.",
                rule.raw_snippet,
                "DoT bypasses internal DNS sinkholing/monitoring; QUIC bypasses legacy TCP-only TLS inspection proxies.",
                "Blind spots for malware C2 resolution and encrypted exfiltration.",
                "Block unauthorized outbound DoT/DoH resolvers and disable QUIC fallback or enable QUIC-capable inspection.",
                cwe="CWE-693", prio="P3 - Backlog",
            ))

        # RB-045: Reverse-Tunnel / Overlay VPN / RMM Egress (WireGuard 51820, ngrok, cloudflared, tailscale)
        has_wg = any(iv.protocol in ("udp", "any", "tcp/udp") and iv.start <= 51820 <= iv.end for iv in svc_exp.intervals) and not svc_exp.is_any
        tunnel_hints = ("ngrok", "cloudflared", "tailscale", "zerotier", "anydesk", "teamviewer", "rustdesk")
        matched_tunnel = [t for t in tunnel_hints if t in rule_targets_l]
        if ZoneCategory.UNTRUST in dcats and (has_wg or matched_tunnel) and not rule.security_profiles:
            desc = ", ".join((["WireGuard UDP/51820"] if has_wg else []) + matched_tunnel)
            findings.append(_mk(
                norm, "RB-045", f"Uncontrolled Tunnel / RMM Tool Egress ({rule.name})", Severity.MEDIUM, rule,
                f"rmm_tunnel:{rule.rule_id}",
                f"Outbound rule '{rule.name}' permits overlay-VPN, reverse-tunnel, or RMM egress ({desc}) without inspection.",
                rule.raw_snippet,
                "Attackers and ransomware crews abuse legitimate tunnels/RMMs to bypass inbound firewall blocks for persistent C2.",
                "Unmonitored persistent remote access bypassing VPN MFA.",
                "Block unapproved tunnel/RMM tools at egress via App-ID and allow only enterprise-managed remote support tools.",
                cwe="CWE-284", prio="P2 - Scheduled",
            ))

        # RB-041: Rule lifecycle governance (rule age > 365d without ticket/owner)
        if rule.rule_age_days is not None and rule.rule_age_days > 365 and not rule.ticket_ref and not rule.owner:
            findings.append(_mk(
                norm, "RB-041", f"Aged Rule Without Recertification Metadata ({rule.name})", Severity.LOW, rule,
                f"lifecycle:{rule.rule_id}",
                f"Rule '{rule.name}' is ~{rule.rule_age_days} days old with no owner or ticket reference.",
                rule.raw_snippet,
                "Long-lived unowned rules accumulate stale access rights.",
                "Weakened governance and compliance audit exposure.",
                "Include rule in annual recertification; document owner and business justification.",
                cwe="CWE-1059", prio="P3 - Backlog",
            ))

        # RB-042: Policy exception bypassing standard controls
        if rule.is_exception or (rule.policy_scope == "local" and "bypass" in (rule.comment or "").lower()):
            findings.append(_mk(
                norm, "RB-042", f"Policy Exception Rule Detected ({rule.name})", Severity.MEDIUM, rule,
                f"exception:{rule.rule_id}",
                f"Rule '{rule.name}' is flagged as a policy exception bypassing standard baseline controls.",
                f"scope={rule.policy_scope} | {rule.raw_snippet}",
                "Unmonitored exceptions erode baseline consistency across enterprise devices.",
                "Increased residual risk outside central governance.",
                "Require formal risk-acceptance approval, expiry date, and compensating monitoring.",
            ))

    # RB-029: Unintended bidirectional reverse access detection between zone pairs
    flagged_bidir: set[tuple[str, str]] = set()
    for (sz, dz), fwd_rules in allow_pairs.items():
        if sz == dz or sz in ANY_TOKENS or dz in ANY_TOKENS:
            continue
        pair_key = tuple(sorted((sz, dz)))
        if pair_key in flagged_bidir:  # type: ignore[operator]
            continue
        if (dz, sz) in allow_pairs:
            # Flag bidirectional permissive allow between untrusted/DMZ/critical pairs
            sc = _zone_categories([sz], norm)
            dc = _zone_categories([dz], norm)
            if (ZoneCategory.UNTRUST in sc and ZoneCategory.INTERNAL in dc) or (ZoneCategory.DMZ in sc and ZoneCategory.CRITICAL in dc):
                flagged_bidir.add((pair_key[0], pair_key[1]))
                rev = allow_pairs[(dz, sz)][0]
                findings.append(_mk(
                    norm, "RB-029", f"Bidirectional Zone Allow Permissions ({sz} <-> {dz})", Severity.MEDIUM, fwd_rules[0],
                    f"bidir:{pair_key[0]}:{pair_key[1]}",
                    f"Active allow rules permit traffic in BOTH directions between '{sz}' (e.g., {fwd_rules[0].name}) and '{dz}' (e.g., {rev.name}).",
                    f"Forward={fwd_rules[0].rule_id}, Reverse={rev.rule_id}",
                    "Stateful firewalls automatically permit return packets; explicit reverse allow enables attacker-initiated callbacks/pivoting.",
                    "Weakens directional trust boundaries between tiers.",
                    "Verify whether reverse-initiated connections are truly required; remove unnecessary bidirectional rules.",
                    cwe="CWE-284",
                ))

    return findings, opts, usages
