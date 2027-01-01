"""Configuration Readiness & Semantic Parser Coverage Engine (Gap 1 / M25 / Sec 3.1)."""

from __future__ import annotations

from typing import Any

from tirfirewall.core.constants import ANY_TOKENS
from tirfirewall.core.finding import ConfigurationReadinessReport
from tirfirewall.core.models import NormalizedFirewallConfig, ParserCoverageReport

# Maps vendor/normalized section names -> affected security domains
_SECTION_DOMAIN_MAP: dict[str, str] = {
    "policy": "rulebase",
    "rule": "rulebase",
    "acl": "rulebase",
    "vip": "nat",
    "nat": "nat",
    "ippool": "nat",
    "admin": "administrative_security",
    "user": "identity_access",
    "ldap": "identity_access",
    "radius": "identity_access",
    "vpn": "vpn_security",
    "ike": "vpn_security",
    "ipsec": "vpn_security",
    "ssl": "vpn_security",
    "log": "logging_siem",
    "syslog": "logging_siem",
    "ntp": "logging_siem",
    "ha": "ha_backup",
    "failover": "ha_backup",
    "router": "routing_segmentation",
    "route": "routing_segmentation",
    "zone": "routing_segmentation",
    "interface": "routing_segmentation",
    "snmp": "administrative_security",
    "ips": "threat_prevention",
    "av": "threat_prevention",
    "webfilter": "threat_prevention",
    "waf": "waf_protection",
    "asm": "waf_protection",
    "bgp": "routing_segmentation",
    "ospf": "routing_segmentation",
    "sdwan": "routing_segmentation",
    "firewall shaping": "availability",
}


def build_parser_coverage_and_readiness(
    norm: NormalizedFirewallConfig,
    raw_parsed: dict[str, Any] | None = None,
    adapter_is_stub: bool = False,
) -> tuple[ParserCoverageReport, ConfigurationReadinessReport]:
    """Compute semantic parser coverage report AND plain-language readiness report (M25)."""
    rp = raw_parsed or {}
    discovered: list[str] = list(rp.get("_discovered_sections", []))
    parsed_secs: list[str] = list(rp.get("_parsed_sections", []))
    partial_secs: list[str] = list(rp.get("_partial_sections", []))
    unsupported_secs: list[str] = list(rp.get("_unsupported_sections", rp.get("_unparsed_sections", [])))
    failed_secs: list[str] = list(rp.get("_failed_sections", []))
    dups: list[str] = list(rp.get("_duplicate_objects", []))

    # Synthesize section coverage from normalized model when adapter didn't emit granular section list
    if not discovered:
        section_map = [
            ("interfaces", bool(norm.interfaces)),
            ("zones", bool(norm.zones)),
            ("address_objects", bool(norm.address_objects)),
            ("service_objects", bool(norm.service_objects)),
            ("firewall_rules", bool(norm.rules)),
            ("nat_rules", bool(norm.nat_rules)),
            ("routes", bool(norm.routes)),
            ("admin_security", bool(norm.admin.accounts or norm.admin.insecure_services_enabled or norm.admin.idle_timeout_minutes is not None)),
            ("vpn", bool(norm.vpn_tunnels)),
            ("logging_ntp", bool(norm.logging.siem_destinations or norm.logging.ntp_configured is not None or norm.logging.log_forwarding_enabled is not None)),
            ("ha_backup", bool(norm.ha_backup.ha_enabled is not None or norm.ha_backup.backup_configured is not None)),
        ]
        if norm.waf is not None:
            section_map.append(("waf_policies", bool(norm.waf.policies or norm.waf.virtual_servers)))
        if norm.cloud is not None:
            section_map.append(("cloud_config", True))
        for sname, present in section_map:
            if present:
                discovered.append(sname)
                parsed_secs.append(sname)
        unsupported_secs.extend(norm.unparsed_sections)

    # Detect unresolved object references inside active rules
    unresolved: list[str] = []
    known_zones = {z.name.lower() for z in norm.zones} | {i.name.lower() for i in norm.interfaces}
    for rule in norm.rules:
        if not rule.enabled:
            continue
        for addr in (*rule.source_addresses, *rule.destination_addresses):
            al = addr.strip().lower()
            if not al or al in ANY_TOKENS or "/" in addr or "." in addr or ":" in addr:
                continue
            if addr not in norm.address_objects:
                unresolved.append(
                    f"Rule '{rule.name}' references address object '{addr}' not defined in uploaded configuration."
                )
        if known_zones:
            for z in (*rule.source_zones, *rule.destination_zones):
                if z.lower() not in ANY_TOKENS and z.lower() not in known_zones:
                    unresolved.append(
                        f"Rule '{rule.name}' references zone/interface '{z}' not defined in uploaded configuration."
                    )
    unresolved = list(dict.fromkeys(unresolved))[:50]

    # Map incomplete sections -> affected security domains
    affected_domains: set[str] = set()
    for sec in (*partial_secs, *unsupported_secs, *failed_secs):
        sl = sec.lower()
        for key, dom in _SECTION_DOMAIN_MAP.items():
            if key in sl:
                affected_domains.add(dom)
    if unresolved:
        affected_domains.add("rulebase")

    total = max(len(set(discovered) | set(parsed_secs) | set(partial_secs) | set(unsupported_secs) | set(failed_secs)), 1)
    confidence = 0.0 if adapter_is_stub else round(
        ((len(parsed_secs) + 0.5 * len(partial_secs)) / total) * 100.0, 1
    )
    if unresolved:
        confidence = round(max(10.0, confidence - min(25.0, len(unresolved) * 2.5)), 1)

    cov = ParserCoverageReport(
        total_sections_discovered=len(set(discovered) | set(unsupported_secs) | set(failed_secs)),
        parsed_sections=sorted(set(parsed_secs)),
        partial_sections=sorted(set(partial_secs)),
        unsupported_sections=sorted(set(unsupported_secs)),
        failed_sections=sorted(set(failed_secs)),
        unresolved_references=unresolved,
        duplicate_or_conflicting_objects=sorted(set(dups)),
        affected_security_domains=sorted(affected_domains),
        parser_confidence_percent=confidence,
        schema_version_detected=norm.asset.firmware_version,
    )
    norm.parser_coverage = cov

    # Build M25 Configuration Readiness Report with plain-language guidance (Sec 3.1 & 3.5)
    avail: list[str] = []
    missing: list[str] = []
    guidance: list[str] = []
    if norm.asset.assessment_profile.value == "waf":
        checks = [
            ("WAF Policies & Virtual Servers", bool(norm.waf and (norm.waf.policies or norm.waf.virtual_servers))),
            ("Administrative Security", bool(norm.admin.accounts or norm.admin.insecure_services_enabled)),
            ("Logging & NTP", bool(norm.logging.siem_destinations or norm.logging.ntp_configured is not None)),
        ]
    else:
        checks = [
            ("Firewall Security Rules", bool(norm.rules)),
            ("Address Objects", bool(norm.address_objects)),
            ("Interfaces & Zones", bool(norm.interfaces or norm.zones)),
            ("NAT Rules", bool(norm.nat_rules)),
            ("Routing Table", bool(norm.routes)),
            ("Administrative Accounts/Settings", bool(norm.admin.accounts or norm.admin.insecure_services_enabled)),
            ("VPN Tunnels", bool(norm.vpn_tunnels)),
            ("Logging & SIEM Configuration", bool(norm.logging.siem_destinations or norm.logging.log_forwarding_enabled is not None)),
            ("SIEM Delivery Evidence", norm.logging.siem_delivery_verified is True),
            ("HA & Backup Settings", bool(norm.ha_backup.ha_enabled is not None or norm.ha_backup.backup_configured is not None)),
        ]

    for label, ok in checks:
        (avail if ok else missing).append(label)

    if adapter_is_stub:
        status = "Insufficient"
        guidance.append(
            f"Assessment incomplete: Automated parser for {norm.asset.vendor} ({norm.asset.platform}) "
            "is in catalog/manual-only mode. Secrets were redacted safely; perform manual checklist review."
        )
    else:
        if norm.rules and not norm.address_objects:
            guidance.append(
                "Firewall policies were found, but address objects are missing. Upload the full configuration export or validate address references manually."
            )
        if norm.nat_rules and not norm.interfaces:
            guidance.append(
                "NAT rules were found without interface mappings. Verify ingress/egress zone exposure manually."
            )
        if norm.vpn_tunnels and all(v.certificate_expired is None for v in norm.vpn_tunnels):
            guidance.append(
                "VPN settings are present, but certificate validity details are absent. Verify certificate expiry and CRL/OCSP manually."
            )
        if norm.logging.siem_destinations and norm.logging.siem_delivery_verified is not True:
            guidance.append(
                "SIEM destination(s) are configured, but log delivery receipt evidence is missing. Delivery stays NOT ASSESSED until verified."
            )
        for u in unresolved[:5]:
            guidance.append(f"Assessment incomplete: {u}")
        if dups:
            guidance.append(f"Duplicate/conflicting object definition(s) detected: {', '.join(dups[:5])}.")
        if len(avail) >= 6 and not unresolved:
            status = "Ready"
        elif len(avail) >= 3:
            status = "Partial"
        else:
            status = "Insufficient"

    comp_pct = round((len(avail) / len(checks)) * 100.0, 1) if checks else 0.0
    readiness = ConfigurationReadinessReport(
        readiness_status=status,
        completeness_percent=comp_pct,
        available_domains=avail,
        missing_domains=missing,
        unresolved_references=unresolved,
        plain_language_guidance=guidance,
    )
    return cov, readiness
