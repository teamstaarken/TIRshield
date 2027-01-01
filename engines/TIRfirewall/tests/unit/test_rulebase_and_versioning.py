"""Unit tests for rulebase engine, object expansion, versioning, and risk scoring."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from tirfirewall.core.constants import (
    ControlStatus,
    Severity,
    VulnerabilityApplicability,
)
from tirfirewall.core.models import (
    AddressObject,
    AssetInfo,
    FirewallRule,
    NormalizedFirewallConfig,
    SecurityZone,
    ZoneCategory,
)
from tirfirewall.engines.attack_path.engine import analyze_attack_paths
from tirfirewall.engines.firmware.versioning import parse_vendor_version, version_in_range
from tirfirewall.engines.risk.engine import correlate_exposures, deduplicate_and_score_findings
from tirfirewall.engines.rulebase.engine import analyze_rulebase
from tirfirewall.engines.rulebase.resolver import expand_addresses, expand_services, service_set_covers


def test_cyclic_address_group_terminates_safely() -> None:
    objs = {
        "G1": AddressObject(name="G1", obj_type="group", members=["G2"]),
        "G2": AddressObject(name="G2", obj_type="group", members=["G1", "10.0.0.0/24"]),
    }
    res = expand_addresses(["G1"], objs)
    assert res.cycle_detected is True
    assert any(str(n) == "10.0.0.0/24" for n in res.networks)


def test_service_interval_coverage() -> None:
    sup = expand_services(["tcp/1-1024"], {})
    sub = expand_services(["HTTPS"], {})
    other = expand_services(["tcp/8443"], {})
    assert service_set_covers(sup, sub) is True
    assert service_set_covers(sup, other) is False


def test_rulebase_detects_shadow_conflict_expired_unused_and_ipv6_parity() -> None:
    past = datetime.now(UTC) - timedelta(days=10)
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="a1", vendor="Fortinet", platform="FortiGate", hostname="fw-unit"),
        zones=[
            SecurityZone(name="WAN", category=ZoneCategory.UNTRUST),
            SecurityZone(name="DMZ", category=ZoneCategory.DMZ),
            SecurityZone(name="DB", category=ZoneCategory.CRITICAL),
        ],
        ipv6_enabled_on_interfaces=True,
        rules=[
            FirewallRule(
                rule_id="1", name="Broad_Allow", order=1,
                source_zones=["WAN"], destination_zones=["DMZ"],
                source_addresses=["0.0.0.0/0"], destination_addresses=["192.168.1.0/24"],
                services=["tcp/80-443"], action="allow", logging_enabled=False,
                hit_count=0, hit_count_available=True, observation_window_days=120,
            ),
            FirewallRule(
                rule_id="2", name="Shadowed_Deny", order=2,
                source_zones=["WAN"], destination_zones=["DMZ"],
                source_addresses=["1.2.3.4/32"], destination_addresses=["192.168.1.10/32"],
                services=["HTTPS"], action="deny", logging_enabled=True,
            ),
            FirewallRule(
                rule_id="3", name="Expired_Temp", order=3,
                source_zones=["DMZ"], destination_zones=["DB"],
                source_addresses=["192.168.1.10/32"], destination_addresses=["10.20.0.10/32"],
                services=["tcp/3306"], action="allow", logging_enabled=True,
                expires_at=past, comment="temp migration",
                hit_count=0, hit_count_available=True, observation_window_days=5,
            ),
        ],
    )
    findings, opts, usages = analyze_rulebase(norm)
    ids = {f.check_id for f in findings}
    assert "RB-012" in ids  # missing logging
    assert "RB-018" in ids  # conflicting shadowed deny rule
    assert "RB-011" in ids  # expired rule
    assert "RB-021" in ids  # missing default deny
    assert "RB-026" in ids  # IPv6 parity gap
    assert any(u.status == "Confirmed Unused" for u in usages)
    assert any(u.status == "Potentially Unused" for u in usages)
    assert len(opts) >= 1


def test_attack_path_multi_hop_and_confidence() -> None:
    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="a2", vendor="Fortinet", platform="FortiGate", hostname="fw-path"),
        zones=[
            SecurityZone(name="WAN", category=ZoneCategory.UNTRUST),
            SecurityZone(name="DMZ", category=ZoneCategory.DMZ),
            SecurityZone(name="PROD-DB", category=ZoneCategory.CRITICAL),
        ],
        rules=[
            FirewallRule(rule_id="1", name="WAN_DMZ", order=1, source_zones=["WAN"], destination_zones=["DMZ"], services=["HTTPS"], action="allow"),
            FirewallRule(rule_id="2", name="DMZ_DB", order=2, source_zones=["DMZ"], destination_zones=["PROD-DB"], services=["tcp/5432"], action="allow"),
        ],
    )
    paths = analyze_attack_paths(norm)
    assert any(p.hops == ["WAN", "DMZ", "PROD-DB"] and p.severity == Severity.CRITICAL for p in paths)
    assert all(p.confidence.value == "theoretical_path" for p in paths)


def test_branch_aware_vendor_version_comparison() -> None:
    # FortiOS 7.0.15 MUST NOT be flagged as affected by a 7.2.x (<7.2.7) advisory!
    v_70 = parse_vendor_version("Fortinet", "7.0.15")
    v_72_vuln = parse_vendor_version("Fortinet", "7.2.5")
    v_72_fixed = parse_vendor_version("Fortinet", "7.2.7")
    assert v_70 is not None and v_72_vuln is not None and v_72_fixed is not None
    assert version_in_range(v_70, "7.2", "7.2.0", "7.2.7") is False
    assert version_in_range(v_72_vuln, "7.2", "7.2.0", "7.2.7") is True
    assert version_in_range(v_72_fixed, "7.2", "7.2.0", "7.2.7") is False

    # PAN-OS hotfix comparison
    pa_vuln = parse_vendor_version("Palo Alto Networks", "10.2.8")
    pa_fixed = parse_vendor_version("Palo Alto Networks", "10.2.9-h1")
    assert pa_vuln is not None and pa_fixed is not None
    assert version_in_range(pa_vuln, "10.2", "10.2.0", "10.2.9-h1") is True
    assert version_in_range(pa_fixed, "10.2", "10.2.0", "10.2.9-h1") is False

    # Cisco ASA interim build comparison
    asa_vuln = parse_vendor_version("Cisco", "9.16(4)50")
    asa_fixed = parse_vendor_version("Cisco", "9.16(4)57")
    assert asa_vuln is not None and asa_fixed is not None
    assert version_in_range(asa_vuln, "9.16", "9.16(1)", "9.16(4)57") is True
    assert version_in_range(asa_fixed, "9.16", "9.16(1)", "9.16(4)57") is False

    # Check Point Jumbo Hotfix Take
    cp_vuln = parse_vendor_version("Check Point", "R81.20", hotfix_or_take="55")
    cp_fixed = parse_vendor_version("Check Point", "R81.20", hotfix_or_take="68")
    assert cp_vuln is not None and cp_fixed is not None
    assert version_in_range(cp_vuln, "R81.20", "R81.20", "R81.20.0.63") is True
    assert version_in_range(cp_fixed, "R81.20", "R81.20", "R81.20.0.63") is False


def test_correlated_exposures_do_not_inflate_finding_count() -> None:
    from tirfirewall.core.finding import Finding

    norm = NormalizedFirewallConfig(
        asset=AssetInfo(asset_id="c1", vendor="Fortinet", platform="FortiGate", hostname="fw-corr")
    )
    raw = [
        Finding(
            check_id="ADM-001", module_id="M08", title="Mgmt on WAN", asset_id="c1", target="wan",
            severity=Severity.CRITICAL, observation="o", technical_evidence="e",
            security_impact="s", business_impact="b", recommendation="r",
        ),
        Finding(
            check_id="ADM-005", module_id="M08", title="No MFA", asset_id="c1", target="mfa",
            severity=Severity.HIGH, observation="o", technical_evidence="e",
            security_impact="s", business_impact="b", recommendation="r",
        ),
    ]
    deduped = deduplicate_and_score_findings(raw, norm)
    chains = correlate_exposures(deduped, norm)
    assert len(deduped) == 2
    assert len(chains) == 1
    assert set(chains[0].member_finding_ids) == {"FW-001", "FW-002"}
    assert deduped[0].cvss_score is None  # NEVER fabricate CVSS for config findings
    assert deduped[0].internal_risk is not None
    assert ControlStatus.NOT_ASSESSED.value == "NOT ASSESSED"
    assert VulnerabilityApplicability.CONFIRMED_AFFECTED.value == "Confirmed Affected"
