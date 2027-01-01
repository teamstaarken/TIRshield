"""Netgate pfSense Plus / CE XML configuration adapter."""

from __future__ import annotations

from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.bsd_pf import normalize_pf_xml
from tirfirewall.core.constants import AdapterSupportTier, AssessmentProfile, NatPolicyOrder
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.security.safe_io import parse_xml_safe


class PfSenseAdapter(FirewallAdapter):
    adapter_id = "netgate_pfsense"
    vendor_name = "Netgate"
    platform_name = "pfSense Plus / CE"
    capabilities = AdapterCapabilities(
        vendor="Netgate",
        platform="pfSense Plus / CE (XML config.xml)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.NETWORK_FIREWALL,
        config_formats=["xml"],
        config_upload=True,
        api_collection="planned",
        ssh_collection="read_only_connector",
        hit_counters=False,
        nat_correlation=True,
        nat_policy_order=NatPolicyOrder.POST_NAT_DEST,
        vpn_assessment=True,
        ha_backup_assessment=True,
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        if "<pfsense>" in text:
            return 0.95
        return 0.0

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        return {"root": parse_xml_safe(source.redacted_text), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        return normalize_pf_xml(parsed["root"], source, "Netgate", "pfSense Plus", "pfSense")
