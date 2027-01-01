"""Vendor adapter registry, auto-detection, and canonical 29-platform capability matrix."""

from __future__ import annotations

from typing import Any

from tirfirewall.adapters.base import ConfigSource, FirewallAdapter
from tirfirewall.adapters.catalog.adapters import CATALOG_STUB_ADAPTERS
from tirfirewall.adapters.checkpoint.adapter import CheckPointAdapter
from tirfirewall.adapters.cisco.adapter import CiscoASAAdapter
from tirfirewall.adapters.cloud.adapter import CloudFirewallAdapter
from tirfirewall.adapters.f5.adapter import F5AWAFAdapter
from tirfirewall.adapters.fortinet.adapter import FortinetAdapter
from tirfirewall.adapters.juniper.adapter import JuniperSRXAdapter
from tirfirewall.adapters.mikrotik.adapter import MikroTikAdapter
from tirfirewall.adapters.opnsense.adapter import OPNsenseAdapter
from tirfirewall.adapters.paloalto.adapter import PaloAltoAdapter
from tirfirewall.adapters.pfsense.adapter import PfSenseAdapter
from tirfirewall.adapters.sophos.adapter import SophosAdapter
from tirfirewall.core.exceptions import UnsupportedVendorError

# Canonical 29-platform capability matrix (19 Enterprise [WatchGuard deduplicated once] + 10 Cloud/Virtual)
VENDOR_CAPABILITY_MATRIX: list[dict[str, Any]] = [
    # 19 Enterprise Platforms
    {"no": 1, "category": "Enterprise", "vendor": "Fortinet", "platform": "FortiGate", "adapter_id": "fortinet_fortigate", "tier": "production_ready", "formats": "CLI (.conf/.cfg)", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 2, "category": "Enterprise", "vendor": "Palo Alto Networks", "platform": "PA / VM / CN Series", "adapter_id": "paloalto_panos", "tier": "production_ready", "formats": "XML, set CLI", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 3, "category": "Enterprise", "vendor": "Cisco", "platform": "ASA / Firepower / Secure Firewall", "adapter_id": "cisco_asa", "tier": "production_ready", "formats": "CLI (.cfg/.txt)", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 4, "category": "Enterprise", "vendor": "SonicWall", "platform": "TZ / NSa / NSsp", "adapter_id": "sonicwall", "tier": "catalog_manual_only", "formats": "CLI/EXP (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 5, "category": "Enterprise", "vendor": "Check Point", "platform": "Quantum / CloudGuard", "adapter_id": "checkpoint_quantum", "tier": "production_ready", "formats": "JSON, Gaia clish", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 6, "category": "Enterprise", "vendor": "Sophos", "platform": "XG / XGS (SFOS)", "adapter_id": "sophos_sfos", "tier": "production_ready", "formats": "XML", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 7, "category": "Enterprise", "vendor": "Juniper Networks", "platform": "SRX", "adapter_id": "juniper_srx", "tier": "production_ready", "formats": "Junos set CLI", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 8, "category": "Enterprise", "vendor": "Huawei", "platform": "HiSecEngine USG", "adapter_id": "huawei_usg", "tier": "catalog_manual_only", "formats": "CLI (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 9, "category": "Enterprise", "vendor": "Hillstone Networks", "platform": "E / SG Series", "adapter_id": "hillstone", "tier": "catalog_manual_only", "formats": "CLI (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 10, "category": "Enterprise", "vendor": "WatchGuard", "platform": "Firebox (deduplicated)", "adapter_id": "watchguard_firebox", "tier": "catalog_manual_only", "formats": "XML/CLI (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 11, "category": "Enterprise", "vendor": "Forcepoint", "platform": "NGFW", "adapter_id": "forcepoint_ngfw", "tier": "catalog_manual_only", "formats": "XML/JSON (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 12, "category": "Enterprise", "vendor": "Barracuda", "platform": "CloudGen Firewall", "adapter_id": "barracuda_cloudgen", "tier": "catalog_manual_only", "formats": "PAR/CLI (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 13, "category": "Enterprise", "vendor": "Netgate", "platform": "pfSense Plus / CE", "adapter_id": "netgate_pfsense", "tier": "production_ready", "formats": "XML (config.xml)", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 14, "category": "Enterprise", "vendor": "OPNsense", "platform": "OPNsense", "adapter_id": "opnsense", "tier": "production_ready", "formats": "XML (config.xml)", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 15, "category": "Enterprise", "vendor": "MikroTik", "platform": "RouterOS", "adapter_id": "mikrotik_routeros", "tier": "production_ready", "formats": "RSC CLI", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 16, "category": "Enterprise", "vendor": "Ubiquiti", "platform": "UniFi Gateway / UXG", "adapter_id": "ubiquiti_unifi", "tier": "catalog_manual_only", "formats": "JSON (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    {"no": 17, "category": "Enterprise", "vendor": "Arista", "platform": "Arista Security Ecosystem*", "adapter_id": "arista_security", "tier": "catalog_manual_only", "formats": "CLI/JSON (manual)", "api_ssh": "Planned", "profile": "hybrid"},
    {"no": 18, "category": "Enterprise", "vendor": "F5", "platform": "BIG-IP Advanced WAF", "adapter_id": "f5_bigip_awaf", "tier": "production_ready", "formats": "JSON, tmsh", "api_ssh": "Library only (no CLI)", "profile": "waf"},
    {"no": 19, "category": "Enterprise", "vendor": "Sangfor", "platform": "NGAF", "adapter_id": "sangfor_ngaf", "tier": "catalog_manual_only", "formats": "XML/JSON (manual)", "api_ssh": "Planned", "profile": "network_firewall"},
    # 10 Cloud & Virtual Platforms
    {"no": 20, "category": "Cloud/Virtual", "vendor": "AWS", "platform": "AWS Network Firewall", "adapter_id": "cloud_firewall_json", "tier": "beta_parser", "formats": "JSON/YAML export", "api_ssh": "Read-only SDK stub", "profile": "cloud_firewall"},
    {"no": 21, "category": "Cloud/Virtual", "vendor": "Microsoft Azure", "platform": "Azure Firewall", "adapter_id": "cloud_firewall_json", "tier": "beta_parser", "formats": "ARM JSON/YAML", "api_ssh": "Read-only SDK stub", "profile": "cloud_firewall"},
    {"no": 22, "category": "Cloud/Virtual", "vendor": "Google Cloud", "platform": "Google Cloud NGFW", "adapter_id": "cloud_firewall_json", "tier": "beta_parser", "formats": "JSON/YAML export", "api_ssh": "Read-only SDK stub", "profile": "cloud_firewall"},
    {"no": 23, "category": "Cloud/Virtual", "vendor": "Cloudflare", "platform": "Cloudflare One / Gateway", "adapter_id": "cloud_firewall_json", "tier": "beta_parser", "formats": "JSON/YAML export", "api_ssh": "Read-only API stub", "profile": "cloud_firewall"},
    {"no": 24, "category": "Cloud/Virtual", "vendor": "VMware", "platform": "NSX Distributed Firewall", "adapter_id": "cloud_firewall_json", "tier": "beta_parser", "formats": "JSON/YAML export", "api_ssh": "Read-only API stub", "profile": "cloud_firewall"},
    {"no": 25, "category": "Cloud/Virtual", "vendor": "Cisco", "platform": "Secure Firewall Virtual (ASAv)", "adapter_id": "cisco_asa", "tier": "production_ready", "formats": "CLI (.cfg/.txt)", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 26, "category": "Cloud/Virtual", "vendor": "Fortinet", "platform": "FortiGate-VM", "adapter_id": "fortinet_fortigate", "tier": "production_ready", "formats": "CLI (.conf/.cfg)", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 27, "category": "Cloud/Virtual", "vendor": "Palo Alto Networks", "platform": "VM-Series / CN-Series", "adapter_id": "paloalto_panos", "tier": "production_ready", "formats": "XML, set CLI", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 28, "category": "Cloud/Virtual", "vendor": "Check Point", "platform": "CloudGuard", "adapter_id": "checkpoint_quantum", "tier": "production_ready", "formats": "JSON, Gaia clish", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
    {"no": 29, "category": "Cloud/Virtual", "vendor": "Juniper Networks", "platform": "vSRX", "adapter_id": "juniper_srx", "tier": "production_ready", "formats": "Junos set CLI", "api_ssh": "Library only (no CLI)", "profile": "network_firewall"},
]


class AdapterRegistry:
    """Central registry resolving adapters explicitly or by heuristic detection."""

    def __init__(self) -> None:
        self._adapters: dict[str, FirewallAdapter] = {}
        core_classes: list[type[FirewallAdapter]] = [
            FortinetAdapter,
            PaloAltoAdapter,
            CiscoASAAdapter,
            CheckPointAdapter,
            SophosAdapter,
            JuniperSRXAdapter,
            PfSenseAdapter,
            OPNsenseAdapter,
            MikroTikAdapter,
            F5AWAFAdapter,
            CloudFirewallAdapter,
            *CATALOG_STUB_ADAPTERS,
        ]
        for cls in core_classes:
            inst = cls()
            self._adapters[inst.adapter_id] = inst

    def list_adapters(self) -> list[FirewallAdapter]:
        return list(self._adapters.values())

    def get(self, adapter_id_or_alias: str) -> FirewallAdapter:
        key = adapter_id_or_alias.strip().lower()
        if key in self._adapters:
            return self._adapters[key]
        # Friendly aliases
        aliases = {
            "fortinet": "fortinet_fortigate",
            "fortigate": "fortinet_fortigate",
            "paloalto": "paloalto_panos",
            "panos": "paloalto_panos",
            "pan-os": "paloalto_panos",
            "cisco": "cisco_asa",
            "asa": "cisco_asa",
            "ftd": "cisco_asa",
            "checkpoint": "checkpoint_quantum",
            "cp": "checkpoint_quantum",
            "sophos": "sophos_sfos",
            "juniper": "juniper_srx",
            "srx": "juniper_srx",
            "pfsense": "netgate_pfsense",
            "opnsense": "opnsense",
            "mikrotik": "mikrotik_routeros",
            "routeros": "mikrotik_routeros",
            "f5": "f5_bigip_awaf",
            "awaf": "f5_bigip_awaf",
            "cloud": "cloud_firewall_json",
            "aws": "cloud_firewall_json",
            "azure": "cloud_firewall_json",
            "gcp": "cloud_firewall_json",
            "cloudflare": "cloud_firewall_json",
            "nsx": "cloud_firewall_json",
            "watchguard": "watchguard_firebox",
            "huawei": "huawei_usg",
            "sonicwall": "sonicwall",
            "hillstone": "hillstone",
            "forcepoint": "forcepoint_ngfw",
            "barracuda": "barracuda_cloudgen",
            "ubiquiti": "ubiquiti_unifi",
            "arista": "arista_security",
            "sangfor": "sangfor_ngaf",
        }
        if key in aliases and aliases[key] in self._adapters:
            return self._adapters[aliases[key]]
        raise UnsupportedVendorError(
            f"Unknown vendor/adapter '{adapter_id_or_alias}'. Use `tirfirewall vendors` to list supported adapters."
        )

    def detect(self, source: ConfigSource, min_confidence: float = 0.35) -> tuple[FirewallAdapter, float]:
        """Auto-detect best matching vendor adapter with confidence score."""
        scored = [(adapter.detect_vendor(source), adapter) for adapter in self._adapters.values()]
        scored.sort(key=lambda pair: (pair[0], 1 if pair[1].capabilities.support_tier.value == "production_ready" else 0), reverse=True)
        best_score, best_adapter = scored[0]
        if best_score < min_confidence:
            raise UnsupportedVendorError(
                f"Could not reliably identify vendor for '{source.filename}' (best={best_adapter.adapter_id}, confidence={best_score:.2f}). "
                f"Specify --vendor explicitly."
            )
        return best_adapter, round(best_score, 2)
