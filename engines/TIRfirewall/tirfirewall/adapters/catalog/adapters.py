"""Honest registered catalog adapters (detection + redaction + manual checklists).

These 9 enterprise platforms are registered in the vendor matrix with explicit
`catalog_manual_only` status so TIRfirewall NEVER misclassifies their configs or
falsely reports unparsed controls as Passed (SOW Principle #6 & Instruction #17).
"""

from __future__ import annotations

import re
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import make_asset_id
from tirfirewall.core.constants import AdapterSupportTier, AssessmentProfile
from tirfirewall.core.models import (
    AdminSecurityConfig,
    AssetInfo,
    NormalizedFirewallConfig,
)


class _CatalogStubAdapter(FirewallAdapter):
    """Base for registered catalog adapters awaiting full automated parser GA."""

    detection_patterns: tuple[re.Pattern[str], ...] = ()
    manual_note: str = ""

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        hits = sum(1 for p in self.detection_patterns if p.search(text))
        if hits == 0:
            return 0.0
        return min(0.85, 0.35 * hits + 0.15)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        return {
            "_warnings": [
                f"{self.vendor_name} ({self.platform_name}) automated parser is in catalog/manual-review tier; "
                f"secrets were redacted and asset registered. Automated security checks return NOT ASSESSED "
                f"until manual evidence is submitted. {self.manual_note}"
            ],
            "_unparsed_sections": ["full_config_pending_vendor_parser"],
        }

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id(self.vendor_name, source.filename.rsplit(".", 1)[0], source.raw_sha256, source.asset_id),
                vendor=self.vendor_name,
                platform=self.platform_name,
                hostname=source.filename.rsplit(".", 1)[0] or self.adapter_id,
                assessment_profile=self.capabilities.assessment_profile,
                environment=source.environment,
                criticality=source.criticality,
            ),
            admin=AdminSecurityConfig(secret_indicators=source.secret_indicators),
            parse_warnings=parsed.get("_warnings", []),
            unparsed_sections=parsed.get("_unparsed_sections", []),
        )

    def manual_checklist(self) -> list[dict[str, str]]:
        return [
            {"control_id": "MAN-01", "title": "Verify rulebase least privilege & any-any policies", "severity": "High"},
            {"control_id": "MAN-02", "title": "Verify admin MFA, RBAC, and management interface restriction", "severity": "High"},
            {"control_id": "MAN-03", "title": "Verify VPN cryptography (IKEv2, AES-GCM, DH>=14, no Aggressive Mode)", "severity": "High"},
            {"control_id": "MAN-04", "title": "Verify encrypted SIEM log forwarding, NTP sync & delivery receipt", "severity": "Medium"},
            {"control_id": "MAN-05", "title": "Verify firmware lifecycle, vendor advisories, HA & encrypted backups", "severity": "High"},
        ]


class SonicWallAdapter(_CatalogStubAdapter):
    adapter_id = "sonicwall"
    vendor_name = "SonicWall"
    platform_name = "TZ / NSa / NSsp"
    detection_patterns = (re.compile(r"sonicwall", re.I), re.compile(r"SonicOS", re.I), re.compile(r"firewall-access-rule", re.I))
    capabilities = AdapterCapabilities(
        vendor="SonicWall", platform="SonicWall TZ / NSa / NSsp (SonicOS)",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["exp", "cli", "json"],
        api_collection="planned", ssh_collection="planned",
        known_limitations=["Binary/base64 `.exp` backups require CLI `show current-config` text export; automated parser on Phase 6 roadmap."],
    )


class HuaweiUSGAdapter(_CatalogStubAdapter):
    adapter_id = "huawei_usg"
    vendor_name = "Huawei"
    platform_name = "HiSecEngine USG"
    detection_patterns = (re.compile(r"sysname\s+", re.I), re.compile(r"security-policy", re.I), re.compile(r"VRP|USG\d+", re.I))
    capabilities = AdapterCapabilities(
        vendor="Huawei", platform="Huawei HiSecEngine USG",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["cfg", "cli"],
        api_collection="planned", ssh_collection="planned",
        known_limitations=["Automated VRP `display current-configuration` parser on Phase 6 roadmap; use manual checklist."],
    )


class HillstoneAdapter(_CatalogStubAdapter):
    adapter_id = "hillstone"
    vendor_name = "Hillstone Networks"
    platform_name = "E-Series / SG-Series"
    detection_patterns = (re.compile(r"hillstone|stoneos", re.I), re.compile(r"(?m)^rule id \d+"))
    capabilities = AdapterCapabilities(
        vendor="Hillstone Networks", platform="Hillstone E / SG (StoneOS)",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["cli", "cfg"],
        known_limitations=["Automated StoneOS parser on Phase 6 roadmap; use manual checklist."],
    )


class WatchGuardAdapter(_CatalogStubAdapter):
    """Deduplicated single WatchGuard adapter supporting TZ/M/Firebox model variants."""

    adapter_id = "watchguard_firebox"
    vendor_name = "WatchGuard"
    platform_name = "Firebox"
    detection_patterns = (re.compile(r"<profile>.*firebox|watchguard", re.I), re.compile(r"for-version=.*XTM|Fireware", re.I))
    capabilities = AdapterCapabilities(
        vendor="WatchGuard", platform="WatchGuard Firebox (all models via single adapter)",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["xml", "cli"],
        known_limitations=["Deduplicated from draft SOW duplicate entry; XML/Fireware parser on Phase 6 roadmap."],
    )


class ForcepointAdapter(_CatalogStubAdapter):
    adapter_id = "forcepoint_ngfw"
    vendor_name = "Forcepoint"
    platform_name = "NGFW (SMC)"
    detection_patterns = (re.compile(r"forcepoint|stonesoft", re.I), re.compile(r"smc_export|fw_policy", re.I))
    capabilities = AdapterCapabilities(
        vendor="Forcepoint", platform="Forcepoint NGFW",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["xml", "json"],
        known_limitations=["SMC export parser on Phase 6 roadmap; use manual checklist."],
    )


class BarracudaAdapter(_CatalogStubAdapter):
    adapter_id = "barracuda_cloudgen"
    vendor_name = "Barracuda"
    platform_name = "CloudGen Firewall"
    detection_patterns = (re.compile(r"barracuda|cloudgen", re.I), re.compile(r"phion|boxnet", re.I))
    capabilities = AdapterCapabilities(
        vendor="Barracuda", platform="Barracuda CloudGen Firewall",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["par", "cli", "json"],
        known_limitations=["`.par` archive/REST parser on Phase 6 roadmap; use manual checklist."],
    )


class UbiquitiAdapter(_CatalogStubAdapter):
    adapter_id = "ubiquiti_unifi"
    vendor_name = "Ubiquiti"
    platform_name = "UniFi Gateway / UXG"
    detection_patterns = (re.compile(r"ubnt|unifi|uxg", re.I), re.compile(r"firewall_rule|networkconf", re.I))
    capabilities = AdapterCapabilities(
        vendor="Ubiquiti", platform="Ubiquiti UniFi Gateway / UXG",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["json", "cfg"],
        known_limitations=["Controller JSON export parser on Phase 6 roadmap; use manual checklist."],
    )


class AristaAdapter(_CatalogStubAdapter):
    adapter_id = "arista_security"
    vendor_name = "Arista"
    platform_name = "Arista Security Ecosystem"
    manual_note = (
        "Validate exact Arista product scope (e.g., EOS ACL/MSS, CloudEOS, NG Firewall/Untangle) "
        "before applying traditional firewall benchmarks."
    )
    detection_patterns = (re.compile(r"arista|cloudeos|eos\s+version", re.I), re.compile(r"ip access-list", re.I))
    capabilities = AdapterCapabilities(
        vendor="Arista", platform="Arista Security Ecosystem (scope-validated)",
        support_tier=AdapterSupportTier.CATALOG_STUB,
        assessment_profile=AssessmentProfile.HYBRID,
        config_formats=["cli", "json"],
        known_limitations=[
            "Not every Arista platform is a traditional stateful NGFW; product capability must be validated per asset.",
        ],
    )


class SangforAdapter(_CatalogStubAdapter):
    adapter_id = "sangfor_ngaf"
    vendor_name = "Sangfor"
    platform_name = "NGAF"
    detection_patterns = (re.compile(r"sangfor|ngaf", re.I),)
    capabilities = AdapterCapabilities(
        vendor="Sangfor", platform="Sangfor NGAF",
        support_tier=AdapterSupportTier.CATALOG_STUB, config_formats=["xml", "json", "cli"],
        known_limitations=["Automated parser on Phase 6 roadmap; use manual checklist."],
    )


CATALOG_STUB_ADAPTERS: list[type[FirewallAdapter]] = [
    SonicWallAdapter,
    HuaweiUSGAdapter,
    HillstoneAdapter,
    WatchGuardAdapter,
    ForcepointAdapter,
    BarracudaAdapter,
    UbiquitiAdapter,
    AristaAdapter,
    SangforAdapter,
]
