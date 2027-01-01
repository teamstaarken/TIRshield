"""Mandatory vendor adapter contract, capability declarations, and result envelopes.

Resolves SOW Section 4.3 weaknesses:
- Explicit capability matrix instead of silently returning None.
- Immutable ConfigSource carrying raw SHA-256 and redacted working text.
- Stateless `get_firmware_information(normalized)`.
- Partial-parse diagnostics (`warnings`, `errors`, `unparsed_sections`, `completeness_score`).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from tirfirewall.core.constants import (
    AdapterSupportTier,
    AssessmentProfile,
    NatPolicyOrder,
)
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import NormalizedFirewallConfig, SecretIndicator


class AdapterCapabilities(BaseModel):
    """Machine-readable vendor adapter capability declaration."""

    vendor: str
    platform: str
    support_tier: AdapterSupportTier = AdapterSupportTier.PRODUCTION
    assessment_profile: AssessmentProfile = AssessmentProfile.NETWORK_FIREWALL
    config_formats: list[str] = Field(default_factory=list)
    config_upload: bool = True
    api_collection: str = "planned"  # supported | read_only_connector | planned | unsupported
    ssh_collection: str = "planned"
    netconf_collection: str = "unsupported"
    hit_counters: bool = False
    nat_correlation: bool = False
    nat_policy_order: NatPolicyOrder = NatPolicyOrder.UNKNOWN
    vpn_assessment: bool = False
    ha_backup_assessment: bool = False
    waf_assessment: bool = False
    cloud_assessment: bool = False
    is_virtual: bool = False
    is_cloud: bool = False
    known_limitations: list[str] = Field(default_factory=list)


class UnsupportedCapabilityResult(BaseModel):
    """Explicitly returned when a vendor adapter does not support an operation."""

    supported: bool = False
    vendor: str
    capability: str
    reason: str
    manual_guidance: str = "Perform manual analyst review and submit evidence via `tirfirewall manual`."


class ConfigSource(BaseModel):
    """Normalized configuration input envelope passed into adapters."""

    filename: str
    raw_sha256: str
    redacted_sha256: str
    redacted_text: str
    format_hint: str = "unknown"  # cli | xml | json | yaml | rsc | clish | unknown
    secrets_redacted_count: int = 0
    redaction_categories: dict[str, int] = Field(default_factory=dict)
    secret_indicators: list[SecretIndicator] = Field(default_factory=list)
    asset_id: str | None = None
    environment: str = "production"
    criticality: str = "high"


@dataclass
class ParseResult:
    """Structured output of vendor configuration parsing + normalization."""

    normalized: NormalizedFirewallConfig | None = None
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    unparsed_sections: list[str] = field(default_factory=list)
    completeness_score: float = 0.0
    raw_parsed: dict[str, Any] = field(default_factory=dict)


class FirewallAdapter(ABC):
    """Base contract implemented by every firewall, WAF, and cloud adapter."""

    adapter_id: str
    vendor_name: str
    platform_name: str
    capabilities: AdapterCapabilities

    @abstractmethod
    def detect_vendor(self, source: ConfigSource) -> float:
        """Return confidence score 0.0..1.0 indicating match probability."""

    def detect_platform(self, source: ConfigSource) -> str:
        return self.platform_name

    def collect_configuration(self, connection: Any) -> UnsupportedCapabilityResult | ConfigSource:
        return UnsupportedCapabilityResult(
            vendor=self.vendor_name,
            capability="live_collection",
            reason=f"Live collection not implemented/configured for {self.platform_name}; use offline config upload.",
        )

    @abstractmethod
    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        """Parse redacted configuration text into vendor-intermediate dictionary."""

    @abstractmethod
    def normalize_configuration(
        self,
        parsed: dict[str, Any],
        source: ConfigSource,
    ) -> NormalizedFirewallConfig:
        """Map vendor-intermediate dictionary into canonical NormalizedFirewallConfig."""

    def parse_and_normalize(self, source: ConfigSource) -> ParseResult:
        """Convenience wrapper isolating parse warnings and scoring completeness."""
        warnings: list[str] = []
        errors: list[str] = []
        try:
            parsed = self.parse_configuration(source)
            warnings.extend(parsed.get("_warnings", []))
            unparsed = parsed.get("_unparsed_sections", [])
            norm = self.normalize_configuration(parsed, source)
            norm.raw_sha256 = source.raw_sha256
            norm.redacted_sha256 = source.redacted_sha256
            norm.source_filename = source.filename
            norm.source_format = source.format_hint
            norm.secrets_redacted_count = source.secrets_redacted_count
            norm.redaction_categories = source.redaction_categories
            norm.parse_warnings = list(dict.fromkeys([*norm.parse_warnings, *warnings]))
            norm.unparsed_sections = list(dict.fromkeys([*norm.unparsed_sections, *unparsed]))
            norm.completeness_score = compute_completeness_score(norm)
            return ParseResult(
                normalized=norm,
                warnings=norm.parse_warnings,
                errors=errors,
                unparsed_sections=norm.unparsed_sections,
                completeness_score=norm.completeness_score,
                raw_parsed=parsed,
            )
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            return ParseResult(normalized=None, warnings=warnings, errors=errors, completeness_score=0.0)

    def run_security_checks(self, normalized: NormalizedFirewallConfig) -> list[Finding]:
        """Optional vendor-specific checks supplementing the common assessment engines."""
        return []

    def get_firmware_information(self, normalized: NormalizedFirewallConfig) -> dict[str, Any]:
        return {
            "vendor": normalized.asset.vendor,
            "platform": normalized.asset.platform,
            "model": normalized.asset.model,
            "firmware_version": normalized.asset.firmware_version,
            "build_number": normalized.asset.build_number,
            "hotfix_or_take": normalized.asset.hotfix_or_take,
        }

    def validate_findings(self, findings: list[Finding]) -> list[Finding]:
        """Hook allowing adapters to annotate vendor-specific caveats on findings."""
        return findings

    def manual_checklist(self) -> list[dict[str, str]]:
        """Vendor-specific manual verification items (used especially for stub/beta adapters)."""
        return []


def compute_completeness_score(norm: NormalizedFirewallConfig) -> float:
    """Estimate normalized config richness 0..100 based on populated sections."""
    checks = [
        bool(norm.asset.hostname and norm.asset.hostname != "unknown-device"),
        bool(norm.asset.firmware_version),
        bool(norm.interfaces),
        bool(norm.zones),
        bool(norm.rules) or bool(norm.waf and norm.waf.policies),
        bool(norm.address_objects) or bool(norm.waf and norm.waf.virtual_servers),
        bool(norm.admin.accounts or norm.admin.insecure_services_enabled or norm.admin.https_enabled is not None),
        bool(norm.logging.siem_destinations or norm.logging.traffic_logging_enabled is not None or norm.logging.ntp_configured is not None),
        bool(norm.vpn_tunnels or norm.waf),
        bool(norm.ha_backup.ha_enabled is not None or norm.ha_backup.backup_configured is not None),
    ]
    return round((sum(1 for c in checks if c) / len(checks)) * 100.0, 1)
