"""Declarative YAML device-specific assessment profile plugin loader (M3–M7, §4.2)."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from tirinfra.core.config import PROFILES_DIR
from tirinfra.core.enums import ConfidenceTier, DeviceCategory, ExecutionProfile, Severity, ValidationStatus
from tirinfra.core.models import AssetRecord, ComplianceMapping, EvidenceItem, FindingRecord
from tirinfra.core.security import sha256_text


class ProfileCheckRule(BaseModel):
    check_id: str
    title: str
    severity: Severity = Severity.MEDIUM
    min_profile: ExecutionProfile = ExecutionProfile.PASSIVE
    requires_auth: bool = False
    requires_approval: bool = False
    risk_level: Severity = Severity.LOW
    expected_impact: str = "None (read-only metadata check)"
    description: str = ""
    business_impact: str = ""
    remediation: str = ""
    match_ports: list[int] = Field(default_factory=list)
    match_config_false: list[str] = Field(default_factory=list)
    match_config_true: list[str] = Field(default_factory=list)
    match_service_meta_true: list[str] = Field(default_factory=list)
    compliance: dict[str, list[str]] = Field(default_factory=dict)


class DeviceProfilePlugin(BaseModel):
    profile_id: str
    name: str
    vendor: str = "Generic"
    categories: list[DeviceCategory] = Field(default_factory=list)
    passive_only: bool = False
    safety_restrictions: list[str] = Field(default_factory=list)
    applicable_protocols: list[str] = Field(default_factory=list)
    version: str = "1.0.0"
    checks: list[ProfileCheckRule] = Field(default_factory=list)


class PluginCatalog:
    def __init__(self, extra_dirs: list[Path] | None = None) -> None:
        self._profiles: dict[str, DeviceProfilePlugin] = {}
        self.load_dir(PROFILES_DIR)
        for d in extra_dirs or []:
            if d.exists():
                self.load_dir(d)

    def load_dir(self, directory: Path) -> int:
        count = 0
        for path in sorted(directory.glob("*.yaml")):
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                plugin = DeviceProfilePlugin.model_validate(raw)
                self._profiles[plugin.profile_id] = plugin
                count += 1
        return count

    def get(self, profile_id: str) -> DeviceProfilePlugin | None:
        return self._profiles.get(profile_id)

    def list_profiles(self) -> list[DeviceProfilePlugin]:
        return sorted(self._profiles.values(), key=lambda p: p.profile_id)


def evaluate_profile_check(asset: AssetRecord, plugin: DeviceProfilePlugin, check: ProfileCheckRule) -> FindingRecord | None:
    """Evaluate one declarative YAML profile check against already-collected asset metadata & config facts."""
    open_ports = {s.port for s in asset.services}
    triggered_reasons: list[str] = []

    if check.match_ports:
        hit_ports = sorted(open_ports.intersection(check.match_ports))
        if hit_ports:
            triggered_reasons.append(f"open_ports={hit_ports}")

    for key in check.match_config_false:
        if asset.config_facts.get(key) is False:
            triggered_reasons.append(f"config_facts.{key}=False")

    for key in check.match_config_true:
        if asset.config_facts.get(key) is True:
            triggered_reasons.append(f"config_facts.{key}=True")

    for key in check.match_service_meta_true:
        for svc in asset.services:
            if svc.metadata.get(key) is True:
                triggered_reasons.append(f"service[{svc.port}].metadata.{key}=True")

    if not triggered_reasons:
        return None

    fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|{check.check_id}')[:8].upper()}"
    content = f"profile={plugin.profile_id} v{plugin.version} signals={'; '.join(triggered_reasons)}"
    return FindingRecord(
        finding_id=fid,
        engagement_id=asset.engagement_id,
        asset_id=asset.asset_id,
        ip=asset.ip,
        vendor=asset.vendor,
        model=asset.model,
        device_category=asset.device_category,
        rule_id=check.check_id,
        rule_version=plugin.version,
        title=check.title,
        category=f"profile:{plugin.profile_id}",
        severity=check.severity,
        confidence_tier=ConfidenceTier.CONFIGURATION_WEAKNESS,
        validation_status=ValidationStatus.CONFIG_DERIVED if any("config_facts" in r for r in triggered_reasons) else ValidationStatus.OBSERVED,
        business_impact=check.business_impact,
        description=check.description,
        reproduction=f"Inspect asset profile '{plugin.profile_id}' signals ({', '.join(triggered_reasons)}).",
        remediation=check.remediation,
        compliance=ComplianceMapping.model_validate(check.compliance) if check.compliance else ComplianceMapping(),
        evidence=[
            EvidenceItem(
                evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                finding_id=fid,
                evidence_type="metadata",
                summary=f"Profile rule {check.check_id} triggered",
                content=content,
                sha256=sha256_text(content),
                rule_version=plugin.version,
                redacted=True,
            )
        ],
    )
