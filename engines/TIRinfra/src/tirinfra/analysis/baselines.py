"""Versioned Security Hardening Baseline Evaluator (M12)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from tirinfra.core.config import BASELINES_DIR
from tirinfra.core.enums import ConfidenceTier, Severity, ValidationStatus
from tirinfra.core.models import AssetRecord, ComplianceMapping, EvidenceItem, FindingRecord
from tirinfra.core.security import sha256_text


class BaselineRule(BaseModel):
    rule_id: str
    title: str
    severity: Severity = Severity.MEDIUM
    description: str = ""
    remediation: str = ""
    check_type: str
    params: dict[str, Any] = Field(default_factory=dict)
    compliance: dict[str, list[str]] = Field(default_factory=dict)


class BaselinePack(BaseModel):
    baseline_id: str
    name: str
    version: str = "1.0.0"
    rules: list[BaselineRule] = Field(default_factory=list)


def load_baselines(extra_dirs: list[Path] | None = None) -> list[BaselinePack]:
    packs: list[BaselinePack] = []
    dirs = [BASELINES_DIR, *(extra_dirs or [])]
    for d in dirs:
        if not d.exists():
            continue
        for path in sorted(d.glob("*.yaml")):
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                packs.append(BaselinePack.model_validate(raw))
    return packs


def _make_baseline_finding(asset: AssetRecord, pack: BaselinePack, rule: BaselineRule, detail: str) -> FindingRecord:
    fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|{rule.rule_id}')[:8].upper()}"
    content = f"baseline={pack.baseline_id} v{pack.version} rule={rule.rule_id} detail={detail}"
    return FindingRecord(
        finding_id=fid,
        engagement_id=asset.engagement_id,
        asset_id=asset.asset_id,
        ip=asset.ip,
        vendor=asset.vendor,
        model=asset.model,
        device_category=asset.device_category,
        rule_id=rule.rule_id,
        rule_version=pack.version,
        title=rule.title,
        category="baseline",
        severity=rule.severity,
        confidence_tier=ConfidenceTier.CONFIGURATION_WEAKNESS,
        validation_status=ValidationStatus.CONFIG_DERIVED if "config_facts" in detail else ValidationStatus.OBSERVED,
        business_impact=rule.description,
        description=rule.description,
        reproduction=f"Compare asset '{asset.hostname or asset.ip}' against baseline '{pack.name}' ({rule.rule_id}).",
        remediation=rule.remediation,
        compliance=ComplianceMapping.model_validate(rule.compliance) if rule.compliance else ComplianceMapping(),
        evidence=[
            EvidenceItem(
                evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                finding_id=fid,
                evidence_type="metadata",
                summary=f"Baseline rule {rule.rule_id} failed",
                content=content,
                sha256=sha256_text(content),
                rule_version=pack.version,
            )
        ],
    )


def evaluate_baselines(asset: AssetRecord, packs: list[BaselinePack]) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    open_ports = {s.port for s in asset.services}
    for pack in packs:
        for rule in pack.rules:
            ct = rule.check_type
            p = rule.params
            cats = set(p.get("categories", []))
            if cats and asset.device_category.value not in cats:
                continue

            if ct == "forbid_port":
                hit = sorted(open_ports.intersection(int(x) for x in p.get("ports", [])))
                if hit:
                    findings.append(_make_baseline_finding(asset, pack, rule, f"forbidden_ports_open={hit}"))
            elif ct == "forbid_tls_versions":
                bad = set(p.get("versions", []))
                for svc in asset.services:
                    if svc.tls_enabled and svc.tls_version in bad:
                        findings.append(
                            _make_baseline_finding(asset, pack, rule, f"port={svc.port} tls_version={svc.tls_version}")
                        )
                        break
            elif ct == "require_config_true":
                key = str(p.get("key", ""))
                if key and asset.config_facts.get(key) is False:
                    findings.append(_make_baseline_finding(asset, pack, rule, f"config_facts.{key}=False"))
            elif ct == "forbid_zone_for_categories":
                zones = set(p.get("zones", []))
                if asset.zone.value in zones:
                    findings.append(_make_baseline_finding(asset, pack, rule, f"zone={asset.zone.value}"))
            elif ct == "require_vlan_assigned":
                if not asset.vlan.strip():
                    findings.append(_make_baseline_finding(asset, pack, rule, "vlan=UNASSIGNED"))
    return findings
