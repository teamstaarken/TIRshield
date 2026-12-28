"""Authentication & access posture checks + lockout-guarded approved credential hook (M9).

Never runs password spraying, brute-force campaigns, or default-password dictionaries.
"""

from __future__ import annotations

from tirinfra.core.enums import ConfidenceTier, Severity, ValidationStatus
from tirinfra.core.models import AssetRecord, ComplianceMapping, EvidenceItem, FindingRecord
from tirinfra.core.security import sha256_text
from tirinfra.core.vault import CredentialVault


def assess_auth_posture(
    asset: AssetRecord,
    vault: CredentialVault | None = None,
) -> list[FindingRecord]:
    """Identify unauthenticated service exposure & factory/default-config indicators."""
    findings: list[FindingRecord] = []
    for svc in asset.services:
        # Unauthenticated service indicator (observed/metadata)
        if svc.auth_required is False and svc.port not in {53, 123}:
            fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|AUTH-NOAUTH|{svc.port}')[:8].upper()}"
            content = f"port={svc.port} service={svc.service_name} auth_required=False"
            findings.append(
                FindingRecord(
                    finding_id=fid,
                    engagement_id=asset.engagement_id,
                    asset_id=asset.asset_id,
                    ip=asset.ip,
                    port=svc.port,
                    protocol=svc.protocol,
                    vendor=asset.vendor,
                    model=asset.model,
                    device_category=asset.device_category,
                    rule_id="AUTH-UNAUTH-001",
                    title=f"Unauthenticated Access Indicator on {svc.service_name.upper() or svc.port}",
                    category="authentication",
                    severity=Severity.HIGH,
                    confidence_tier=ConfidenceTier.POTENTIAL,
                    validation_status=ValidationStatus.OBSERVED,
                    business_impact="May permit unauthorized viewing or administrative changes without credentials.",
                    description="Service metadata indicates access may not enforce authentication.",
                    reproduction=f"Verify authentication enforcement on {asset.ip}:{svc.port} with approved test plan.",
                    remediation="Enable mandatory strong authentication and restrict network reachability.",
                    compliance=ComplianceMapping(
                        cis=["CIS-6.1"],
                        nist_800_53=["IA-2", "AC-3"],
                        iso_27001=["A.8.5"],
                        cwe=["CWE-306"],
                    ),
                    evidence=[
                        EvidenceItem(
                            evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                            finding_id=fid,
                            evidence_type="metadata",
                            summary="Unauthenticated service metadata",
                            content=content,
                            sha256=sha256_text(content),
                        )
                    ],
                )
            )

        # Factory / default configuration indicator (strictly metadata — no login attempt!)
        if svc.metadata.get("default_config_indicator") or svc.metadata.get("setup_wizard_exposed"):
            fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|AUTH-DEFAULT|{svc.port}')[:8].upper()}"
            detail = str(
                svc.metadata.get("default_config_indicator") or "Initial setup wizard metadata detected"
            )
            findings.append(
                FindingRecord(
                    finding_id=fid,
                    engagement_id=asset.engagement_id,
                    asset_id=asset.asset_id,
                    ip=asset.ip,
                    port=svc.port,
                    protocol=svc.protocol,
                    vendor=asset.vendor,
                    model=asset.model,
                    device_category=asset.device_category,
                    rule_id="AUTH-DEFAULT-IND-001",
                    title="Default / Uninitialized Configuration Indicator Detected",
                    category="authentication",
                    severity=Severity.HIGH,
                    confidence_tier=ConfidenceTier.POTENTIAL,
                    validation_status=ValidationStatus.OBSERVED,
                    business_impact="Uninitialized or factory-default devices commonly permit trivial administrative takeover.",
                    description="Passive metadata suggests the device retains factory-default settings or setup state. (No default passwords were attempted.)",
                    reproduction="Verify administrative state and credential hardening manually with asset owner.",
                    remediation="Complete device hardening, rotate factory credentials, and enforce unique strong secrets.",
                    compliance=ComplianceMapping(
                        cis=["CIS-4.7"],
                        nist_800_53=["CM-6", "IA-5"],
                        pci_dss=["2.2.2"],
                        cwe=["CWE-798", "CWE-1188"],
                    ),
                    evidence=[
                        EvidenceItem(
                            evidence_id=f"EVD-{sha256_text(detail)[:8].upper()}",
                            finding_id=fid,
                            evidence_type="metadata",
                            summary="Factory configuration indicator (zero login attempts)",
                            content=detail,
                            sha256=sha256_text(detail),
                        )
                    ],
                )
            )

    # Check approved single-attempt guard metadata when config confirms read-only SNMP/auth facts
    if asset.config_facts.get("anonymous_access_enabled"):
        fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|AUTH-ANON')[:8].upper()}"
        content = "config_facts.anonymous_access_enabled=True"
        findings.append(
            FindingRecord(
                finding_id=fid,
                engagement_id=asset.engagement_id,
                asset_id=asset.asset_id,
                ip=asset.ip,
                vendor=asset.vendor,
                model=asset.model,
                device_category=asset.device_category,
                rule_id="AUTH-ANON-001",
                title="Anonymous Access Enabled in Device Configuration",
                category="authentication",
                severity=Severity.HIGH,
                confidence_tier=ConfidenceTier.CONFIGURATION_WEAKNESS,
                validation_status=ValidationStatus.CONFIG_DERIVED,
                business_impact="Allows unauthenticated retrieval of device data, shares, or directory info.",
                description="Reviewed device configuration explicitly permits anonymous/guest access.",
                remediation="Disable anonymous/guest access and require authenticated, least-privilege principals.",
                compliance=ComplianceMapping(nist_800_53=["AC-3", "IA-2"], cwe=["CWE-306"]),
                evidence=[
                    EvidenceItem(
                        evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                        finding_id=fid,
                        evidence_type="config_line",
                        summary="Configuration export setting",
                        content=content,
                        sha256=sha256_text(content),
                    )
                ],
            )
        )

    # Note: Vault single-attempt reservation helper is exposed for authorized custom validators
    _ = vault
    return findings


def reserve_approved_credential_check(vault: CredentialVault, ref_id: str, target_ip: str) -> bool:
    """Enforce strictly 1 attempt per approved credential ref per target IP (anti-lockout)."""
    if vault.get(ref_id) is None:
        return False
    return vault.reserve_single_attempt(ref_id, target_ip)
