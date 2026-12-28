"""M30: Wireless Credential & Secret Exposure Assessment (strictly non-disclosing; automatic redaction)."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
)
from ..core.secrets import SecretRedactor
from .base import BaseWirelessModule

_CLEARTEXT_KEY_PATTERNS = (
    (re.compile(r"(?i)<protected>\s*false\s*</protected>"), "Windows WLAN XML plaintext keyMaterial flag (<protected>false</protected>)"),
    (re.compile(r"(?im)^\s*(?:psk|wep-key\d?|shared[-_ ]secret|wpa-psk|pre-shared-key)\s*[:=]\s*[^\r\n]{1,64}$"), "Unencrypted wireless PSK / shared-secret entry"),
    (re.compile(r"(?im)^\s*password\s+7\s+[0-9A-Fa-f]{4,}"), "Cisco Type-7 weakly obfuscated reversible credential"),
    (re.compile(r"(?im)^\s*snmp-server\s+community\s+\S+"), "Cleartext SNMP community string in configuration export"),
    (re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+)?PRIVATE\s+KEY-----"), "Embedded unencrypted X.509 private key block"),
)


class CredentialSecretExposureModule(BaseWirelessModule):
    """M30: Detects insecure storage/handling of wireless secrets while strictly redacting every secret value."""

    module_id = "M30"
    module_name = "Wireless Credential & Secret Exposure Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        config_files: list[Path] | None = None,
        client_profile_paths: list[Path] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        findings: list[Finding] = []
        inspected_sources: list[str] = []

        all_paths = list(config_files or []) + list(client_profile_paths or [])
        for p in all_paths:
            path = Path(p)
            if not path.exists():
                continue
            inspected_sources.append(path.name)
            text = path.read_text(encoding="utf-8", errors="replace")
            has_encrypted_key_tag = "ENCRYPTED PRIVATE KEY" in text

            for rx, label in _CLEARTEXT_KEY_PATTERNS:
                if "PRIVATE" in rx.pattern and has_encrypted_key_tag:
                    continue
                if rx.search(text):
                    # Strictly non-disclosing: describe rule match + file without printing secret content!
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M30-PLAINTEXT-SECRET-EXPOSURE",
                            title=f"Insecure Credential / Secret Handling Detected in '{path.name}'",
                            affected_asset=f"Artifact: {path.name}",
                            affected_component=label,
                            evidence=(
                                f"File '{path.name}' matched non-disclosing secret exposure pattern: {label}. "
                                "[Raw secret values withheld and masked per M30 non-disclosure guarantee]."
                            ),
                            description="Wireless configuration or client profile exports contain plaintext, reversible, or unencrypted secret material.",
                            impact="Local users, backup compromises, or stolen endpoint artifacts yield immediate wireless network/RADIUS credentials.",
                            poc=f"Inspect configuration export/backup security posture on '{path.name}' with SecretRedactor sanitization.",
                            remediation="Encrypt private keys with strong passphrases, purge cleartext PSKs/backups, enforce secret masking, and rotate exposed keys.",
                            severity_override=Severity.HIGH if ("PRIVATE" in rx.pattern or "shared" in label.lower() or "protected" in label.lower()) else Severity.MEDIUM,
                            cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                            cwe="CWE-312",
                            category=FindingCategory.SECURITY_VULNERABILITY,
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                            evidence_level=EvidenceLevel.E2,
                        )
                    )

        # Controller snapshot secret hygiene & credential rotation assessment
        if controller_snapshot:
            inspected_sources.append("controller_snapshot")
            mgmt = dict(controller_snapshot.get("management_config", {}))
            sec_hygiene = dict(controller_snapshot.get("credential_policy", {}))
            if mgmt.get("backup_encrypted") is False or sec_hygiene.get("unencrypted_config_export") is True:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M30-INSECURE-CONFIG-BACKUP",
                        title="Unencrypted Controller Configuration Backup / Secret Export Enabled",
                        affected_asset=f"{controller_snapshot.get('controller_vendor', 'WLC')} Config Export",
                        affected_component="Configuration Backup Encryption",
                        evidence="management_config.backup_encrypted=False / unencrypted_config_export=True.",
                        description="Exporting controller configurations without strong encryption exposes embedded RADIUS shared secrets, PSKs, and local accounts.",
                        impact="Any compromise of backup storage grants full wireless control-plane secrets.",
                        poc="Audit controller config export & backup encryption settings.",
                        remediation="Mandate AES-256 encrypted configuration backups and masked CLI secret output.",
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-311",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            if mgmt.get("secret_masking_enabled") is False or sec_hygiene.get("cli_masking_disabled") is True:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M30-SECRET-MASKING-DISABLED",
                        title="Wireless Secret Masking Disabled in Controller Exports",
                        affected_asset=f"{controller_snapshot.get('controller_vendor', 'WLC')} CLI/API Output",
                        affected_component="Secret Redaction / Masking",
                        evidence="secret_masking_enabled=False in controller telemetry.",
                        description="Sensitive secrets appear unmasked during routine administrative config views or backups.",
                        impact="Increases accidental credential disclosure in logs, tickets, and backups.",
                        poc="Inspect controller secret-hiding / service password-encryption policy.",
                        remediation="Enable mandatory secret masking (`key-hash` / AES type-6 encryption) across controller exports.",
                        severity_override=Severity.MEDIUM,
                        cwe="CWE-312",
                        category=FindingCategory.SECURITY_MISCONFIGURATION,
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            rot_days = sec_hygiene.get("psk_or_secret_age_days")
            if rot_days is not None and int(rot_days) > 90:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M30-CREDENTIAL-ROTATION-OVERDUE",
                        title=f"Wireless PSK / RADIUS Shared-Secret Rotation Overdue ({rot_days} days)",
                        affected_asset=f"{controller_snapshot.get('controller_vendor', 'WLC')} Credential Lifecycle",
                        affected_component="Credential Rotation Policy",
                        evidence=f"Last credential rotation recorded {rot_days} days ago (> 90-day policy threshold).",
                        description="Long-lived static PSKs and RADIUS shared secrets accumulate exposure across staff turnover.",
                        impact="Extended window of unauthorized access using stale static wireless secrets.",
                        poc="Review secret rotation audit timestamps.",
                        remediation="Migrate PSK networks to 802.1X EAP-TLS / iPSK and enforce <= 90-day secret rotation.",
                        severity_override=Severity.LOW,
                        category=FindingCategory.OPERATIONAL_WEAKNESS,
                        cwe="CWE-262",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="credential_secret_audit",
            title="M30 Non-Disclosing Credential & Secret Hygiene Assessment",
            content=SecretRedactor.redact_mapping({"sources_inspected": inspected_sources, "findings": len(findings)}),
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m30_credential_exposure.json",
        )
        src_cnt = len(inspected_sources)
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.NOT_APPLICABLE if not inspected_sources else ModuleExecutionStatus.COMPLETED,
            assets_discovered=src_cnt,
            assets_in_scope=src_cnt,
            assets_eligible=src_cnt,
            assets_tested=src_cnt,
            assets_assessed_ok=src_cnt,
            coverage_pct=100.0 if inspected_sources else 0.0,
            execution_reason="Inspected supplied configs/profiles with zero plaintext secret disclosure." if inspected_sources else "No config backups, snapshots, or WLAN profiles supplied.",
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            summary=f"Audited {len(inspected_sources)} config/profile artifact(s) with non-disclosing redaction; raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "credential_exposure_assess", details=res.summary)
        return res
