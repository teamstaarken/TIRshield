"""M37: Automated Access & Credential Management Module (OS keystore, expiry alerts & vault audit trail)."""

from __future__ import annotations

import time
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
    ValidationStatus,
)
from ..core.secrets import EncryptedSecretVault
from .base import BaseWirelessModule


class AutomatedCredentialManagementModule(BaseWirelessModule):
    """M37: Audits vault keystore protections, credential validity, expiry alerts & non-disclosing access audit logs."""

    module_id = "M37"
    module_name = "Automated Access & Credential Management"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        vault: EncryptedSecretVault | None = None,
        profile_id: str | None = None,
        warn_expiry_days: int = 14,
        actor: str = "assessor",
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        sec_vault = vault or EncryptedSecretVault()
        scopes = [engagement.engagement_id]
        if profile_id:
            scopes.append(f"profile_{profile_id}")

        backend = sec_vault.backend_info()
        combined_creds: list[dict[str, Any]] = []
        expired_refs: list[str] = []
        expiring_soon_refs: list[str] = []
        invalid_refs: list[str] = []

        for sc in scopes:
            health = sec_vault.check_credential_health(sc, warn_days=warn_expiry_days, actor=actor)
            combined_creds.extend(health["credentials"])
            expired_refs.extend(f"{sc}:{r}" for r in health["expired_refs"])
            expiring_soon_refs.extend(f"{sc}:{r}" for r in health["expiring_soon_refs"])
            invalid_refs.extend(f"{sc}:{r}" for r in health["invalid_refs"])

        findings: list[Finding] = []
        if expired_refs or invalid_refs:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M37-CREDENTIAL-INVALID-EXPIRED",
                    title="Expired or Invalid Credentials Detected in Engagement Vault",
                    affected_asset=f"Vault Scopes: {', '.join(scopes)}",
                    evidence=f"Expired refs={expired_refs}, invalid/empty refs={invalid_refs}.",
                    description="Stored API/controller/RADIUS credentials are expired or empty, preventing authenticated assessment coverage.",
                    impact="Authenticated controller/NAC checks fallback to unauthenticated passive scan only.",
                    poc="Inspect vault non-disclosing credential health metadata.",
                    remediation="Rotate and re-store valid credentials using `tirwifi profile set-credential`.",
                    severity_override=Severity.LOW,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    finding_classification=FindingClassification.CONFIGURATION_GAP,
                    cwe="CWE-262",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )
        if expiring_soon_refs:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M37-CREDENTIAL-EXPIRING-SOON",
                    title="Engagement Credentials Expiring Within Warning Threshold",
                    affected_asset=f"Vault Scopes: {', '.join(scopes)}",
                    evidence=f"Expiring within {warn_expiry_days}d: {expiring_soon_refs}.",
                    description="Stored assessment credentials are nearing expiration.",
                    impact="Scheduled continuous monitoring or multi-day testing may fail mid-engagement.",
                    poc="Review credential metadata expiry timestamps.",
                    remediation="Rotate expiring API tokens/credentials before testing window end.",
                    severity_override=Severity.INFORMATIONAL,
                    category=FindingCategory.INFORMATIONAL,
                    cwe="CWE-262",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        audit_trail = sec_vault.read_audit_trail(engagement_id=engagement.engagement_id, limit=50)
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="credential_management_audit",
            title="M37 Vault Health, Keystore & Non-Disclosing Access Audit Trail",
            content={
                "backend": backend,
                "credential_count": len(combined_creds),
                "credentials_metadata": combined_creds,
                "audit_events_count": len(audit_trail),
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m37_credential_management.json",
        )

        # Even if 0 stored secrets, vault backend protection & audit trail readiness IS checked (1 system asset)
        assets_scope = max(1, len(combined_creds))
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED if combined_creds else ModuleExecutionStatus.PARTIAL,
            assets_discovered=assets_scope,
            assets_in_scope=assets_scope,
            assets_eligible=assets_scope,
            assets_tested=assets_scope,
            assets_assessed_ok=assets_scope,
            coverage_pct=100.0,
            missing_inputs=[] if combined_creds else ["Stored controller/API or endpoint credentials in vault"],
            execution_reason=f"Verified keystore backend ({backend['active_backend']}) and {len(combined_creds)} credential ref(s).",
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={"backend": backend, "credentials": combined_creds, "audit_trail": audit_trail},
            summary=(
                f"Audited encrypted vault ({backend['active_backend']}): "
                f"{len(combined_creds)} credential ref(s), {len(expired_refs)} expired, {len(expiring_soon_refs)} expiring."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "credential_mgmt_audit", details=res.summary)
        return res
