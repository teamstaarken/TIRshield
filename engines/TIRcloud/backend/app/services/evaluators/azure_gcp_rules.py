from __future__ import annotations

from typing import Any

from backend.app.models.finding import AssessmentStatus, Finding, Severity
from backend.app.services.evaluators.base import (
    AssessmentContext,
    BaseEvaluator,
    ResourceRecord,
    compute_finding_fingerprint,
)


class AzureKeyVaultAndDefenderEvaluator(BaseEvaluator):
    """Evaluates Azure Key Vault protection flags and Defender for Cloud plan posture."""

    rule_id = "AZURE-KEYVAULT-DEFENDER-POSTURE"
    rule_version = "1.0.0"
    required_permissions = ["storage:read"]

    def evaluate(
        self,
        resources: list[ResourceRecord],
        context: AssessmentContext,
    ) -> list[Finding]:
        if not self.has_required_permissions(context):
            return [
                self.build_not_assessed(
                    context=context,
                    resource_id=f"scope/{context.scope_id}",
                    title="Azure Key Vault and Defender posture check not performed due to missing permissions",
                    reason="Missing required read-only Azure resource/security permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            attrs: dict[str, Any] = res.attributes

            if res.resource_type == "azure_key_vault":
                soft_delete = bool(attrs.get("soft_delete_enabled", True))
                purge_protection = bool(attrs.get("purge_protection_enabled", True))
                if not soft_delete or not purge_protection:
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key=f"sd_{soft_delete}_pp_{purge_protection}",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title="Azure Key Vault lacks soft-delete or purge protection",
                            status=AssessmentStatus.FAIL,
                            severity=Severity.HIGH,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "soft_delete_enabled": soft_delete,
                                "purge_protection_enabled": purge_protection,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation="Enable both soft-delete and purge protection on the Azure Key Vault.",
                        )
                    )

            elif res.resource_type == "azure_defender_plan":
                tier = str(attrs.get("pricing_tier", "Free")).lower()
                plan_name = str(attrs.get("plan_name", "Unknown"))
                if tier != "standard":
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key=f"defender_{plan_name.lower()}_{tier}",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title=f"Microsoft Defender for Cloud plan '{plan_name}' is not set to Standard tier",
                            status=AssessmentStatus.WARNING,
                            severity=Severity.MEDIUM,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "plan_name": plan_name,
                                "pricing_tier": tier,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation=f"Enable Standard tier protection for Defender plan '{plan_name}'.",
                        )
                    )
        return findings


class GcpServiceAccountKeyAndAuditEvaluator(BaseEvaluator):
    """Evaluates GCP user-managed service account key age and Data Access audit logging."""

    rule_id = "GCP-IAM-KEY-ROTATION-AUDIT"
    rule_version = "1.0.0"
    required_permissions = ["iam:read"]
    max_key_age_days = 90

    def evaluate(
        self,
        resources: list[ResourceRecord],
        context: AssessmentContext,
    ) -> list[Finding]:
        if not self.has_required_permissions(context):
            return [
                self.build_not_assessed(
                    context=context,
                    resource_id=f"scope/{context.scope_id}",
                    title="GCP IAM key rotation and audit config check not performed due to missing permissions",
                    reason="Missing required read-only GCP IAM permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            attrs: dict[str, Any] = res.attributes

            if res.resource_type == "gcp_service_account_key":
                key_type = str(attrs.get("key_type", "USER_MANAGED")).upper()
                age_days = int(attrs.get("age_days", 0))
                if key_type == "USER_MANAGED" and age_days > self.max_key_age_days:
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key=f"key_age_gt_{self.max_key_age_days}",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title=f"User-managed GCP service account key exceeds {self.max_key_age_days}-day rotation window",
                            status=AssessmentStatus.FAIL,
                            severity=Severity.HIGH,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "key_type": key_type,
                                "age_days": age_days,
                                "max_age_days": self.max_key_age_days,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation="Rotate user-managed service account keys every 90 days or migrate to Workload Identity Federation.",
                        )
                    )

            elif res.resource_type == "gcp_audit_config":
                data_read_enabled = bool(attrs.get("data_read_enabled", False))
                data_write_enabled = bool(attrs.get("data_write_enabled", False))
                if not data_read_enabled or not data_write_enabled:
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key=f"read_{data_read_enabled}_write_{data_write_enabled}",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title="GCP Cloud Audit Logs Data Access logging is incomplete",
                            status=AssessmentStatus.FAIL,
                            severity=Severity.MEDIUM,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "data_read_enabled": data_read_enabled,
                                "data_write_enabled": data_write_enabled,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation="Enable DATA_READ and DATA_WRITE audit log types for all services in the GCP project.",
                        )
                    )
        return findings
