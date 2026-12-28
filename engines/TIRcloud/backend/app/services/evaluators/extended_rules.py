from __future__ import annotations

from typing import Any

from backend.app.models.finding import AssessmentStatus, Finding, Severity
from backend.app.services.evaluators.base import (
    AssessmentContext,
    BaseEvaluator,
    ResourceRecord,
    compute_finding_fingerprint,
)


class IamTrustPolicyEvaluator(BaseEvaluator):
    """Detects overly broad or unguarded cross-account trust policies on IAM roles."""

    rule_id = "IAM-RISKY-TRUST-POLICY"
    rule_version = "1.0.0"
    required_permissions = ["iam:read"]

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
                    title="IAM trust policy assessment not performed due to missing permissions",
                    reason="Missing required read-only IAM permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type != "iam_role":
                continue

            trust_doc: dict[str, Any] = dict(res.attributes.get("assume_role_policy_document") or {})
            statements: list[dict[str, Any]] = list(trust_doc.get("Statement") or [])
            for stmt in statements:
                effect = str(stmt.get("Effect", "")).lower()
                if effect != "allow":
                    continue

                principal = stmt.get("Principal") or {}
                principals_flat: list[str] = []
                if isinstance(principal, str):
                    principals_flat.append(principal)
                elif isinstance(principal, dict):
                    for _, val in principal.items():
                        if isinstance(val, list):
                            principals_flat.extend(str(v) for v in val)
                        elif val is not None:
                            principals_flat.append(str(val))

                has_wildcard_principal = "*" in principals_flat
                cross_account_principals = [
                    p for p in principals_flat if context.scope_id not in p and p != "*"
                ]
                condition = stmt.get("Condition") or {}
                has_external_id = "sts:ExternalId" in str(condition)

                if has_wildcard_principal or (cross_account_principals and not has_external_id):
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key=f"wildcard_{has_wildcard_principal}_ext_{has_external_id}",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title="Risky IAM role trust policy allows wildcard or unguarded cross-account assumption",
                            status=AssessmentStatus.FAIL,
                            severity=Severity.CRITICAL if has_wildcard_principal else Severity.HIGH,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "principals": principals_flat,
                                "cross_account_principals": cross_account_principals,
                                "has_external_id": has_external_id,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation="Restrict role trust principals to approved accounts/identities and require sts:ExternalId where applicable.",
                        )
                    )
        return findings


class EncryptionAtRestEvaluator(BaseEvaluator):
    """Detects unencrypted storage volumes, databases, or KMS keys lacking rotation."""

    rule_id = "DATA-ENCRYPTION-AT-REST"
    rule_version = "1.0.0"
    required_permissions = ["encryption:read"]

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
                    title="Encryption at rest check not performed due to missing permissions",
                    reason="Missing required read-only encryption/storage permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"ebs_volume", "rds_instance", "managed_disk", "persistent_disk", "kms_key"}:
                continue

            if res.resource_type == "kms_key":
                key_rotation = bool(res.attributes.get("key_rotation_enabled", True))
                if not key_rotation:
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key="key_rotation_disabled",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title="Cryptographic key rotation is disabled",
                            status=AssessmentStatus.WARNING,
                            severity=Severity.MEDIUM,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "key_rotation_enabled": key_rotation,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation="Enable automatic annual key rotation for customer-managed keys.",
                        )
                    )
                continue

            encrypted = bool(res.attributes.get("encrypted", False))
            if not encrypted:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="unencrypted_resource",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Resource encryption at rest is disabled",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "encrypted": encrypted,
                            "resource_type": res.resource_type,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Enable encryption at rest using provider-managed or customer-managed keys.",
                    )
                )
        return findings


class AuditLoggingEvaluator(BaseEvaluator):
    """Detects disabled audit trails or missing log validation/retention."""

    rule_id = "GOV-AUDIT-LOGGING-DISABLED"
    rule_version = "1.0.0"
    required_permissions = ["logging:read"]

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
                    title="Audit logging check not performed due to missing permissions",
                    reason="Missing required read-only audit/logging permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"audit_trail", "activity_log", "audit_sink"}:
                continue

            is_logging = bool(res.attributes.get("is_logging", False))
            log_validation = bool(res.attributes.get("log_file_validation", True))
            attrs: dict[str, Any] = res.attributes

            if not is_logging:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="logging_disabled",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Cloud audit logging is disabled",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "is_logging": is_logging,
                            "log_file_validation": log_validation,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Enable continuous cloud audit logging across all regions/scopes.",
                    )
                )
            elif not log_validation:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="log_validation_disabled",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Audit log integrity validation is not enabled",
                        status=AssessmentStatus.WARNING,
                        severity=Severity.MEDIUM,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "is_logging": is_logging,
                            "log_file_validation": log_validation,
                            "details": attrs,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Enable log file integrity/validation checks to detect tampering.",
                    )
                )
        return findings


class KubernetesRbacEvaluator(BaseEvaluator):
    """Detects overly broad ClusterRoleBindings, wildcard RBAC rules, or unrestricted secret read grants."""

    rule_id = "K8S-RBAC-OVERPRIVILEGED"
    rule_version = "1.0.0"
    required_permissions = ["k8s:rbac:read"]

    def evaluate(
        self,
        resources: list[ResourceRecord],
        context: AssessmentContext,
    ) -> list[Finding]:
        if not self.has_required_permissions(context):
            return [
                self.build_not_assessed(
                    context=context,
                    resource_id=f"cluster/{context.scope_id}",
                    title="Kubernetes RBAC check not performed due to missing permissions",
                    reason="Missing required read-only Kubernetes RBAC permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"k8s_role_binding", "k8s_cluster_role", "k8s_role"}:
                continue

            role_ref = str(res.attributes.get("role_name", ""))
            subjects: list[str] = list(res.attributes.get("subjects", []))
            verbs = set(res.attributes.get("verbs", []))
            api_resources = set(res.attributes.get("resources", []))

            binds_cluster_admin = role_ref.lower() == "cluster-admin"
            has_wildcard_verbs = "*" in verbs
            has_wildcard_resources = "*" in api_resources
            grants_secret_read = "secrets" in api_resources and bool({"*", "get", "list", "watch"} & verbs)

            if binds_cluster_admin or has_wildcard_verbs or has_wildcard_resources or grants_secret_read:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key=f"role_{role_ref.lower()}_wild_{has_wildcard_verbs or has_wildcard_resources}_sec_{grants_secret_read}",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Overprivileged Kubernetes RBAC binding, wildcard rule, or broad secret access detected",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.HIGH if (binds_cluster_admin or grants_secret_read) else Severity.MEDIUM,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "role_name": role_ref,
                            "subjects": subjects,
                            "verbs": sorted(verbs),
                            "resources": sorted(api_resources),
                            "grants_secret_read": grants_secret_read,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Replace cluster-admin, wildcard rules, and cluster-wide secret reads with least-privilege scoped roles.",
                    )
                )
        return findings


class KubernetesSecretExposureEvaluator(BaseEvaluator):
    """Detects Kubernetes pods exposing Secrets via environment variables or automounted service account tokens."""

    rule_id = "K8S-SECRET-EXPOSURE"
    rule_version = "1.0.0"
    required_permissions = ["k8s:pods:read"]

    def evaluate(
        self,
        resources: list[ResourceRecord],
        context: AssessmentContext,
    ) -> list[Finding]:
        if not self.has_required_permissions(context):
            return [
                self.build_not_assessed(
                    context=context,
                    resource_id=f"cluster/{context.scope_id}",
                    title="Kubernetes secret exposure check not performed due to missing permissions",
                    reason="Missing required read-only Kubernetes pod list permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type != "k8s_pod":
                continue

            env_secrets: list[str] = list(res.attributes.get("secret_env_refs", []))
            automount_sa = bool(res.attributes.get("automount_service_account_token", False))

            if env_secrets or automount_sa:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key=f"env_{len(env_secrets)}_sa_{automount_sa}",
                )
                status = AssessmentStatus.FAIL if env_secrets else AssessmentStatus.WARNING
                severity = Severity.MEDIUM if env_secrets else Severity.LOW
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Kubernetes workload exposes secrets in environment variables or auto-mounts service account token",
                        status=status,
                        severity=severity,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "secret_env_refs": env_secrets,
                            "automount_service_account_token": automount_sa,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Mount secrets as read-only volumes rather than env vars, and set automountServiceAccountToken: false where unnecessary.",
                    )
                )
        return findings
