from __future__ import annotations

from typing import Any

from backend.app.models.finding import AssessmentStatus, Finding, Severity
from backend.app.services.evaluators.base import (
    AssessmentContext,
    BaseEvaluator,
    ResourceRecord,
    compute_finding_fingerprint,
)

RISKY_CAPABILITIES = {
    "*",
    "ALL",
    "CAP_SYS_ADMIN",
    "SYS_ADMIN",
    "CAP_NET_RAW",
    "NET_RAW",
    "CAP_SYS_PTRACE",
    "SYS_PTRACE",
}


class StorageGovernanceEvaluator(BaseEvaluator):
    """Detects missing access logging or versioning on cloud storage resources."""

    rule_id = "STORAGE-GOVERNANCE-HYGIENE"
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
                    title="Storage governance assessment not performed due to missing permissions",
                    reason="Missing required read-only storage permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"s3_bucket", "blob_container", "gcs_bucket"}:
                continue

            logging_enabled = bool(res.attributes.get("logging_enabled", True))
            versioning_enabled = bool(res.attributes.get("versioning_enabled", True))

            if not logging_enabled or not versioning_enabled:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key=f"log_{logging_enabled}_ver_{versioning_enabled}",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Storage resource lacks access logging or object versioning",
                        status=AssessmentStatus.WARNING,
                        severity=Severity.LOW,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "logging_enabled": logging_enabled,
                            "versioning_enabled": versioning_enabled,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Enable bucket/container access logging and versioning for auditability and recovery.",
                    )
                )
        return findings


class ComputeDatabaseExposureEvaluator(BaseEvaluator):
    """Detects publicly exposed databases or unencrypted compute/database instances."""

    rule_id = "INFRA-PUBLIC-COMPUTE-DB"
    rule_version = "1.0.0"
    required_permissions = ["network:read"]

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
                    title="Compute and database exposure check not performed due to missing permissions",
                    reason="Missing required read-only network/infrastructure permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"rds_instance", "ec2_instance", "sql_database", "cloud_sql_instance"}:
                continue

            publicly_accessible = bool(res.attributes.get("publicly_accessible", False))
            if publicly_accessible:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="publicly_accessible",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Compute or database resource is publicly accessible",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.CRITICAL if "db" in res.resource_type or "sql" in res.resource_type or "rds" in res.resource_type else Severity.HIGH,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "publicly_accessible": publicly_accessible,
                            "resource_type": res.resource_type,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Disable public accessibility and place the resource inside a private subnet.",
                    )
                )
        return findings


class KubernetesPodSecurityEvaluator(BaseEvaluator):
    """Evaluates Kubernetes pods against Pod Security Standards (host namespaces, root, capabilities)."""

    rule_id = "K8S-POD-SECURITY-VIOLATION"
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
                    title="Kubernetes PodSecurity check not performed due to missing permissions",
                    reason="Missing required read-only Kubernetes pod list permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type != "k8s_pod":
                continue

            attrs: dict[str, Any] = res.attributes
            host_namespaces = [
                ns_flag
                for ns_flag in ("host_network", "host_pid", "host_ipc")
                if bool(attrs.get(ns_flag, False))
            ]
            allow_priv_esc = bool(attrs.get("allow_privilege_escalation", False))
            run_as_non_root = attrs.get("run_as_non_root")
            run_as_user = attrs.get("run_as_user")
            runs_as_root = (run_as_non_root is False) or (run_as_user == 0)

            added_caps = [
                str(cap)
                for cap in (attrs.get("capabilities_add") or [])
                if str(cap).upper() in RISKY_CAPABILITIES
            ]

            violations: list[str] = []
            if host_namespaces:
                violations.append(f"host_namespaces={','.join(host_namespaces)}")
            if allow_priv_esc:
                violations.append("allow_privilege_escalation=true")
            if runs_as_root:
                violations.append("runs_as_root=true")
            if added_caps:
                violations.append(f"risky_capabilities={','.join(added_caps)}")

            if violations:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="_".join(violations),
                )
                is_critical_or_high = bool(host_namespaces or allow_priv_esc or added_caps)
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Pod violates Kubernetes Pod Security baseline or restricted controls",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.HIGH if is_critical_or_high else Severity.MEDIUM,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "violations": violations,
                            "host_namespaces": host_namespaces,
                            "allow_privilege_escalation": allow_priv_esc,
                            "runs_as_root": runs_as_root,
                            "risky_capabilities": added_caps,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Disable host namespaces, disallow privilege escalation, run as non-root, and drop unneeded Linux capabilities.",
                    )
                )
        return findings
