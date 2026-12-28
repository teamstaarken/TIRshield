from __future__ import annotations

from typing import Any

from backend.app.models.finding import AssessmentStatus, Finding, Severity
from backend.app.services.evaluators.base import (
    AssessmentContext,
    BaseEvaluator,
    ResourceRecord,
    compute_finding_fingerprint,
)


class WildcardPrivilegeEvaluator(BaseEvaluator):
    """Detects overly broad wildcard permissions on IAM roles/policies/K8s ClusterRoles."""

    rule_id = "IAM-WILDCARD-PRIVILEGE"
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
                    title="IAM wildcard privilege assessment not performed due to missing permissions",
                    reason="Missing required read-only IAM permission probe.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"iam_role", "iam_policy", "k8s_cluster_role"}:
                continue

            actions: list[str] = list(res.attributes.get("allowed_actions", []))
            resources_list: list[str] = list(res.attributes.get("allowed_resources", []))
            has_wildcard_action = "*" in actions or any(a.endswith(":*") for a in actions)
            has_wildcard_resource = "*" in resources_list

            if has_wildcard_action and has_wildcard_resource:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="wildcard_action_and_resource",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Overly permissive wildcard action and resource assignment",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "wildcard_actions": [a for a in actions if a == "*" or a.endswith(":*")],
                            "wildcard_resources": [r for r in resources_list if r == "*"],
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Scope permissions down to specific actions and least-privilege resource ARNs/names.",
                    )
                )
        return findings


class PublicStorageExposureEvaluator(BaseEvaluator):
    """Detects publicly exposed storage buckets/containers without approved exception."""

    rule_id = "STORAGE-PUBLIC-EXPOSURE"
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
                    title="Storage exposure assessment not performed due to missing permissions",
                    reason="Missing required read-only storage permission probe.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"s3_bucket", "blob_container", "gcs_bucket"}:
                continue

            is_public = bool(res.attributes.get("public_access", False))
            has_block_public = bool(res.attributes.get("block_public_access", True))

            if is_public or not has_block_public:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key="public_exposure",
                )
                status = AssessmentStatus.FAIL if is_public else AssessmentStatus.WARNING
                severity = Severity.CRITICAL if is_public else Severity.MEDIUM
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title=(
                            "Storage bucket/container is publicly accessible"
                            if is_public
                            else "Public access block is not explicitly enabled on storage resource"
                        ),
                        status=status,
                        severity=severity,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "public_access": is_public,
                            "block_public_access": has_block_public,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Disable public access and enforce bucket/account-level public access blocks unless approved.",
                    )
                )
        return findings


class OpenNetworkIngressEvaluator(BaseEvaluator):
    """Detects unrestricted 0.0.0.0/0 or ::/0 ingress rules on sensitive ports."""

    rule_id = "NET-OPEN-INGRESS"
    rule_version = "1.0.0"
    required_permissions = ["network:read"]
    sensitive_ports = {22, 3389, 1433, 3306, 5432, 6379, 27017}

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
                    title="Network ingress assessment not performed due to missing permissions",
                    reason="Missing required read-only network permission probe.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type not in {"security_group", "nsg", "firewall_rule"}:
                continue

            rules: list[dict[str, Any]] = list(res.attributes.get("ingress_rules", []))
            for rule in rules:
                cidrs = set(rule.get("cidrs", []))
                port = rule.get("to_port")
                if {"0.0.0.0/0", "::/0"} & cidrs and port in self.sensitive_ports:
                    fp = compute_finding_fingerprint(
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        rule_id=self.rule_id,
                        context_key=f"port_{port}",
                    )
                    findings.append(
                        Finding(
                            finding_id=f"fnd-{fp[:12]}",
                            rule_id=self.rule_id,
                            rule_version=self.rule_version,
                            provider=context.provider,
                            scope_id=context.scope_id,
                            resource_id=res.resource_id,
                            title=f"Unrestricted internet ingress on sensitive port {port}",
                            status=AssessmentStatus.FAIL,
                            severity=Severity.HIGH if port in {22, 3389} else Severity.CRITICAL,
                            confidence="CONFIRMED",
                            evidence={
                                "fingerprint": fp,
                                "cidrs": sorted(cidrs),
                                "port": port,
                                "assessed_at": context.assessed_at.isoformat(),
                            },
                            remediation=f"Restrict port {port} ingress to approved bastion/VPN/CIDR ranges.",
                        )
                    )
        return findings


class PrivilegedWorkloadEvaluator(BaseEvaluator):
    """Detects privileged containers or hostPath mounts in Kubernetes workloads."""

    rule_id = "K8S-PRIVILEGED-WORKLOAD"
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
                    title="Kubernetes workload security check not performed due to missing permissions",
                    reason="Missing required read-only Kubernetes pod list permission.",
                )
            ]

        findings: list[Finding] = []
        for res in resources:
            if res.resource_type != "k8s_pod":
                continue

            privileged = bool(res.attributes.get("privileged", False))
            host_path = bool(res.attributes.get("uses_host_path", False))
            if privileged or host_path:
                fp = compute_finding_fingerprint(
                    provider=context.provider,
                    scope_id=context.scope_id,
                    resource_id=res.resource_id,
                    rule_id=self.rule_id,
                    context_key=f"priv_{privileged}_hostpath_{host_path}",
                )
                findings.append(
                    Finding(
                        finding_id=f"fnd-{fp[:12]}",
                        rule_id=self.rule_id,
                        rule_version=self.rule_version,
                        provider=context.provider,
                        scope_id=context.scope_id,
                        resource_id=res.resource_id,
                        title="Workload runs with privileged container or hostPath mount",
                        status=AssessmentStatus.FAIL,
                        severity=Severity.HIGH,
                        confidence="CONFIRMED",
                        evidence={
                            "fingerprint": fp,
                            "privileged": privileged,
                            "uses_host_path": host_path,
                            "assessed_at": context.assessed_at.isoformat(),
                        },
                        remediation="Disable privileged mode, avoid hostPath volumes, and enforce Pod Security Standards.",
                    )
                )
        return findings
