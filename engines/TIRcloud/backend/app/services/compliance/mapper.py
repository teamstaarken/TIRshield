from __future__ import annotations

from pydantic import BaseModel, Field

from backend.app.models.finding import AssessmentStatus, Finding


class FrameworkControl(BaseModel):
    framework: str
    framework_version: str
    control_id: str
    control_title: str


class RuleControlMapping(BaseModel):
    rule_id: str
    rule_version: str = "1.0.0"
    controls: list[FrameworkControl] = Field(default_factory=list)


class ControlComplianceResult(BaseModel):
    framework: str
    framework_version: str
    control_id: str
    control_title: str
    status: AssessmentStatus
    mapped_rules: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)


DEFAULT_RULE_MAPPINGS: list[RuleControlMapping] = [
    RuleControlMapping(
        rule_id="AZURE-KEYVAULT-DEFENDER-POSTURE",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS Microsoft Azure Foundations Benchmark",
                framework_version="3.0.0",
                control_id="8.4",
                control_title="Ensure the key vault is recoverable (soft-delete and purge protection enabled)",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="SC-12",
                control_title="Cryptographic Key Establishment and Management",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="GCP-IAM-KEY-ROTATION-AUDIT",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS Google Cloud Platform Foundation Benchmark",
                framework_version="3.0.0",
                control_id="1.4",
                control_title="Ensure that there are only GCP-managed service account keys for each service account",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="AU-12",
                control_title="Audit Record Generation",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="K8S-POD-SECURITY-VIOLATION",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS Kubernetes Benchmark",
                framework_version="1.9.0",
                control_id="5.2.2",
                control_title="Minimize the admission of containers wishing to share the host network namespace",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="SC-7",
                control_title="Boundary Protection",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="STORAGE-GOVERNANCE-HYGIENE",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS AWS Foundations Benchmark",
                framework_version="3.0.0",
                control_id="2.1.1",
                control_title="Ensure S3 bucket access logging and versioning governance is configured",
            ),
            FrameworkControl(
                framework="ISO/IEC 27001",
                framework_version="2022",
                control_id="A.8.15",
                control_title="Logging",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="INFRA-PUBLIC-COMPUTE-DB",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="SC-7",
                control_title="Boundary Protection",
            ),
            FrameworkControl(
                framework="ISO/IEC 27001",
                framework_version="2022",
                control_id="A.8.20",
                control_title="Networks security",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="K8S-SECRET-EXPOSURE",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS Kubernetes Benchmark",
                framework_version="1.9.0",
                control_id="5.4.1",
                control_title="Prefer using secrets as files over secrets as environment variables",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="SC-28",
                control_title="Protection of Information at Rest",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="IAM-RISKY-TRUST-POLICY",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS AWS Foundations Benchmark",
                framework_version="3.0.0",
                control_id="1.15",
                control_title="Ensure IAM policies that allow full administrative privileges are not created / trust policies are scoped",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="AC-3",
                control_title="Access Enforcement",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="IAM-WILDCARD-PRIVILEGE",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS AWS Foundations Benchmark",
                framework_version="3.0.0",
                control_id="1.16",
                control_title="Ensure IAM policies that allow full '*:*' administrative privileges are not attached",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="AC-6",
                control_title="Least Privilege",
            ),
            FrameworkControl(
                framework="ISO/IEC 27001",
                framework_version="2022",
                control_id="A.8.2",
                control_title="Privileged access rights",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="STORAGE-PUBLIC-EXPOSURE",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS AWS Foundations Benchmark",
                framework_version="3.0.0",
                control_id="2.1.4",
                control_title="Ensure S3 Bucket Policy is set to deny HTTP requests and block public access",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="AC-3",
                control_title="Access Enforcement",
            ),
            FrameworkControl(
                framework="ISO/IEC 27001",
                framework_version="2022",
                control_id="A.5.15",
                control_title="Access control",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="NET-OPEN-INGRESS",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS AWS Foundations Benchmark",
                framework_version="3.0.0",
                control_id="5.2",
                control_title="Ensure no security groups allow ingress from 0.0.0.0/0 to remote server administration ports",
            ),
            FrameworkControl(
                framework="NIST CSF",
                framework_version="2.0",
                control_id="PR.IR-01",
                control_title="Networks and environments are protected from unauthorized logical access and usage",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="K8S-PRIVILEGED-WORKLOAD",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS Kubernetes Benchmark",
                framework_version="1.9.0",
                control_id="5.2.1",
                control_title="Minimize the admission of privileged containers",
            ),
            FrameworkControl(
                framework="ISO/IEC 27001",
                framework_version="2022",
                control_id="A.8.9",
                control_title="Configuration management",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="DATA-ENCRYPTION-AT-REST",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="SC-28",
                control_title="Protection of Information at Rest",
            ),
            FrameworkControl(
                framework="ISO/IEC 27001",
                framework_version="2022",
                control_id="A.8.24",
                control_title="Use of cryptography",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="GOV-AUDIT-LOGGING-DISABLED",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS AWS Foundations Benchmark",
                framework_version="3.0.0",
                control_id="3.1",
                control_title="Ensure CloudTrail is enabled in all regions",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="AU-2",
                control_title="Event Logging",
            ),
        ],
    ),
    RuleControlMapping(
        rule_id="K8S-RBAC-OVERPRIVILEGED",
        rule_version="1.0.0",
        controls=[
            FrameworkControl(
                framework="CIS Kubernetes Benchmark",
                framework_version="1.9.0",
                control_id="5.1.1",
                control_title="Ensure that the cluster-admin role is only used where required",
            ),
            FrameworkControl(
                framework="NIST SP 800-53",
                framework_version="Rev. 5",
                control_id="AC-6(1)",
                control_title="Authorize Access to Security Functions",
            ),
        ],
    ),
]


_STATUS_PRECEDENCE: dict[AssessmentStatus, int] = {
    AssessmentStatus.FAIL: 5,
    AssessmentStatus.WARNING: 4,
    AssessmentStatus.NOT_ASSESSED: 3,
    AssessmentStatus.PASS: 2,
    AssessmentStatus.NOT_APPLICABLE: 1,
}


class ComplianceMapper:
    """Maps evaluated findings onto versioned compliance framework controls."""

    def __init__(self, mappings: list[RuleControlMapping] | None = None) -> None:
        self._mappings = mappings if mappings is not None else DEFAULT_RULE_MAPPINGS
        self._by_rule: dict[tuple[str, str], list[FrameworkControl]] = {}
        self._by_rule_id_fallback: dict[str, list[FrameworkControl]] = {}
        for item in self._mappings:
            self._by_rule[(item.rule_id, item.rule_version)] = item.controls
            self._by_rule_id_fallback[item.rule_id] = item.controls

    def evaluate_controls(
        self,
        findings: list[Finding],
        evaluated_rule_ids: set[str] | None = None,
    ) -> list[ControlComplianceResult]:
        control_buckets: dict[tuple[str, str, str], dict[str, object]] = {}

        active_rules = evaluated_rule_ids or {f.rule_id for f in findings}
        for rule_id in sorted(active_rules):
            controls = self._by_rule_id_fallback.get(rule_id, [])
            for ctrl in controls:
                key = (ctrl.framework, ctrl.framework_version, ctrl.control_id)
                bucket = control_buckets.setdefault(
                    key,
                    {
                        "control": ctrl,
                        "status": AssessmentStatus.PASS,
                        "mapped_rules": set(),
                        "finding_ids": [],
                    },
                )
                mapped_rules: set[str] = bucket["mapped_rules"]  # type: ignore[assignment]
                mapped_rules.add(rule_id)

        for fnd in findings:
            controls = self._by_rule.get(
                (fnd.rule_id, fnd.rule_version),
                self._by_rule_id_fallback.get(fnd.rule_id, []),
            )
            for ctrl in controls:
                key = (ctrl.framework, ctrl.framework_version, ctrl.control_id)
                bucket = control_buckets.setdefault(
                    key,
                    {
                        "control": ctrl,
                        "status": fnd.status,
                        "mapped_rules": set(),
                        "finding_ids": [],
                    },
                )
                current_status: AssessmentStatus = bucket["status"]  # type: ignore[assignment]
                if _STATUS_PRECEDENCE[fnd.status] > _STATUS_PRECEDENCE[current_status]:
                    bucket["status"] = fnd.status

                mapped_rules = bucket["mapped_rules"]  # type: ignore[assignment]
                mapped_rules.add(fnd.rule_id)
                finding_ids: list[str] = bucket["finding_ids"]  # type: ignore[assignment]
                finding_ids.append(fnd.finding_id)

        results: list[ControlComplianceResult] = []
        for _, bucket in sorted(control_buckets.items(), key=lambda item: item[0]):
            ctrl: FrameworkControl = bucket["control"]  # type: ignore[assignment]
            results.append(
                ControlComplianceResult(
                    framework=ctrl.framework,
                    framework_version=ctrl.framework_version,
                    control_id=ctrl.control_id,
                    control_title=ctrl.control_title,
                    status=bucket["status"],  # type: ignore[arg-type]
                    mapped_rules=sorted(bucket["mapped_rules"]),  # type: ignore[arg-type]
                    finding_ids=list(bucket["finding_ids"]),  # type: ignore[arg-type]
                )
            )
        return results





