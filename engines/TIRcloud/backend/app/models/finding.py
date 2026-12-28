from enum import Enum

from pydantic import BaseModel, Field, model_validator


class AssessmentStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_ASSESSED = "NOT_ASSESSED"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class ValidationStatus(str, Enum):
    CONFIGURATION_BASED = "CONFIGURATION_BASED"
    REACHABILITY_CONFIRMED = "REACHABILITY_CONFIRMED"
    POTENTIAL_VULNERABILITY = "POTENTIAL_VULNERABILITY"
    VALIDATED_VULNERABILITY = "VALIDATED_VULNERABILITY"
    NOT_ASSESSED = "NOT_ASSESSED"


# Keep entries keyed by rule version so stored findings retain their original rationale.
RISK_EXPLANATIONS = {
    ("IAM-WILDCARD-PRIVILEGE", "1.0.0"): (
        "Wildcard actions or resources can grant more access than a workload or identity needs, "
        "increasing the impact of credential misuse."
    ),
    ("STORAGE-PUBLIC-EXPOSURE", "1.0.0"): (
        "Public storage access can expose stored data to unauthenticated parties and may enable "
        "unauthorized modification."
    ),
    ("NET-OPEN-INGRESS", "1.0.0"): (
        "Internet-wide access to sensitive ports increases the attack surface and may expose "
        "administrative services to unauthorized access."
    ),
    ("K8S-PRIVILEGED-WORKLOAD", "1.0.0"): (
        "Privileged containers or hostPath mounts can cross workload isolation boundaries and "
        "increase the impact of a compromised pod on its node."
    ),
    ("IAM-RISKY-TRUST-POLICY", "1.0.0"): (
        "Overly broad role trust can let unintended identities assume the role and inherit its "
        "permissions, including across account boundaries."
    ),
    ("DATA-ENCRYPTION-AT-REST", "1.0.0"): (
        "Unencrypted stored data or unmanaged key rotation can weaken confidentiality and increase "
        "the consequences of storage or key compromise."
    ),
    ("GOV-AUDIT-LOGGING-DISABLED", "1.0.0"): (
        "Missing audit logs or integrity checks can leave security-relevant activity undetected "
        "and make incident investigation less reliable."
    ),
    ("K8S-RBAC-OVERPRIVILEGED", "1.0.0"): (
        "Broad Kubernetes roles or secret access can allow a principal to control resources beyond "
        "its operational need and increase cluster compromise impact."
    ),
    ("K8S-SECRET-EXPOSURE", "1.0.0"): (
        "Secrets exposed through workload environment variables or unnecessary service-account "
        "tokens can be accessed by workloads or processes that do not need them."
    ),
    ("AZURE-KEYVAULT-DEFENDER-POSTURE", "1.0.0"): (
        "Weak Key Vault deletion protections or incomplete Defender coverage can increase the "
        "risk of key loss or delay detection of suspicious activity."
    ),
    ("GCP-IAM-KEY-ROTATION-AUDIT", "1.0.0"): (
        "Long-lived user-managed service-account keys can remain usable if exposed, while incomplete "
        "Data Access audit logs reduce visibility into their use."
    ),
    ("STORAGE-GOVERNANCE-HYGIENE", "1.0.0"): (
        "Missing storage access logs or object versioning can reduce accountability and hinder "
        "recovery from accidental or unauthorized changes."
    ),
    ("INFRA-PUBLIC-COMPUTE-DB", "1.0.0"): (
        "Publicly reachable compute or database resources can expose management or data services "
        "to access attempts from outside the intended network boundary."
    ),
    ("K8S-POD-SECURITY-VIOLATION", "1.0.0"): (
        "Unsafe pod settings can weaken isolation from the host or other workloads and increase "
        "the impact of a compromised container."
    ),
    ("AWS-S3-PUBLIC-READ", "1.0.0"): (
        "Public read access can expose bucket contents to unauthenticated parties."
    ),
}


class Finding(BaseModel):
    finding_id: str
    rule_id: str
    rule_version: str
    provider: str
    scope_id: str
    resource_id: str
    title: str
    status: AssessmentStatus
    severity: Severity
    confidence: str = Field(default="CONFIRMED")
    evidence: dict = Field(default_factory=dict)
    remediation: str = ""
    risk_explanation: str = ""
    validation_status: ValidationStatus = ValidationStatus.CONFIGURATION_BASED

    @model_validator(mode="before")
    @classmethod
    def populate_derived_metadata(cls, values: object) -> object:
        if not isinstance(values, dict):
            return values

        values = dict(values)
        status_value = getattr(values.get("status"), "value", values.get("status"))
        if not values.get("validation_status"):
            values["validation_status"] = (
                ValidationStatus.NOT_ASSESSED
                if status_value == AssessmentStatus.NOT_ASSESSED.value
                else ValidationStatus.CONFIGURATION_BASED
            )

        if not values.get("risk_explanation"):
            if status_value == AssessmentStatus.NOT_ASSESSED.value:
                explanation = (
                    "This control could not be assessed because required read-only permissions or data "
                    "were unavailable. This is a coverage limitation, not a confirmed vulnerability."
                )
            else:
                rule_key = (values.get("rule_id", ""), values.get("rule_version", ""))
                explanation = RISK_EXPLANATIONS.get(
                    rule_key,
                    (
                        f"Risk rationale is not defined for rule {rule_key[0]} version {rule_key[1]}. "
                        "Review the evidence before assigning business impact."
                    ),
                )
            values["risk_explanation"] = explanation
        return values
