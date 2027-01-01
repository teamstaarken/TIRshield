"""Cloud-native firewall security engine (Module M21)."""

from __future__ import annotations

from tirfirewall.core.constants import RiskDomain, Severity
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import NormalizedFirewallConfig


def _mk(
    norm: NormalizedFirewallConfig,
    check_id: str,
    title: str,
    severity: Severity,
    target: str,
    obs: str,
    ev: str,
    impact: str,
    rec: str,
    cwe: str = "CWE-284",
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M21",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.platform,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.CLOUD,
        cwe=cwe,
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact="Cloud network perimeter bypass, loss of telemetry, or unauthorized policy modification.",
        recommendation=rec,
        remediation_priority="P1 - Immediate" if severity in (Severity.CRITICAL, Severity.HIGH) else "P2 - Scheduled",
    )


def analyze_cloud_firewall(norm: NormalizedFirewallConfig) -> list[Finding]:
    """Evaluate cloud-specific firewall posture (AWS, Azure, GCP, Cloudflare, NSX)."""
    findings: list[Finding] = []
    cl = norm.cloud
    if cl is None:
        return findings

    if cl.provider == "aws":
        if any("pass" in a.lower() for a in cl.stateless_fragment_default_actions):
            findings.append(_mk(
                norm, "CLD-001", "AWS Network Firewall Passes Fragmented Packets Uninspected", Severity.HIGH,
                "aws_frag_pass",
                f"Stateless fragment default actions allow pass-through: {cl.stateless_fragment_default_actions}.",
                f"StatelessFragmentDefaultActions={cl.stateless_fragment_default_actions}",
                "Attackers can evade stateless rules via fragmented IP packets.",
                "Set StatelessFragmentDefaultActions to 'aws:forward_to_sfe' or 'aws:drop'.",
            ))
        if any("pass" in a.lower() for a in cl.stateless_default_actions):
            findings.append(_mk(
                norm, "CLD-002", "AWS Network Firewall Default Stateless Action Bypasses Stateful Engine", Severity.HIGH,
                "aws_stateless_pass",
                f"Stateless default actions include pass: {cl.stateless_default_actions}.",
                f"StatelessDefaultActions={cl.stateless_default_actions}",
                "Traffic may bypass stateful IPS/Suricata inspection entirely.",
                "Set StatelessDefaultActions to 'aws:forward_to_sfe' or 'aws:drop'.",
            ))
        if cl.stateful_rule_order and cl.stateful_rule_order.upper() != "STRICT_ORDER":
            findings.append(_mk(
                norm, "CLD-003", "AWS Stateful Rule Order Not Set to STRICT_ORDER", Severity.MEDIUM,
                "aws_rule_order",
                f"Stateful engine rule order is '{cl.stateful_rule_order}'.",
                f"stateful_rule_order={cl.stateful_rule_order}",
                "DEFAULT_ACTION_ORDER complicates predictable allow/deny precedence across rule groups.",
                "Use STRICT_ORDER for deterministic top-down policy evaluation.",
            ))
        if cl.encryption_at_rest_kms is False or cl.customer_managed_key is False:
            findings.append(_mk(
                norm, "CLD-004", "AWS Network Firewall Not Using Customer-Managed KMS Key", Severity.LOW,
                "aws_cmk",
                "Firewall encryption at rest uses default AWS-owned key rather than customer-managed KMS key (CMK).",
                f"encryption_at_rest_kms={cl.encryption_at_rest_kms}, customer_managed_key={cl.customer_managed_key}",
                "Reduced control over key rotation, grants, and CloudTrail key-usage auditing.",
                "Configure CUSTOMER_KMS encryption with key rotation enabled.",
                cwe="CWE-311",
            ))
        if cl.delete_protection_enabled is False:
            findings.append(_mk(
                norm, "CLD-005", "AWS Network Firewall Delete Protection Disabled", Severity.MEDIUM,
                "aws_del_prot",
                "DeleteProtection is disabled on the firewall resource.",
                "delete_protection_enabled=False",
                "Accidental or malicious API call can immediately delete perimeter protection.",
                "Enable DeleteProtection and SubnetChangeProtection on production firewalls.",
            ))
        if cl.az_count is not None and cl.az_count < 2:
            findings.append(_mk(
                norm, "CLD-006", "AWS Network Firewall Deployed in Single Availability Zone", Severity.MEDIUM,
                "aws_single_az",
                f"Firewall subnet mapping spans only {cl.az_count} Availability Zone.",
                f"az_count={cl.az_count}",
                "Single-AZ deployment creates a regional availability SPOF.",
                "Deploy firewall endpoints across at least two Availability Zones.",
            ))
        if "ALERT" not in [t.upper() for t in cl.log_types_enabled]:
            findings.append(_mk(
                norm, "CLD-007", "AWS Network Firewall ALERT Logging Missing", Severity.HIGH,
                "aws_alert_log",
                f"Enabled log types: {cl.log_types_enabled}. ALERT logs are absent.",
                f"log_types_enabled={cl.log_types_enabled}",
                "Stateful IPS/drop alerts will not reach SIEM/S3/CloudWatch.",
                "Enable both FLOW and ALERT logging to encrypted centralized S3/Firehose/CloudWatch destinations.",
                cwe="CWE-778",
            ))

    if cl.provider == "azure":
        if cl.idps_mode and cl.idps_mode.lower() != "deny":
            findings.append(_mk(
                norm, "CLD-010", f"Azure Firewall IDPS Not in Deny Mode ({cl.idps_mode})", Severity.HIGH if cl.idps_mode.lower() == "off" else Severity.MEDIUM,
                "azure_idps",
                f"Azure Firewall intrusion detection/prevention mode is '{cl.idps_mode}'.",
                f"idps_mode={cl.idps_mode}",
                "Known exploit payloads are not actively blocked at the cloud edge.",
                "Tune false positives and enforce IDPS mode = 'Deny'.",
            ))
        if cl.threat_intel_mode and cl.threat_intel_mode.lower() != "deny":
            findings.append(_mk(
                norm, "CLD-011", f"Azure Firewall Threat Intelligence Not in Deny Mode ({cl.threat_intel_mode})", Severity.MEDIUM,
                "azure_ti",
                f"Threat intelligence mode is '{cl.threat_intel_mode}'.",
                f"threat_intel_mode={cl.threat_intel_mode}",
                "Traffic to known malicious IPs/domains is not blocked automatically.",
                "Set threatIntelMode to 'Deny'.",
            ))
        if cl.dns_proxy_enabled is False:
            findings.append(_mk(
                norm, "CLD-012", "Azure Firewall DNS Proxy Disabled", Severity.LOW,
                "azure_dns_proxy",
                "DNS proxy is disabled, limiting FQDN-based policy consistency.",
                "dns_proxy_enabled=False",
                "DNS resolution mismatches can break or weaken FQDN rule enforcement.",
                "Enable DNS Proxy on Azure Firewall.",
            ))

    if cl.tls_inspection_enabled is False:
        findings.append(_mk(
            norm, "CLD-020", f"Cloud Firewall TLS Inspection Disabled ({cl.provider.upper()})", Severity.MEDIUM,
            "cloud_tls_insp",
            "Outbound/ingress TLS inspection is disabled.",
            f"provider={cl.provider}, tls_inspection_enabled=False",
            "Encrypted malware payloads and C2 channels bypass L7 inspection.",
            "Enable TLS inspection for appropriate egress/DMZ traffic with certificate pinning exceptions.",
        ))

    if cl.iam_wildcard_principals:
        findings.append(_mk(
            norm, "CLD-021", "Overly Permissive IAM Wildcard Access on Cloud Firewall", Severity.CRITICAL,
            "cloud_iam_wildcard",
            f"Wildcard/over-broad IAM principals detected: {', '.join(cl.iam_wildcard_principals[:6])}.",
            f"iam_wildcard_principals={cl.iam_wildcard_principals}",
            "Allows unauthorized accounts/roles to modify or disable cloud firewall policies.",
            "Restrict IAM policies to least-privilege named security-admin roles with MFA & change controls.",
            cwe="CWE-732",
        ))

    if not cl.logging_destinations:
        findings.append(_mk(
            norm, "CLD-022", f"Cloud Firewall Logging Destination Not Configured ({cl.provider.upper()})", Severity.HIGH,
            "cloud_logging_missing",
            "No cloud diagnostic/flow/alert logging destination is configured.",
            f"provider={cl.provider}, logging_destinations=[]",
            "Cloud network traffic and blocked attacks leave no audit trail.",
            "Forward firewall logs to immutable encrypted cloud storage and central SIEM.",
            cwe="CWE-778",
        ))

    return findings
