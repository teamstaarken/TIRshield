"""Logging, SIEM & time synchronization engine (Module M11).

Crucial SOW principle: SIEM configuration evidence is strictly separated from
external log delivery verification (`delivery_verified` stays NOT ASSESSED unless proven).
"""

from __future__ import annotations

from tirfirewall.core.constants import CERT_IN_MIN_LOG_RETENTION_DAYS, RiskDomain, Severity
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
    cert_in: list[str] | None = None,
    manual: bool = False,
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M11",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        asset_ip=norm.asset.management_ip,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.LOGGING,
        cwe="CWE-778",
        cis_references=["CIS-FW-LOG-01"],
        cert_in_references=cert_in or ["CERT-In Directions (28 Apr 2022) - ICT Log Retention & NTP"],
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact="Reduced breach detection capability, forensic blind spots, and regulatory non-compliance risk.",
        recommendation=rec,
        remediation_priority="P1 - Immediate" if severity == Severity.HIGH else "P2 - Scheduled",
        manual_verification_required=manual,
    )


def analyze_logging(norm: NormalizedFirewallConfig) -> list[Finding]:
    """Assess logging, encrypted transport, SIEM delivery verification, NTP, and retention."""
    findings: list[Finding] = []
    lg = norm.logging

    # LOG-001: No remote SIEM / syslog forwarding configured
    if lg.log_forwarding_enabled is False or (lg.log_forwarding_enabled is None and not lg.siem_destinations):
        findings.append(_mk(
            norm, "LOG-001", "Remote Log Forwarding / SIEM Integration Not Configured", Severity.HIGH,
            "siem_missing",
            "No remote syslog, FortiAnalyzer, or SIEM forwarding destination was detected in the configuration.",
            f"log_forwarding_enabled={lg.log_forwarding_enabled}, siem_destinations={lg.siem_destinations}",
            "Local-only logs can be overwritten or wiped if the firewall is compromised.",
            "Configure redundant encrypted remote log forwarding (TLS syslog/API) to central SIEM.",
        ))
    else:
        # LOG-002: Unencrypted syslog transport (UDP/514 or plaintext TCP)
        insecure_tr = [t.lower() for t in lg.siem_transport if t.lower() in ("udp", "tcp", "plaintext")]
        if insecure_tr:
            findings.append(_mk(
                norm, "LOG-002", "Unencrypted Log Transport to SIEM", Severity.MEDIUM,
                "siem_unencrypted",
                f"Remote logging uses unencrypted transport ({', '.join(sorted(set(insecure_tr)))}).",
                f"siem_destinations={lg.siem_destinations}, transports={lg.siem_transport}",
                "Sensitive traffic metadata and audit events are vulnerable to eavesdropping, spoofing, or loss (UDP).",
                "Migrate log forwarding to TLS-encrypted syslog (RFC 5425, port 6514) or authenticated HTTPS API.",
            ))
        # LOG-003: Single SIEM destination SPOF
        if len(set(lg.siem_destinations)) == 1:
            findings.append(_mk(
                norm, "LOG-003", "Single SIEM Log Destination (No Redundancy)", Severity.LOW,
                "siem_spof",
                f"Only one remote log destination is configured ({lg.siem_destinations[0]}).",
                f"siem_destinations={lg.siem_destinations}",
                "If the collector fails, firewall telemetry is lost until recovery.",
                "Configure secondary collector/failover SIEM destination and local disk buffering.",
            ))
        # LOG-004: Delivery verification MUST be separate from config evidence!
        if lg.siem_delivery_verified is not True:
            findings.append(_mk(
                norm, "LOG-004", "SIEM Log Delivery Not Independently Verified", Severity.INFORMATIONAL,
                "siem_delivery_unverified",
                "SIEM destination(s) are configured, but active ingestion/receipt at the SIEM has NOT been verified from config alone.",
                f"configured_destinations={lg.siem_destinations}, delivery_verified={lg.siem_delivery_verified}",
                "Misrouted traffic, expired TLS certs, or dropped filters silently halt ingestion.",
                "Upload recent SIEM search/screenshot receipt evidence via manual assessment to mark delivery verified.",
                manual=True,
            ))

    # LOG-005: Deny logging missing
    if lg.deny_logging_enabled is False:
        findings.append(_mk(
            norm, "LOG-005", "Denied Traffic Logging Disabled", Severity.MEDIUM,
            "deny_logging",
            "Explicit deny rules are configured without logging enabled.",
            "deny_logging_enabled=False",
            "Port scans, lateral probes, and blocked exploitation attempts leave no alerts.",
            "Enable logging on explicit deny and implicit cleanup deny rules.",
        ))

    # LOG-006: NTP not configured
    if lg.ntp_configured is False or (lg.ntp_configured is None and not lg.ntp_servers):
        findings.append(_mk(
            norm, "LOG-006", "NTP Time Synchronization Not Configured", Severity.MEDIUM,
            "ntp_missing",
            "No NTP synchronization servers were detected in the configuration.",
            f"ntp_configured={lg.ntp_configured}, ntp_servers={lg.ntp_servers}",
            "Clock skew invalidates cross-system forensic log correlation and TLS/certificate validation.",
            "Configure at least two authenticated NTP servers synchronized to accurate UTC/IST reference clocks.",
            cert_in=["CERT-In Directions (28 Apr 2022) - Clause (i): Synchronize ICT clocks to NPL/NIC"],
        ))
    elif lg.ntp_authenticated is False:
        findings.append(_mk(
            norm, "LOG-007", "NTP Authentication Disabled", Severity.LOW,
            "ntp_unauth",
            "NTP servers are configured without cryptographic authentication.",
            f"ntp_servers={lg.ntp_servers}, ntp_authenticated=False",
            "Risk of time-spoofing attacks affecting logs, replay windows, and certificate checks.",
            "Enable NTP symmetric-key/NTS authentication where supported by upstream time sources.",
        ))

    # LOG-008: Scoped CERT-In 180-day retention check (Gap 11: NO blanket rule without scope determination!)
    cert_in_scope = lg.cert_in_scope_applicable if lg.cert_in_scope_applicable is not None else norm.asset.context.cert_in_scope
    if lg.log_retention_days is not None and lg.log_retention_days < CERT_IN_MIN_LOG_RETENTION_DAYS:
        if cert_in_scope is True:
            findings.append(_mk(
                norm, "LOG-008", f"Log Retention ({lg.log_retention_days}d) Below Scoped 180-Day CERT-In Requirement", Severity.MEDIUM,
                "log_retention",
                f"Asset is in CERT-In scope and configured retention ({lg.log_retention_days} days) is below {CERT_IN_MIN_LOG_RETENTION_DAYS} days.",
                f"log_retention_days={lg.log_retention_days}, cert_in_scope=True",
                "Insufficient historical telemetry for delayed breach discovery and regulatory compliance.",
                f"Ensure rolling retention of at least {CERT_IN_MIN_LOG_RETENTION_DAYS} days locally or in verified central SIEM.",
                cert_in=["CERT-In Directions (28 Apr 2022) - Clause (iv): 180-day ICT log retention"],
            ))
        else:
            findings.append(_mk(
                norm, "LOG-008", f"Log Retention ({lg.log_retention_days}d) — Confirm Regulatory Scope", Severity.INFORMATIONAL,
                "log_retention_scope",
                f"Configured retention is {lg.log_retention_days} days. CERT-In applicability has NOT been confirmed for this asset; validate regulatory obligation before assessing non-compliance.",
                f"log_retention_days={lg.log_retention_days}, cert_in_scope={cert_in_scope}",
                "Regulatory retention gaps cannot be determined without confirmed jurisdiction/scope.",
                "Confirm whether CERT-In / PCI DSS / internal retention policy mandates >= 180–365 days.",
                manual=True,
            ))

    # Gap 11 Operational Logging Effectiveness checks
    if lg.failed_log_alerting is False:
        findings.append(_mk(
            norm, "LOG-009", "No Alerting on Failed Log Forwarding", Severity.MEDIUM,
            "log_fail_alert",
            "Failed remote log forwarding does not trigger operational alerts.",
            "failed_log_alerting=False",
            "Silent collector outages can drop days of security events unnoticed.",
            "Enable SNMP/email/SOC alerting for log queue saturation or remote collector disconnect.",
        ))
    if lg.log_integrity_protection is False:
        findings.append(_mk(
            norm, "LOG-010", "Log Integrity Protection Not Enabled", Severity.MEDIUM,
            "log_integrity",
            "Firewall logs lack tamper-evident integrity signing/WORM forwarding.",
            "log_integrity_protection=False",
            "Local logs could be altered by a compromised privileged account.",
            "Forward immediately to append-only/WORM central SIEM repository.",
        ))
    if lg.log_access_restricted is False:
        findings.append(_mk(
            norm, "LOG-011", "Log Repository Access Controls Overly Broad", Severity.LOW,
            "log_acl",
            "Log read/delete permissions are not restricted to dedicated SOC/audit roles.",
            "log_access_restricted=False",
            "Operators with firewall admin access could purge their own audit trails.",
            "Enforce separation of duties between network admins and log custodians.",
        ))

    return findings
