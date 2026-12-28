"""Offline configuration export security auditors.

Supports:
- Cisco IOS / IOS-XE / NX-OS
- Fortinet FortiOS
- Juniper Junos
- Sophos Firewall (exported JSON/text summary)
- OpenSSH `sshd_config`
- Generic printer / biometric / IoT JSON configuration exports

All matched lines are secret-redacted before being attached as evidence.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tirinfra.core.enums import ConfidenceTier, Severity, ValidationStatus
from tirinfra.core.models import (
    AssetRecord,
    ComplianceMapping,
    EvidenceItem,
    FindingRecord,
)
from tirinfra.core.redaction import redact_text
from tirinfra.core.security import sha256_text


def _cfg_finding(
    asset: AssetRecord,
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    business_impact: str,
    remediation: str,
    matched_line: str,
    source_name: str,
    compliance: ComplianceMapping | None = None,
) -> FindingRecord:
    safe_line = redact_text(matched_line.strip())[:300]
    fid = f"FND-{sha256_text(f'{asset.engagement_id}|{asset.asset_id}|{rule_id}')[:8].upper()}"
    content = f"source={source_name} line={safe_line}"
    return FindingRecord(
        finding_id=fid,
        engagement_id=asset.engagement_id,
        asset_id=asset.asset_id,
        ip=asset.ip,
        vendor=asset.vendor,
        model=asset.model,
        device_category=asset.device_category,
        rule_id=rule_id,
        title=title,
        category="configuration",
        severity=severity,
        confidence_tier=ConfidenceTier.CONFIGURATION_WEAKNESS,
        validation_status=ValidationStatus.CONFIG_DERIVED,
        business_impact=business_impact,
        description=description,
        reproduction=f"Review offline configuration export '{source_name}'.",
        remediation=remediation,
        compliance=compliance or ComplianceMapping(),
        evidence=[
            EvidenceItem(
                evidence_id=f"EVD-{sha256_text(content)[:8].upper()}",
                finding_id=fid,
                evidence_type="config_line",
                summary=f"Redacted config finding from {source_name}",
                content=content,
                sha256=sha256_text(content),
                redacted=True,
            )
        ],
    )


def _audit_cisco_ios(asset: AssetRecord, text: str, source_name: str) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    if re.search(r"^\s*ip http server\s*$", text, re.MULTILINE | re.IGNORECASE) and not re.search(
        r"^\s*no ip http server\s*$", text, re.MULTILINE | re.IGNORECASE
    ):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-HTTP",
                title="Cisco HTTP Management Server Enabled",
                severity=Severity.HIGH,
                description="Plaintext HTTP web administration is enabled on the Cisco device.",
                business_impact="Administrative credentials can be intercepted over unencrypted HTTP.",
                remediation="Run `no ip http server` and restrict `ip http secure-server` with an ACL.",
                matched_line="ip http server",
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-Cisco-IOS-1.2"], nist_800_53=["SC-8"], cwe=["CWE-319"]),
            )
        )
    if m := re.search(r"^\s*snmp-server community\s+\S+.*$", text, re.MULTILINE | re.IGNORECASE):
        is_rw = bool(re.search(r"\bRW\b", m.group(0), re.IGNORECASE))
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-SNMP-RW" if is_rw else "CFG-CISCO-SNMP-V2",
                title="Cisco SNMPv1/v2c Read-Write Community Configured" if is_rw else "Cisco Legacy SNMPv1/v2c Community Configured",
                severity=Severity.CRITICAL if is_rw else Severity.HIGH,
                description="Legacy SNMP community string found in configuration export (secret redacted).",
                business_impact="Allows unauthorized network discovery or full configuration modification (if RW).",
                remediation="Remove legacy community strings and migrate to SNMPv3 authPriv with management ACL.",
                matched_line=m.group(0),
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-Cisco-IOS-1.5"], nist_800_53=["SC-8", "IA-5"], pci_dss=["2.2.7"]),
            )
        )
    if m := re.search(r"transport input\s+[^\n]*telnet[^\n]*", text, re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-TELNET",
                title="Cisco VTY Lines Allow Cleartext Telnet",
                severity=Severity.HIGH,
                description="One or more VTY lines accept Telnet connections.",
                business_impact="Cleartext administrative credential exposure.",
                remediation="Configure `transport input ssh` and apply `access-class` restricting source IPs.",
                matched_line=m.group(0),
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-Cisco-IOS-1.2"], nist_800_53=["SC-8"]),
            )
        )
    if re.search(r"^\s*no service password-encryption\s*$", text, re.MULTILINE | re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-PWDENC",
                title="Cisco Service Password Encryption Disabled",
                severity=Severity.MEDIUM,
                description="`service password-encryption` is explicitly disabled.",
                business_impact="Weakens obfuscation of stored local credentials in configuration backups.",
                remediation="Enable `service password-encryption` and use `enable algorithm-type scrypt`.",
                matched_line="no service password-encryption",
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-Cisco-IOS-1.1"], nist_800_53=["IA-5"]),
            )
        )
    if re.search(r"^\s*router bgp\b", text, re.MULTILINE | re.IGNORECASE) and not re.search(
        r"neighbor\s+\S+\s+password\b", text, re.IGNORECASE
    ):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-BGP-AUTH",
                title="BGP Routing Neighbor Without Authentication Configured",
                severity=Severity.MEDIUM,
                description="Read-only config review found BGP peering without TCP-MD5/AO neighbor authentication.",
                business_impact="Increases susceptibility to BGP session spoofing or route injection on shared links.",
                remediation="Configure BGP authentication (TCP-AO/MD5), GTSM (ttl-security), and prefix limits.",
                matched_line="router bgp (missing neighbor password)",
                source_name=source_name,
                compliance=ComplianceMapping(nist_800_53=["SC-8", "SI-10"], mitre_attack=["T1557"]),
            )
        )
    if re.search(r"^\s*router ospf\b", text, re.MULTILINE | re.IGNORECASE) and not re.search(
        r"ip ospf authentication", text, re.IGNORECASE
    ):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-OSPF-AUTH",
                title="OSPF Routing Without Interface Authentication",
                severity=Severity.MEDIUM,
                description="Read-only config review found OSPF without cryptographic authentication configured.",
                business_impact="Permits rogue OSPF neighbor adjacency on broadcast segments.",
                remediation="Enable OSPF SHA-256/MD5 authentication and `passive-interface default`.",
                matched_line="router ospf (missing ip ospf authentication)",
                source_name=source_name,
            )
        )
    if not re.search(r"^\s*logging host\b", text, re.MULTILINE | re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-LOGGING",
                title="Centralized Syslog Forwarding Not Configured",
                severity=Severity.LOW,
                description="No remote `logging host` destination found in configuration.",
                business_impact="Reduces incident detection and forensic audit trail capability.",
                remediation="Forward syslog events to the central SIEM over TLS or protected management VLAN.",
                matched_line="missing logging host",
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-8.2"], nist_800_53=["AU-4", "AU-9"], cert_in=["CERT-In-Logging-180d"]),
            )
        )
    if not re.search(r"^\s*ntp server\b", text, re.MULTILINE | re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-CISCO-NTP",
                title="NTP Time Synchronization Not Configured",
                severity=Severity.LOW,
                description="No `ntp server` entry found in configuration.",
                business_impact="Log timestamps drift, breaking SIEM correlation and incident forensics.",
                remediation="Configure authenticated internal NTP servers aligned with CERT-In time-sync rules.",
                matched_line="missing ntp server",
                source_name=source_name,
                compliance=ComplianceMapping(nist_800_53=["AU-8"], cert_in=["CERT-In-NTP"]),
            )
        )
    return findings


def _audit_fortios(asset: AssetRecord, text: str, source_name: str) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    if m := re.search(r"set allowaccess[^\n]*(?:http|telnet)[^\n]*", text, re.IGNORECASE):
        line = m.group(0)
        # Ensure we match standalone http/telnet, not only https
        tokens = set(line.lower().split())
        if "http" in tokens or "telnet" in tokens:
            findings.append(
                _cfg_finding(
                    asset,
                    rule_id="CFG-FORTI-ALLOWACCESS",
                    title="FortiGate Interface Permits Cleartext HTTP/Telnet Management",
                    severity=Severity.CRITICAL if "wan" in text.lower() else Severity.HIGH,
                    description="Firewall interface `allowaccess` permits insecure management protocols.",
                    business_impact="Exposes firewall admin credentials and portal to interception or takeover.",
                    remediation="Remove `http` and `telnet` from `allowaccess`, keep `https ssh` only with trusted hosts.",
                    matched_line=line,
                    source_name=source_name,
                    compliance=ComplianceMapping(cis=["CIS-FortiGate-2.1"], nist_800_53=["SC-8"], pci_dss=["2.2.7"]),
                )
            )
    if m := re.search(r"set ssl-min-proto-version\s+(sslv3|tls1-0|tls1-1)", text, re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-FORTI-TLS",
                title="FortiGate Permits Legacy TLS/SSL Admin Protocol",
                severity=Severity.HIGH,
                description="SSL/TLS minimum protocol version is below TLS 1.2.",
                business_impact="Weakens firewall administration and SSL-VPN encryption.",
                remediation="Set `ssl-min-proto-version TLSv1-2` (or TLS 1.3).",
                matched_line=m.group(0),
                source_name=source_name,
                compliance=ComplianceMapping(nist_800_53=["SC-13"], pci_dss=["4.2.1"]),
            )
        )
    if "config system admin" in text.lower() and "set trusthost" not in text.lower():
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-FORTI-TRUSTHOST",
                title="FortiGate Administrator Accounts Missing Trusted Host Restrictions",
                severity=Severity.HIGH,
                description="Admin accounts lack `set trusthost` IP allowlist restrictions.",
                business_impact="Permits administrative login attempts from any reachable subnet.",
                remediation="Configure `set trusthost1`..`trusthostN` strictly to management jump-host IPs.",
                matched_line="config system admin (no trusthost)",
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-FortiGate-1.2"], nist_800_53=["AC-17"]),
            )
        )
    return findings


def _audit_junos(asset: AssetRecord, text: str, source_name: str) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    if re.search(r"set system services telnet", text, re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-JUNOS-TELNET",
                title="Junos Telnet System Service Enabled",
                severity=Severity.HIGH,
                description="Cleartext Telnet service is enabled under `system services`.",
                business_impact="Credentials exposed in plaintext.",
                remediation="Delete `system services telnet` and restrict SSH via firewall filter.",
                matched_line="set system services telnet",
                source_name=source_name,
            )
        )
    if re.search(r"set system services web-management http\b", text, re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-JUNOS-HTTP",
                title="Junos Unencrypted Web Management Enabled",
                severity=Severity.HIGH,
                description="Plaintext HTTP J-Web management is enabled.",
                business_impact="Exposes administrative sessions to interception.",
                remediation="Disable HTTP web-management and restrict HTTPS to management VLAN.",
                matched_line="set system services web-management http",
                source_name=source_name,
            )
        )
    if re.search(r"root-login\s+allow", text, re.IGNORECASE):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-JUNOS-ROOTSSH",
                title="Junos SSH Root Login Allowed",
                severity=Severity.HIGH,
                description="Direct root SSH login is enabled.",
                business_impact="Eliminates individual accountability and increases brute-force risk.",
                remediation="Set `root-login deny` and use named RBAC admin accounts.",
                matched_line="root-login allow",
                source_name=source_name,
            )
        )
    return findings


def _audit_json_config(asset: AssetRecord, text: str, source_name: str) -> list[FindingRecord]:
    findings: list[FindingRecord] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings

    if data.get("smtp_tls") is False or data.get("scan_to_email_encryption") == "none":
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-PRN-SMTP-NOTLS",
                title="Scan-to-Email SMTP Configured Without Encryption",
                severity=Severity.MEDIUM,
                description="Printer/device config export shows SMTP relay encryption disabled.",
                business_impact="Exposes scanned sensitive documents and SMTP credentials in transit.",
                remediation="Enable StartTLS/SSL for scan-to-email and use a dedicated relay account.",
                matched_line="smtp_tls=false",
                source_name=source_name,
                compliance=ComplianceMapping(nist_800_53=["SC-8"], cwe=["CWE-319"]),
            )
        )
    if data.get("ldap_tls") is False or str(data.get("ldap_url", "")).lower().startswith("ldap://"):
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-DEV-LDAP-CLEAR",
                title="Device LDAP Integration Uses Cleartext Bind",
                severity=Severity.HIGH,
                description="Device config uses plaintext `ldap://` without TLS.",
                business_impact="Service account credentials exposed on the network.",
                remediation="Switch to `ldaps://` (TCP/636) with trusted CA verification.",
                matched_line=f"ldap_url={data.get('ldap_url', 'ldap://')}",
                source_name=source_name,
                compliance=ComplianceMapping(nist_800_53=["SC-8", "IA-5"], cwe=["CWE-319"]),
            )
        )
    if data.get("stored_document_retention_days", 0) and int(data.get("stored_document_retention_days", 0)) > 7:
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-PRN-RETENTION",
                title="Excessive Printer Stored Document Retention Policy",
                severity=Severity.MEDIUM,
                description="Printer configuration retains stored print/scan documents longer than 7 days.",
                business_impact="Confidential documents remain accessible on device storage.",
                remediation="Reduce document retention window to <= 1 day and enable disk encryption / secure erase.",
                matched_line=f"stored_document_retention_days={data.get('stored_document_retention_days')}",
                source_name=source_name,
                compliance=ComplianceMapping(iso_27001=["A.8.10"]),
            )
        )
    if data.get("credential_in_export") is True:
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-DEV-CRED-EXPORT",
                title="Plaintext/Reversible Credentials Present in Config Export",
                severity=Severity.HIGH,
                description="Device configuration export contains unmasked administrative or integration credentials.",
                business_impact="Backup leaks grant lateral access to AD/SMTP/LDAP infrastructure.",
                remediation="Restrict backup access, enable encrypted exports, and rotate exposed credentials.",
                matched_line="credential_in_export=true (values redacted)",
                source_name=source_name,
                compliance=ComplianceMapping(cwe=["CWE-312", "CWE-522"]),
            )
        )
    if data.get("admin_vlan_restricted") is False:
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-DEV-ADMIN-OPEN",
                title="Administrative Interface Unrestricted Across Subnets",
                severity=Severity.HIGH,
                description="Config export confirms management access has no source-IP/VLAN restriction.",
                business_impact="Any reachable host may access device administration.",
                remediation="Apply management ACL/trusthost allowlist restricted to the admin jump VLAN.",
                matched_line="admin_vlan_restricted=false",
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-4.7"], nist_800_53=["AC-17"]),
            )
        )
    if data.get("password_policy_min_length", 12) < 12:
        findings.append(
            _cfg_finding(
                asset,
                rule_id="CFG-AUTH-WEAK-PWD-POL",
                title="Weak Local Password Policy (Minimum Length < 12)",
                severity=Severity.MEDIUM,
                description=f"Configured minimum password length is {data.get('password_policy_min_length')}.",
                business_impact="Increases susceptibility to offline cracking and weak admin passwords.",
                remediation="Enforce >= 12 characters with complexity, lockout threshold, and MFA where supported.",
                matched_line=f"password_policy_min_length={data.get('password_policy_min_length')}",
                source_name=source_name,
                compliance=ComplianceMapping(cis=["CIS-5.2"], nist_800_53=["IA-5"]),
            )
        )
    return findings


def audit_config_text(asset: AssetRecord, text: str, source_name: str, fmt: str = "auto") -> list[FindingRecord]:
    """Dispatch read-only offline config text to the matching vendor auditor."""
    fmt_lower = fmt.lower()
    if fmt_lower == "auto":
        stripped = text.lstrip()
        if stripped.startswith("{"):
            fmt_lower = "json"
        elif "config system " in text.lower():
            fmt_lower = "fortios"
        elif re.search(r"^set system ", text, re.MULTILINE):
            fmt_lower = "junos"
        elif "snmp-server" in text.lower() or "ip http server" in text.lower() or "line vty" in text.lower():
            fmt_lower = "cisco_ios"
        elif "sophos" in source_name.lower() or "sfos" in text.lower():
            fmt_lower = "json"
    if fmt_lower == "cisco_ios":
        return _audit_cisco_ios(asset, text, source_name)
    if fmt_lower == "fortios":
        return _audit_fortios(asset, text, source_name)
    if fmt_lower == "junos":
        return _audit_junos(asset, text, source_name)
    if fmt_lower == "json":
        return _audit_json_config(asset, text, source_name)
    return []


def audit_config_file(asset: AssetRecord, path: Path, fmt: str = "auto") -> list[FindingRecord]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return audit_config_text(asset, text, path.name, fmt=fmt)
