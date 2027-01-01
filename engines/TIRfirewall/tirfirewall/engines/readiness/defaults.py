"""M56 — Default Configuration Intelligence & Implicit Vendor Defaults Evaluator.

Models documented factory-default security behaviours when a setting is omitted
from an exported firewall configuration, distinguishing:
- `explicit_config`: explicitly present in the uploaded configuration
- `implicit_vendor_default`: omitted; vendor factory default inferred with caveat
- `unknown_default`: omitted; cannot be safely assumed without firmware/model verification

Covers all 10 production enterprise firewall/WAF platforms without inventing
unsupported settings or claiming live runtime state.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tirfirewall.core.constants import RiskDomain, Severity
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import NormalizedFirewallConfig


@dataclass(frozen=True)
class DefaultAssessment:
    setting: str
    domain: str
    source: str  # explicit_config | implicit_vendor_default | unknown_default
    effective_value: str
    is_insecure: bool
    risk_severity: Severity
    rationale: str
    check_id: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "setting": self.setting,
            "domain": self.domain,
            "source": self.source,
            "effective_value": self.effective_value,
            "is_insecure": self.is_insecure,
            "risk_severity": self.risk_severity.value,
            "rationale": self.rationale,
            "check_id": self.check_id,
        }


def _has_any_mfa_enabled(norm: NormalizedFirewallConfig) -> bool | None:
    vals = [a.mfa_enabled for a in norm.admin.accounts if a.mfa_enabled is not None]
    if not vals:
        return None
    return all(vals)


def evaluate_vendor_defaults(norm: NormalizedFirewallConfig) -> tuple[list[dict[str, Any]], list[Finding]]:
    """Evaluate implicit vendor defaults for omitted security-relevant settings."""
    v = norm.asset.vendor.lower()
    items: list[DefaultAssessment] = []

    if "fortinet" in v:
        # 1. admin trusthost omitted -> unrestricted management login from any reachable IP
        no_th = [a.username for a in norm.admin.accounts if not a.trusted_hosts]
        if norm.admin.accounts:
            items.append(DefaultAssessment(
                setting="system.admin.trusthost",
                domain="administrative_security",
                source="implicit_vendor_default" if no_th else "explicit_config",
                effective_value="0.0.0.0/0 (unrestricted)" if no_th else "restricted",
                is_insecure=bool(no_th),
                risk_severity=Severity.HIGH if no_th else Severity.INFORMATIONAL,
                rationale=(
                    f"Admin account(s) {no_th} omit trusthost entries; FortiOS defaults to accepting "
                    "administrative logins from any source IP allowed by interface allowaccess."
                    if no_th else "All parsed admin accounts define trusted host restrictions."
                ),
                check_id="DEF-FGT-001",
                recommendation="Configure /32 `trusthost1..N` entries on every FortiGate administrator account.",
            ))
        # 2. admintimeout default (5 min in FortiOS if omitted)
        tmo = norm.admin.idle_timeout_minutes
        items.append(DefaultAssessment(
            setting="system.global.admintimeout",
            domain="administrative_security",
            source="explicit_config" if tmo is not None else "implicit_vendor_default",
            effective_value=f"{tmo} min" if tmo is not None else "5 min (FortiOS factory default)",
            is_insecure=bool(tmo is not None and tmo > 15),
            risk_severity=Severity.LOW,
            rationale="FortiOS defaults `admintimeout` to 5 minutes when omitted; verify against firmware branch.",
            check_id="DEF-FGT-002",
            recommendation="Set `admintimeout` explicitly between 5 and 10 minutes.",
        ))
        # 3. pre-login-banner default disabled in FortiOS
        if norm.admin.login_banner_configured is None:
            items.append(DefaultAssessment(
                setting="system.global.pre-login-banner",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="disable (FortiOS factory default)",
                is_insecure=True,
                risk_severity=Severity.LOW,
                rationale="Omitted `pre-login-banner` defaults to disabled in FortiOS.",
                check_id="DEF-FGT-003",
                recommendation="Enable `set pre-login-banner enable` and configure legal warning text.",
            ))
        # 4. HA session-pickup / encryption when HA enabled
        if norm.ha_backup.ha_enabled and norm.ha_backup.ha_encrypted is None:
            items.append(DefaultAssessment(
                setting="system.ha.encryption",
                domain="ha_backup",
                source="implicit_vendor_default",
                effective_value="disable (FortiOS factory default)",
                is_insecure=True,
                risk_severity=Severity.MEDIUM,
                rationale="FortiOS leaves HA heartbeat/sync encryption disabled by default when omitted.",
                check_id="DEF-FGT-004",
                recommendation="Enable `set encryption enable` under `config system ha`.",
            ))

    elif "palo alto" in v:
        if norm.admin.idle_timeout_minutes is None:
            items.append(DefaultAssessment(
                setting="deviceconfig.setting.management.idle-timeout",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="60 min (PAN-OS factory default)",
                is_insecure=True,
                risk_severity=Severity.LOW,
                rationale="PAN-OS defaults web/CLI management idle timeout to 60 minutes when omitted, exceeding typical 10-15 min baselines.",
                check_id="DEF-PA-001",
                recommendation="Explicitly set `idle-timeout` to 10 minutes or less.",
            ))
        if norm.admin.password_complexity is None:
            items.append(DefaultAssessment(
                setting="mgt-config.password-complexity.enabled",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="no (PAN-OS factory default on older/base configs)",
                is_insecure=True,
                risk_severity=Severity.MEDIUM,
                rationale="Password complexity is omitted and frequently disabled by default unless explicitly configured in PAN-OS.",
                check_id="DEF-PA-002",
                recommendation="Enable `mgt-config password-complexity` with minimum-length >= 14.",
            ))
        if norm.admin.login_banner_configured is None:
            items.append(DefaultAssessment(
                setting="deviceconfig.system.login-banner",
                domain="administrative_security",
                source="unknown_default",
                effective_value="unset (no banner)",
                is_insecure=True,
                risk_severity=Severity.LOW,
                rationale="PAN-OS ships with no pre-login warning banner unless explicitly configured.",
                check_id="DEF-PA-003",
                recommendation="Configure `deviceconfig system login-banner`.",
            ))

    elif "cisco" in v:
        if not norm.admin.ssh_version:
            items.append(DefaultAssessment(
                setting="ssh version",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="v1/v2 compatibility (legacy ASA default unless pinned to 2)",
                is_insecure=True,
                risk_severity=Severity.MEDIUM,
                rationale="`ssh version 2` was not explicitly configured; older ASA releases accept SSHv1 fallback unless pinned.",
                check_id="DEF-ASA-001",
                recommendation="Explicitly configure `ssh version 2`.",
            ))
        if norm.admin.idle_timeout_minutes is None:
            items.append(DefaultAssessment(
                setting="ssh timeout / console timeout",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="5 min (ASA SSH default)",
                is_insecure=False,
                risk_severity=Severity.INFORMATIONAL,
                rationale="Cisco ASA defaults SSH idle timeout to 5 minutes when omitted; confirm console/http timeouts separately.",
                check_id="DEF-ASA-002",
                recommendation="Explicitly configure `ssh timeout 10`, `console timeout 10`, and `http server idle-timeout 10`.",
            ))

    elif "juniper" in v:
        if norm.admin.idle_timeout_minutes is None:
            items.append(DefaultAssessment(
                setting="system.login.idle-timeout",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="none (Junos factory default — sessions stay open indefinitely)",
                is_insecure=True,
                risk_severity=Severity.MEDIUM,
                rationale="Junos does not enforce a CLI idle timeout unless explicitly configured under `system login` or class.",
                check_id="DEF-SRX-001",
                recommendation="Set `idle-timeout 10` under `system login class`.",
            ))

    elif "check point" in v:
        if _has_any_mfa_enabled(norm) is None:
            items.append(DefaultAssessment(
                setting="gaia.admin.mfa",
                domain="administrative_security",
                source="unknown_default",
                effective_value="unverified (requires SmartConsole/Gaia RADIUS/SAML evidence)",
                is_insecure=False,
                risk_severity=Severity.INFORMATIONAL,
                rationale="Check Point management MFA is frequently enforced externally via RADIUS/SAML/SmartConsole and may be absent from JSON exports.",
                check_id="DEF-CP-001",
                recommendation="Verify SmartConsole and Gaia admin MFA enforcement manually.",
            ))

    elif "sophos" in v:
        if norm.admin.idle_timeout_minutes is None:
            items.append(DefaultAssessment(
                setting="admin.session_timeout",
                domain="administrative_security",
                source="unknown_default",
                effective_value="unverified in XML excerpt",
                is_insecure=False,
                risk_severity=Severity.INFORMATIONAL,
                rationale="Session timeout setting was omitted from the Sophos export; verify under Administration > Admin settings.",
                check_id="DEF-SOPH-001",
                recommendation="Set admin session timeout <= 15 minutes.",
            ))

    elif "mikrotik" in v:
        if norm.admin.insecure_services_enabled:
            items.append(DefaultAssessment(
                setting="ip.service.defaults",
                domain="administrative_security",
                source="explicit_config",
                effective_value=f"insecure services active: {', '.join(norm.admin.insecure_services_enabled)}",
                is_insecure=True,
                risk_severity=Severity.HIGH,
                rationale="RouterOS ships with telnet/ftp/www/api/winbox enabled by default unless explicitly disabled.",
                check_id="DEF-MTK-001",
                recommendation="Disable unused `/ip service` entries and restrict `ssh`/`winbox` with `address=` allowlists.",
            ))
        if norm.admin.mfa_global_enabled is None and _has_any_mfa_enabled(norm) is None:
            items.append(DefaultAssessment(
                setting="user.aaa.mfa",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="disabled (RouterOS has no native local MFA)",
                is_insecure=True,
                risk_severity=Severity.MEDIUM,
                rationale="MikroTik RouterOS defaults to local password auth without native MFA; require RADIUS MFA or bastion isolation.",
                check_id="DEF-MTK-002",
                recommendation="Restrict management to an MFA-protected jump host or RADIUS OTP gateway.",
            ))

    elif "pfsense" in v or "opnsense" in v:
        if norm.admin.password_complexity is None:
            items.append(DefaultAssessment(
                setting="system.webgui.password_policy",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="minimal enforcement (BSD firewall factory default)",
                is_insecure=True,
                risk_severity=Severity.LOW,
                rationale="pfSense/OPNsense default configurations do not enforce strong enterprise password complexity without explicit plugin/policy settings.",
                check_id="DEF-BSD-001",
                recommendation="Enforce 14+ char passwords and integrate LDAP/RADIUS with MFA.",
            ))

    elif "f5" in v:
        if norm.admin.idle_timeout_minutes is None:
            items.append(DefaultAssessment(
                setting="sys.httpd.auth-pam-idle-timeout",
                domain="administrative_security",
                source="implicit_vendor_default",
                effective_value="1200 s / 20 min (BIG-IP factory default)",
                is_insecure=True,
                risk_severity=Severity.LOW,
                rationale="BIG-IP defaults Configuration Utility idle timeout to 1200 seconds (20 minutes), exceeding 10-15 min baselines.",
                check_id="DEF-F5-001",
                recommendation="Set `tmsh modify sys httpd auth-pam-idle-timeout 600`.",
            ))

    # Persist structured default intelligence inside vendor_extensions for M58 ControlResult evidence
    serialized = [it.to_dict() for it in items]
    norm.vendor_extensions["default_config_intelligence"] = serialized

    # Emit traceable findings for insecure implicit defaults (skip explicit_config already checked elsewhere)
    findings: list[Finding] = []
    for it in items:
        if it.is_insecure and it.source == "implicit_vendor_default":
            findings.append(Finding(
                check_id=it.check_id,
                module_id="M56",
                title=f"Insecure implicit vendor default: {it.setting}",
                asset_id=norm.asset.asset_id,
                asset_hostname=norm.asset.hostname,
                asset_vendor=norm.asset.vendor,
                asset_model=norm.asset.model or norm.asset.platform,
                asset_ip=norm.asset.management_ip,
                target=it.setting,
                severity=it.risk_severity,
                risk_domain=RiskDomain.CONFIGURATION,
                cwe="CWE-1188",
                observation=f"Setting `{it.setting}` is omitted; inferred factory default is `{it.effective_value}`.",
                technical_evidence=f"source={it.source}; setting={it.setting}; inferred_default={it.effective_value}",
                security_impact=it.rationale,
                business_impact="Reliance on permissive vendor defaults leaves management or HA planes exposed without operator awareness.",
                recommendation=it.recommendation,
                remediation_priority="P2 - Scheduled" if it.risk_severity in (Severity.MEDIUM, Severity.HIGH) else "P3 - Hardening",
                metadata={"default_source": it.source, "domain": it.domain},
            ))
    return serialized, findings
