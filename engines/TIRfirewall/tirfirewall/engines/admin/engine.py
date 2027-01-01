"""Administrative access security engine (Module M08)."""

from __future__ import annotations

from datetime import UTC

from tirfirewall.core.constants import ANY_TOKENS, RiskDomain, Severity, ZoneCategory
from tirfirewall.core.finding import Finding
from tirfirewall.core.models import NormalizedFirewallConfig
from tirfirewall.engines.rulebase.engine import _zone_categories


def _mk(
    norm: NormalizedFirewallConfig,
    check_id: str,
    title: str,
    severity: Severity,
    target: str,
    obs: str,
    ev: str,
    impact: str,
    biz: str,
    rec: str,
    cwe: str = "CWE-287",
    cis: list[str] | None = None,
    prio: str = "P1 - Immediate",
) -> Finding:
    return Finding(
        check_id=check_id,
        module_id="M08",
        title=title,
        asset_id=norm.asset.asset_id,
        asset_hostname=norm.asset.hostname,
        asset_vendor=norm.asset.vendor,
        asset_model=norm.asset.model or norm.asset.platform,
        asset_ip=norm.asset.management_ip,
        target=target,
        severity=severity,
        risk_domain=RiskDomain.CONFIGURATION,
        cwe=cwe,
        cis_references=cis or [],
        cert_in_references=["CERT-In Directions 2022 - Security Controls"],
        iso27001_references=["ISO 27001:2022 A.5.15", "ISO 27001:2022 A.8.5"],
        observation=obs,
        technical_evidence=ev,
        security_impact=impact,
        business_impact=biz,
        recommendation=rec,
        remediation_priority=prio,
    )


def analyze_admin_security(norm: NormalizedFirewallConfig) -> list[Finding]:
    """Evaluate management planes, admin accounts, MFA, RBAC, password/SSH/TLS/SNMP hardening."""
    findings: list[Finding] = []
    adm = norm.admin

    # ADM-001: Management services exposed on untrusted/WAN interfaces
    for iface in norm.interfaces:
        cats = _zone_categories([iface.zone or iface.name, iface.role or ""], norm)
        exposed_mgmt = sorted(set(a.lower() for a in iface.allowed_access) & {"https", "ssh", "http", "telnet", "snmp", "fgfm"})
        if ZoneCategory.UNTRUST in cats and exposed_mgmt:
            sev = Severity.CRITICAL if (set(exposed_mgmt) & {"http", "telnet", "snmp"}) or not iface.trusted_hosts else Severity.HIGH
            findings.append(_mk(
                norm, "ADM-001", f"Management Services Enabled on Untrusted Interface ({iface.name})", sev,
                f"mgmt_wan:{iface.name}",
                f"External interface '{iface.name}' allows administrative services: {', '.join(exposed_mgmt)}.",
                f"interface={iface.name}, zone={iface.zone}, allowaccess={exposed_mgmt}",
                "Firewall control plane is directly reachable from untrusted networks for brute-force or auth-bypass exploits.",
                "Complete takeover of perimeter security device.",
                "Disable management protocols on WAN interfaces; administer exclusively over dedicated OOB/VPN management plane.",
                cwe="CWE-284", cis=["CIS-FW-ADM-01"], prio="P0 - Emergency",
            ))

    # ADM-002: Insecure cleartext administrative protocols
    if adm.insecure_services_enabled:
        findings.append(_mk(
            norm, "ADM-002", "Insecure Administrative Protocols Enabled", Severity.HIGH,
            "insecure_admin_protocols",
            f"Cleartext or legacy management protocols enabled: {', '.join(adm.insecure_services_enabled)}.",
            f"insecure_services_enabled={adm.insecure_services_enabled}",
            "Administrative credentials and sessions can be sniffed or hijacked in transit.",
            "Compromise of firewall admin privileges.",
            "Disable HTTP, Telnet, FTP, and SNMPv1/v2c; enforce HTTPS (TLS 1.2+), SSHv2, and SNMPv3 authPriv.",
            cwe="CWE-319", cis=["CIS-FW-ADM-02"],
        ))

    # ADM-003: Weak HTTPS TLS version
    if adm.https_min_tls and adm.https_min_tls in ("1.0", "1.1"):
        findings.append(_mk(
            norm, "ADM-003", f"Deprecated TLS {adm.https_min_tls} Allowed on Management GUI", Severity.MEDIUM,
            "https_min_tls",
            f"Management HTTPS accepts deprecated TLS version {adm.https_min_tls}.",
            f"https_min_tls={adm.https_min_tls}",
            "Susceptible to downgrade and legacy TLS cryptographic weaknesses.",
            "Non-compliance with modern cryptographic standards (PCI DSS 4.0.1 / NIST).",
            "Configure minimum TLS version to TLS 1.2 (prefer TLS 1.3) and disable weak CBC/RSA ciphers.",
            cwe="CWE-326", prio="P2 - Scheduled",
        ))

    # ADM-004: Default privileged accounts
    defaults = [a.username for a in adm.accounts if a.is_default_account and a.enabled]
    if defaults:
        findings.append(_mk(
            norm, "ADM-004", f"Default Administrative Account(s) Active ({', '.join(defaults)})", Severity.MEDIUM,
            "default_admins",
            f"Default vendor account names are still enabled: {', '.join(defaults)}.",
            f"default_accounts={defaults}",
            "Known usernames lower the barrier for password spraying and targeted brute-force attacks.",
            "Hinders individual accountability in administrative audit logs.",
            "Create named individual admin accounts with RBAC and restrict/rename/disable default accounts (keep documented break-glass).",
            cwe="CWE-798", cis=["CIS-FW-ADM-03"], prio="P2 - Scheduled",
        ))

    # ADM-005: Missing MFA on super-admins
    no_mfa = [a.username for a in adm.accounts if a.enabled and a.is_super_admin and a.mfa_enabled is False]
    if no_mfa:
        findings.append(_mk(
            norm, "ADM-005", "MFA Not Enabled for Privileged Admin Account(s)", Severity.HIGH,
            "missing_mfa",
            f"Super-admin accounts lack MFA: {', '.join(no_mfa)}.",
            f"accounts_without_mfa={no_mfa}",
            "A single phished or cracked password yields full firewall control.",
            "Critical risk of unauthorized policy tampering or ransomware staging.",
            "Enforce phishing-resistant or TOTP/hardware MFA for all administrative logins.",
            cwe="CWE-308", cis=["CIS-FW-ADM-04"],
        ))
    elif adm.mfa_global_enabled is False:
        findings.append(_mk(
            norm, "ADM-005", "Global Administrative MFA Disabled", Severity.HIGH,
            "global_mfa_disabled",
            "Global MFA/OTP enforcement for administrators is disabled.",
            "mfa_global_enabled=False",
            "Single-factor authentication exposes management plane to credential compromise.",
            "Elevated takeover risk.",
            "Enable MFA globally across admin access methods.",
            cwe="CWE-308",
        ))

    # ADM-006: Unrestricted trusted hosts on admin accounts
    unrestricted_admins = [
        a.username for a in adm.accounts
        if a.enabled and (not a.trusted_hosts or any(h.lower() in ANY_TOKENS for h in a.trusted_hosts))
    ]
    if unrestricted_admins and adm.accounts:
        findings.append(_mk(
            norm, "ADM-006", "Admin Accounts Missing Trusted-Host IP Restrictions", Severity.HIGH,
            "admin_trusthosts",
            f"Admin account(s) lack restrictive trusted-host allowlists: {', '.join(unrestricted_admins[:10])}.",
            f"unrestricted_accounts={unrestricted_admins[:10]}",
            "Any host with network reachability to the management plane can attempt admin login.",
            "Increases blast radius of internal compromise.",
            "Restrict every admin account to specific bastion/management jump-host IPs or /32 ranges.",
            cwe="CWE-284", cis=["CIS-FW-ADM-05"],
        ))

    # ADM-007: Local-only authentication (no central LDAP/RADIUS/TACACS/SAML)
    if adm.central_auth_configured is False and adm.accounts:
        findings.append(_mk(
            norm, "ADM-007", "No Centralized Authentication (LDAP/RADIUS/TACACS+/SAML)", Severity.MEDIUM,
            "central_auth",
            "Only local admin accounts were detected; centralized AAA/SSO is not configured.",
            "central_auth_configured=False",
            "Local accounts resist centralized offboarding, MFA policy enforcement, and password rotation.",
            "Ex-employee accounts often remain active after departure.",
            "Integrate firewall management with centralized IdP/TACACS+/RADIUS/SAML with local break-glass fallback.",
            cwe="CWE-287", prio="P2 - Scheduled",
        ))

    # ADM-008: Idle session timeout missing or excessive (> 15 min)
    if adm.idle_timeout_minutes is not None and adm.idle_timeout_minutes > 15:
        findings.append(_mk(
            norm, "ADM-008", f"Excessive Admin Idle Session Timeout ({adm.idle_timeout_minutes} min)", Severity.LOW,
            "idle_timeout",
            f"Admin session idle timeout is {adm.idle_timeout_minutes} minutes (recommended <= 10-15 min).",
            f"idle_timeout_minutes={adm.idle_timeout_minutes}",
            "Unattended logged-in sessions can be hijacked by unauthorized personnel.",
            "Risk of unintended or malicious firewall changes.",
            "Set administrative idle timeout to 5–10 minutes (maximum 15 minutes).",
            cwe="CWE-613", cis=["CIS-FW-ADM-06"], prio="P3 - Backlog",
        ))

    # ADM-009: Account lockout / brute-force protection
    if adm.lockout_enabled is False:
        findings.append(_mk(
            norm, "ADM-009", "Admin Brute-Force Account Lockout Disabled", Severity.MEDIUM,
            "lockout_disabled",
            "Failed-login lockout threshold is disabled or zero.",
            f"lockout_enabled=False, threshold={adm.lockout_threshold}",
            "Allows high-rate online password guessing against admin accounts.",
            "Increases probability of weak credential compromise.",
            "Enable lockout (e.g., 3–5 attempts, 15–30 min lockout window) with alerting.",
            cwe="CWE-307", prio="P2 - Scheduled",
        ))

    # ADM-010: Password policy weakness
    if adm.password_policy_enabled is False or (adm.password_min_length is not None and adm.password_min_length < 12):
        findings.append(_mk(
            norm, "ADM-010", "Weak or Disabled Administrative Password Policy", Severity.MEDIUM,
            "password_policy",
            f"Password policy enabled={adm.password_policy_enabled}, minimum_length={adm.password_min_length}.",
            f"password_policy_enabled={adm.password_policy_enabled}, min_length={adm.password_min_length}",
            "Short or non-complex local passwords are vulnerable to guessing and offline cracking.",
            "Raises risk of compromised local/break-glass credentials.",
            "Enable password policy requiring >= 14 characters, complexity, and rotation/reuse prevention.",
            cwe="CWE-521", prio="P2 - Scheduled",
        ))

    # ADM-011: Pre-redaction secret metadata (weak hash schemes / plaintext / default SNMP communities)
    weak_secrets = [ind for ind in adm.secret_indicators if ind.is_weak_scheme]
    if weak_secrets:
        summary = ", ".join(f"{w.field_name}({w.hash_scheme}/{w.entropy_class})" for w in weak_secrets[:6])
        findings.append(_mk(
            norm, "ADM-011", "Weak Credential, Hash Scheme, or Secret Entropy Detected", Severity.HIGH,
            "weak_secret_indicators",
            f"{len(weak_secrets)} credential/secret field(s) exhibited weak hashing, reversible encoding, or low entropy (secrets redacted).",
            f"Indicators (no secret values stored): {summary}",
            "Weak hashes (MD5/type-7/plaintext) or predictable strings can be recovered quickly offline.",
            "Full credential exposure from configuration backup disclosure.",
            "Rotate affected credentials immediately using >= 20-char random secrets and modern hashing (PBKDF2/SHA-512/Argon2).",
            cwe="CWE-328",
        ))

    # ADM-012: SNMPv1/v2c
    if any(v in ("v1", "v2c", "v3-noauth", "v3-authnopriv") for v in adm.snmp_versions):
        findings.append(_mk(
            norm, "ADM-012", "Insecure SNMP Version Configured", Severity.MEDIUM,
            "snmp_insecure",
            f"Insecure SNMP mode(s) detected: {', '.join(adm.snmp_versions)}.",
            f"snmp_versions={adm.snmp_versions}",
            "SNMPv1/v2c transmit community strings in cleartext and allow topology/config enumeration.",
            "Reconnaissance aid for lateral movement and exploitation.",
            "Migrate to SNMPv3 with authPriv (SHA-256 + AES-128+) and restrict polling to NMS IP only.",
            cwe="CWE-319", prio="P2 - Scheduled",
        ))

    # ADM-013: SSHv1
    if adm.ssh_version and adm.ssh_version.startswith("1"):
        findings.append(_mk(
            norm, "ADM-013", "Deprecated SSHv1 Enabled", Severity.HIGH,
            "ssh_v1",
            f"SSH protocol version '{adm.ssh_version}' is configured.",
            f"ssh_version={adm.ssh_version}",
            "SSHv1 contains known cryptographic design flaws enabling MitM attacks.",
            "Compromise of CLI management sessions.",
            "Enforce SSHv2 exclusively with modern KEX/ciphers/MACs.",
            cwe="CWE-327",
        ))

    # ADM-014: Login banner missing
    if adm.login_banner_configured is False:
        findings.append(_mk(
            norm, "ADM-014", "Pre-Login Legal Warning Banner Not Configured", Severity.INFORMATIONAL,
            "login_banner",
            "No pre-login authorized-access warning banner is configured.",
            "login_banner_configured=False",
            "Minor governance/legal notice gap for unauthorized-access deterrence.",
            "Weakened legal standing in incident prosecution.",
            "Configure an authorized-use-only pre-login banner without leaking device/version details.",
            cwe="CWE-200", prio="P4 - Informational",
        ))

    # ADM-015: Excessively broad super-admin count (RBAC hygiene)
    super_admins = [a.username for a in adm.accounts if a.enabled and a.is_super_admin]
    if len(super_admins) > 3:
        findings.append(_mk(
            norm, "ADM-015", f"Excessive Super-Admin Accounts ({len(super_admins)})", Severity.LOW,
            "super_admin_sprawl",
            f"{len(super_admins)} enabled accounts hold full super-admin privileges.",
            f"super_admins={super_admins}",
            "Over-privileged accounts increase the blast radius of credential theft or operator error.",
            "Weakens least-privilege separation of duties.",
            "Implement scoped RBAC profiles (read-only auditor, SOC operator, network admin) and limit super-admins.",
            cwe="CWE-250", prio="P3 - Backlog",
        ))

    # --- Gap 8 Identity & Access Correlation (M27) ---
    shared = [a.username for a in adm.accounts if a.enabled and a.is_shared_account]
    if shared:
        findings.append(_mk(
            norm, "ADM-016", f"Shared Administrator Account(s) Detected ({', '.join(shared)})", Severity.MEDIUM,
            "shared_admins",
            f"Shared/generic admin account(s) identified: {', '.join(shared)}.",
            f"shared_accounts={shared}",
            "Breaks non-repudiation in audit logs and hinders credential revocation on staff exit.",
            "Weakens accountability and compliance.",
            "Assign individual named admin accounts mapped to centralized IdP/PAM.",
            cwe="CWE-798", prio="P2 - Scheduled",
        ))

    # IMPORTANT Gap 8 rule: NEVER claim an account is inactive when last_login_available is False!
    from datetime import datetime
    stale: list[str] = []
    for a in adm.accounts:
        if a.enabled and a.last_login_available and a.last_login is not None:
            ll = a.last_login if a.last_login.tzinfo else a.last_login.replace(tzinfo=UTC)
            if (datetime.now(UTC) - ll).days >= 90:
                stale.append(a.username)
    if stale:
        findings.append(_mk(
            norm, "ADM-017", "Inactive Privileged Account(s) (>90 Days)", Severity.MEDIUM,
            "inactive_admins",
            f"Account(s) with verified last-login telemetry show >=90 days inactivity: {', '.join(stale)}.",
            f"inactive_accounts={stale}",
            "Dormant privileged accounts remain attractive takeover targets.",
            "Unmonitored backdoor persistence risk.",
            "Disable or recertify inactive accounts immediately.",
            cwe="CWE-284", prio="P2 - Scheduled",
        ))

    # API admin unrestricted IPs
    unrestricted_api = [a.username for a in adm.accounts if a.api_key_present and not a.api_key_restricted_ips]
    if unrestricted_api:
        findings.append(_mk(
            norm, "ADM-018", "API Administrator Key Without IP Allowlist", Severity.HIGH,
            "api_admin_unrestricted",
            f"API-enabled admin account(s) lack trusted IP restrictions: {', '.join(unrestricted_api)}.",
            f"unrestricted_api_accounts={unrestricted_api}",
            "Leaked API keys can be replayed from any reachable IP address.",
            "Automated full-device takeover risk.",
            "Scope API keys strictly to automation host /32 IPs, least-privilege profiles, and rotate regularly.",
            cwe="CWE-284",
        ))

    # Management exposed via VPN zone without MFA
    vpn_mgmt = [
        i.name for i in norm.interfaces
        if ZoneCategory.VPN in _zone_categories([i.zone or i.name], norm)
        and (set(x.lower() for x in i.allowed_access) & {"https", "ssh", "http", "telnet"})
    ]
    if vpn_mgmt and adm.mfa_global_enabled is not True:
        findings.append(_mk(
            norm, "ADM-019", "Management Access Allowed via VPN Without Confirmed Global MFA", Severity.MEDIUM,
            "mgmt_via_vpn",
            f"Interfaces in VPN zone ({', '.join(vpn_mgmt)}) allow admin protocols while global MFA is not confirmed.",
            f"vpn_mgmt_interfaces={vpn_mgmt}, mfa_global_enabled={adm.mfa_global_enabled}",
            "Compromised VPN credentials could pivot straight to firewall management.",
            "Elevated lateral takeover risk.",
            "Enforce MFA on both VPN and admin plane, restricting management to PAM/bastion IPs.",
            cwe="CWE-308", prio="P2 - Scheduled",
        ))

    return findings
