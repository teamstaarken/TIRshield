"""Canonical AD & GPO posture rules emitting TIRinfra FindingRecord objects."""

from __future__ import annotations

from typing import Any

from tirinfra.core.enums import ConfidenceTier, DeviceCategory, Severity
from tirinfra.core.models import ComplianceMapping, EvidenceItem, FindingRecord
from tirinfra.core.security import sha256_text


def _make_ad_finding(
    engagement_id: str,
    rule_id: str,
    title: str,
    severity: Severity,
    *,
    asset_ip: str = "AD-DOMAIN",
    description: str = "",
    evidence_summary: str = "",
    evidence_content: str = "",
    remediation: str = "",
    cwe: str = "CWE-16",
    mitre: list[str] | None = None,
    iso: list[str] | None = None,
    cis: list[str] | None = None,
) -> FindingRecord:
    fp = sha256_text(f"{engagement_id}|ad|{rule_id}|{asset_ip}|{title}")[:16]
    finding_id = f"AD-{fp[:10].upper()}"
    return FindingRecord(
        finding_id=finding_id,
        fingerprint=fp,
        engagement_id=engagement_id,
        asset_id=f"AD-{asset_ip.replace('.', '-')}",
        ip=asset_ip,
        device_category=DeviceCategory.SERVER,
        rule_id=rule_id,
        title=title,
        category="active_directory",
        severity=severity,
        confidence_tier=ConfidenceTier.CONFIGURATION_WEAKNESS,
        description=description or title,
        remediation=remediation,
        compliance=ComplianceMapping(
            cwe=[cwe],
            mitre_attack=mitre or [],
            iso_27001=iso or ["A.8.5"],
            cis=cis or [],
        ),
        evidence=[
            EvidenceItem(
                evidence_id=f"EV-{fp[:8]}",
                finding_id=finding_id,
                evidence_type="config_line",
                summary=evidence_summary or rule_id,
                content=evidence_content[:1200],
            )
        ],
    )


def audit_ad_posture(
    engagement_id: str,
    *,
    gpo_policy: dict[str, Any] | None = None,
    netexec_data: dict[str, Any] | None = None,
    responder_data: dict[str, Any] | None = None,
    bloodhound_data: dict[str, Any] | None = None,
    ldap_data: dict[str, Any] | None = None,
) -> list[FindingRecord]:
    """Evaluate all offline GPO, NetExec, Responder, BloodHound, and optional LDAP findings."""
    findings: list[FindingRecord] = []

    def _int_val(val: Any) -> int | None:
        if val is None:
            return None
        s = str(val).split(",")[-1].strip().strip('"')
        try:
            return int(s)
        except ValueError:
            return None

    if gpo_policy:
        sys_acc = gpo_policy.get("system access") or gpo_policy.get("account_policy") or {}
        priv = gpo_policy.get("privilege rights") or gpo_policy.get("user_rights") or {}
        reg = gpo_policy.get("registry values") or gpo_policy.get("security_options") or {}

        def _reg_int(sub: str, fb: str) -> int | None:
            if fb in gpo_policy:
                return _int_val(gpo_policy[fb])
            for k, v in reg.items():
                if sub in k.lower():
                    return _int_val(v)
            return None

        min_pw = _int_val(sys_acc.get("minimumpasswordlength", gpo_policy.get("min_password_length")))
        if min_pw is not None and min_pw < 12:
            findings.append(_make_ad_finding(engagement_id, "GPO-PW-001", f"Weak Minimum Password Length ({min_pw} < 12)", Severity.HIGH, evidence_content=f"MinimumPasswordLength={min_pw}", remediation="Set Minimum password length >= 12-14 characters via GPO.", cwe="CWE-521", cis=["CIS-1.1.4"]))

        lock_thr = _int_val(sys_acc.get("lockoutbadcount", gpo_policy.get("lockout_threshold")))
        if lock_thr is not None and (lock_thr == 0 or lock_thr > 5):
            findings.append(_make_ad_finding(engagement_id, "GPO-PW-002", f"Weak Account Lockout Threshold ({lock_thr})", Severity.LOW, evidence_content=f"LockoutBadCount={lock_thr}", remediation="Set Account lockout threshold between 3 and 5 attempts.", cwe="CWE-307", cis=["CIS-1.2.2"]))

        reset_cnt = _int_val(sys_acc.get("resetlockoutcount", gpo_policy.get("reset_lockout_minutes")))
        if reset_cnt is not None and reset_cnt < 15:
            findings.append(_make_ad_finding(engagement_id, "GPO-PW-003", f"Short Account Lockout Reset Interval ({reset_cnt}m < 15m)", Severity.LOW, evidence_content=f"ResetLockoutCount={reset_cnt}", remediation="Set Reset account lockout counter after >= 15-30 minutes.", cwe="CWE-307", cis=["CIS-1.2.3"]))

        lm_lvl = _reg_int("lmcompatibilitylevel", "lm_compatibility_level")
        if lm_lvl is not None and lm_lvl < 5:
            findings.append(_make_ad_finding(engagement_id, "GPO-AUTH-001", f"Insecure LAN Manager Authentication Level ({lm_lvl})", Severity.HIGH, evidence_content=f"LmCompatibilityLevel={lm_lvl}", remediation="Set 'Send NTLMv2 response only. Refuse LM & NTLM' (5).", cwe="CWE-327", mitre=["T1557"]))

        out_ntlm = _reg_int("restrictsendingntlmtraffic", "restrict_outgoing_ntlm")
        if out_ntlm is not None and out_ntlm != 2:
            findings.append(_make_ad_finding(engagement_id, "GPO-AUTH-002", "Unrestricted Outgoing NTLM Traffic", Severity.HIGH, evidence_content=f"RestrictSendingNTLMTraffic={out_ntlm}", remediation="Audit (1) then Deny all (2) outgoing NTLM traffic.", cwe="CWE-287", mitre=["T1557"]))

        if _reg_int("usemachineid", "allow_local_system_computer_identity_ntlm") == 1:
            findings.append(_make_ad_finding(engagement_id, "GPO-AUTH-003", "Local System Allowed to Use Computer Identity for NTLM", Severity.MEDIUM, evidence_content="UseMachineId=1", remediation="Disable Local System computer-identity NTLM where unnecessary.", cwe="CWE-287"))

        smb_sig = _reg_int("requiresecuritysignature", "smb_signing_required")
        if smb_sig is not None and smb_sig != 1:
            findings.append(_make_ad_finding(engagement_id, "GPO-SMB-001", "SMB Signing Not Enforced via GPO", Severity.HIGH, evidence_content=f"RequireSecuritySignature={smb_sig}", remediation="Enable 'Microsoft network server: Digitally sign communications (always)'.", cwe="CWE-345", mitre=["T1557.001"]))

        if _reg_int("dontdisplaylastusername", "dont_display_last_user") == 0:
            findings.append(_make_ad_finding(engagement_id, "GPO-LOGON-001", "Last Signed-In Username Displayed on Logon Screen", Severity.MEDIUM, evidence_content="DontDisplayLastUserName=0", remediation="Enable 'Interactive logon: Don't display last signed-in'.", cwe="CWE-200"))

        if _reg_int("undockwithoutlogon", "undock_without_logon") == 1:
            findings.append(_make_ad_finding(engagement_id, "GPO-DEV-001", "Allow Undock Without Having to Log On Enabled", Severity.LOW, evidence_content="UndockWithoutLogon=1", remediation="Disable undocking without authentication via GPO."))

        llmnr = _reg_int("enablemulticast", "llmnr_enabled")
        if llmnr is not None and llmnr != 0:
            findings.append(_make_ad_finding(engagement_id, "GPO-NET-001", "LLMNR Multicast Name Resolution Not Disabled", Severity.HIGH, evidence_content=f"EnableMulticast={llmnr}", remediation="Disable LLMNR via GPO (EnableMulticast=0) and disable NBT-NS.", cwe="CWE-290", mitre=["T1557.001"]))

        rsam = str(gpo_policy.get("restrict_remote_sam") or "")
        if rsam and any(tok in rsam.lower() for tok in ("wd", "au", "everyone")):
            findings.append(_make_ad_finding(engagement_id, "GPO-SAMR-001", "Overly Permissive Remote SAM Access (SAMR Enum)", Severity.HIGH, evidence_content=f"RestrictRemoteSAM={rsam}", remediation="Restrict remote SAM access to Administrators only.", cwe="CWE-200", mitre=["T1087.002"]))

        if gpo_policy.get("allow_server_operators_tasks") is True:
            findings.append(_make_ad_finding(engagement_id, "GPO-DC-001", "Server Operators Allowed to Schedule Tasks on DC", Severity.HIGH, evidence_content="AllowServerOperatorsScheduleTasks=Enabled", remediation="Disable 'Domain controller: Allow server operators to schedule tasks'.", cwe="CWE-269"))

        fw_def = gpo_policy.get("firewall_inbound_default") or {}
        if isinstance(fw_def, dict):
            bad_p = [k for k, v in fw_def.items() if str(v).lower() not in {"block", "deny", "blockinbound"}]
            if bad_p:
                findings.append(_make_ad_finding(engagement_id, "GPO-FW-001", f"Windows Firewall Inbound Default Not Block ({', '.join(sorted(bad_p))})", Severity.HIGH, evidence_content=f"profiles={fw_def}", remediation="Set inbound default action to Block on Domain, Private, and Public profiles."))

        def _has_princ(rk: str, targets: tuple[str, ...]) -> bool:
            val = str(priv.get(rk.lower(), priv.get(rk, ""))).lower()
            return any(t in val for t in targets)

        if _has_princ("senetworklogonright", ("everyone", "*s-1-1-0")):
            findings.append(_make_ad_finding(engagement_id, "GPO-URA-001", "'Access this computer from network' Includes Everyone", Severity.HIGH, evidence_content="SeNetworkLogonRight contains Everyone", remediation="Restrict to Administrators and Authenticated Users."))
        if _has_princ("sechangenotifyprivilege", ("everyone", "*s-1-1-0")):
            findings.append(_make_ad_finding(engagement_id, "GPO-URA-002", "'Bypass traverse checking' Includes Everyone", Severity.MEDIUM, evidence_content="SeChangeNotifyPrivilege contains Everyone", remediation="Remove Everyone per CIS benchmark."))
        for rk, rid, label in (
            ("secreateglobalprivilege", "GPO-URA-003", "Create global objects"),
            ("seauditprivilege", "GPO-URA-004", "Generate security audits"),
            ("seassignprimarytokenprivilege", "GPO-URA-005", "Replace a process level token"),
            ("setimezoneprivilege", "GPO-URA-006", "Change the time zone"),
        ):
            if _has_princ(rk, ("local service", "*s-1-5-19")):
                findings.append(_make_ad_finding(engagement_id, rid, f"Excessive '{label}' Right Assigned to Local Service", Severity.LOW if rid == "GPO-URA-006" else Severity.MEDIUM, evidence_content=f"{rk} contains Local Service", remediation=f"Restrict '{label}' to Administrators/SYSTEM."))

    if netexec_data:
        if netexec_data.get("smb_signing_disabled_hosts"):
            for host in netexec_data["smb_signing_disabled_hosts"]:
                findings.append(_make_ad_finding(engagement_id, "AD-NXC-SMB", "SMB Signing Not Required (NetExec)", Severity.CRITICAL, asset_ip=host, evidence_content=f"source={netexec_data.get('source')} signing:False", remediation="Enforce mandatory SMB signing via GPO.", cwe="CWE-345", mitre=["T1557.001"]))
        if netexec_data.get("pwned_hosts"):
            for host in netexec_data["pwned_hosts"]:
                findings.append(_make_ad_finding(engagement_id, "AD-NXC-PRIV", "Assessment/Scan Account Holds Admin/DC Privileges (Pwn3d!)", Severity.HIGH, asset_ip=host, evidence_content=f"source={netexec_data.get('source')} marker=Pwn3d!", remediation="Remove excess Domain Admin / local admin privileges from scan accounts.", cwe="CWE-269"))
        if netexec_data.get("workgroup_hosts"):
            for host in netexec_data["workgroup_hosts"]:
                findings.append(_make_ad_finding(engagement_id, "AD-HYPV-001", "Host Not Domain-Joined / Workgroup Credential Isolation", Severity.MEDIUM, asset_ip=host, evidence_content=f"source={netexec_data.get('source')} workgroup/logon_failure", remediation="Join to Tier-0 OU or deploy Windows LAPS + centralized logging."))
        if netexec_data.get("generic_accounts"):
            findings.append(_make_ad_finding(engagement_id, "AD-USER-001", f"Generic/Shared Domain Accounts Observed ({len(netexec_data['generic_accounts'])})", Severity.HIGH, evidence_content=f"accounts={netexec_data['generic_accounts'][:12]}", remediation="Disable/rename generic accounts and restrict remote SAM enumeration.", cwe="CWE-287"))
        if netexec_data.get("badpwd_accounts"):
            findings.append(_make_ad_finding(engagement_id, "AD-USER-002", f"Accounts With Non-Zero badpwdcount ({len(netexec_data['badpwd_accounts'])})", Severity.MEDIUM, evidence_content=f"samples={netexec_data['badpwd_accounts'][:10]}", remediation="Investigate repeated failed logons and verify account lockout policy.", cwe="CWE-307"))

    if responder_data and responder_data.get("ntlm_events_count", 0) > 0:
        protos = ", ".join(responder_data.get("protocols_poisoned") or ["LLMNR/NBT-NS"])
        hosts = responder_data.get("affected_hosts") or ["AD-SEGMENT"]
        findings.append(_make_ad_finding(engagement_id, "AD-RESP-001", f"LLMNR/NBT-NS Poisoning — {responder_data['ntlm_events_count']} NTLM Capture Event(s)", Severity.HIGH, asset_ip=hosts[0], evidence_content=f"protocols={protos} affected_hosts={hosts[:10]} (raw hashes redacted)", remediation="Disable LLMNR and NetBIOS over TCP/IP, enforce SMB signing, and segment broadcast domains.", cwe="CWE-290", mitre=["T1557.001"]))

    if bloodhound_data:
        if bloodhound_data.get("kerberoastable"):
            findings.append(_make_ad_finding(engagement_id, "AD-BH-KERB", f"Kerberoastable Service Accounts ({len(bloodhound_data['kerberoastable'])})", Severity.HIGH, evidence_content=f"samples={bloodhound_data['kerberoastable'][:10]}", remediation="Migrate SPN accounts to gMSA or enforce 25+ char random passwords and AES-only Kerberos.", cwe="CWE-522", mitre=["T1558.003"]))
        if bloodhound_data.get("asrep_roastable"):
            findings.append(_make_ad_finding(engagement_id, "AD-BH-ASREP", f"AS-REP Roastable Accounts ({len(bloodhound_data['asrep_roastable'])})", Severity.HIGH, evidence_content=f"samples={bloodhound_data['asrep_roastable'][:10]}", remediation="Enable Kerberos pre-authentication on all user accounts.", cwe="CWE-287", mitre=["T1558.004"]))
        if bloodhound_data.get("unconstrained_delegation"):
            findings.append(_make_ad_finding(engagement_id, "AD-BH-DELEG", f"Unconstrained Kerberos Delegation Principals ({len(bloodhound_data['unconstrained_delegation'])})", Severity.CRITICAL, evidence_content=f"samples={bloodhound_data['unconstrained_delegation'][:10]}", remediation="Replace unconstrained delegation with constrained/RBCD delegation on non-DC hosts.", cwe="CWE-269", mitre=["T1187"]))

    if ldap_data and ldap_data.get("anonymous_bind_allowed") is True:
        findings.append(_make_ad_finding(engagement_id, "AD-LDAP-001", "Anonymous LDAP Bind Permitted", Severity.HIGH, asset_ip=str(ldap_data.get("host") or "LDAP"), evidence_content=f"port={ldap_data.get('port', 389)} anonymous_bind_allowed=True", remediation="Disable anonymous LDAP binds and enforce LDAP signing & channel binding.", cwe="CWE-306", mitre=["T1087.002"]))

    return findings
