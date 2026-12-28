"""Offline Windows Active Directory / Group Policy (secedit INF / JSON) baseline auditor."""

from __future__ import annotations

import configparser
from pathlib import Path
from typing import Any


def parse_secedit_inf(path: Path) -> dict[str, dict[str, str]]:
    """Parse a UTF-16/UTF-8 Windows secedit export (.inf) into lower-cased section/key maps."""
    raw_bytes = path.read_bytes()
    text = raw_bytes.decode("utf-16", errors="ignore") if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")) else raw_bytes.decode("utf-8", errors="ignore")
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # type: ignore[assignment]
    cp.read_string(text)
    out: dict[str, dict[str, str]] = {}
    for sec in cp.sections():
        out[sec.lower()] = {k.strip().lower(): v.strip() for k, v in cp.items(sec)}
    return out


def audit_ad_gpo_baseline(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Evaluate 14 Windows Server / AD GPO hardening checks from a normalized policy dict or secedit sections.
    Pure offline posture check — performs zero active network probing.
    """
    findings: list[dict[str, Any]] = []

    def _add(rule_id: str, title: str, severity: str, evidence: str, remediation: str, cwe: str = "CWE-16") -> None:
        findings.append({
            "id": rule_id,
            "title": title,
            "severity": severity,
            "status": "FAIL",
            "evidence": evidence,
            "remediation": remediation,
            "cwe": cwe,
        })

    sys_acc = policy.get("system access") or policy.get("account_policy") or {}
    priv = policy.get("privilege rights") or policy.get("user_rights") or {}
    reg = policy.get("registry values") or policy.get("security_options") or {}

    def _int_val(val: Any) -> int | None:
        if val is None:
            return None
        s = str(val).split(",")[-1].strip().strip('"')
        try:
            return int(s)
        except ValueError:
            return None

    # 1. Password Policy
    min_pw = _int_val(sys_acc.get("minimumpasswordlength", policy.get("min_password_length")))
    if min_pw is not None and min_pw < 12:
        _add("GPO-PW-001", f"Weak Minimum Password Length ({min_pw} < 12)", "High", f"MinimumPasswordLength={min_pw}", "Set Minimum password length >= 12-14 characters via GPO.", "CWE-521")

    lock_thr = _int_val(sys_acc.get("lockoutbadcount", policy.get("lockout_threshold")))
    if lock_thr is not None and (lock_thr == 0 or lock_thr > 5):
        _add("GPO-PW-002", f"Weak Account Lockout Threshold ({lock_thr})", "Low", f"LockoutBadCount={lock_thr}", "Set Account lockout threshold between 3 and 5 failed attempts.", "CWE-307")

    reset_cnt = _int_val(sys_acc.get("resetlockoutcount", policy.get("reset_lockout_minutes")))
    if reset_cnt is not None and reset_cnt < 15:
        _add("GPO-PW-003", f"Short Account Lockout Counter Reset Interval ({reset_cnt}m < 15m)", "Low", f"ResetLockoutCount={reset_cnt}", "Set Reset account lockout counter after >= 15-30 minutes.", "CWE-307")

    # 2. Security Options / NTLM / SMB Signing / LLMNR / Firewall
    def _reg_int(key_substr: str, fallback_key: str) -> int | None:
        if fallback_key in policy:
            return _int_val(policy[fallback_key])
        for k, v in reg.items():
            if key_substr.lower() in k.lower():
                return _int_val(v)
        return None

    lm_lvl = _reg_int("lmcompatibilitylevel", "lm_compatibility_level")
    if lm_lvl is not None and lm_lvl < 5:
        _add("GPO-AUTH-001", f"Insecure LAN Manager Authentication Level (LmCompatibilityLevel={lm_lvl})", "High", f"LmCompatibilityLevel={lm_lvl}", "Set 'Send NTLMv2 response only. Refuse LM & NTLM' (5).", "CWE-327")

    out_ntlm = _reg_int("restrictsendingntlmtraffic", "restrict_outgoing_ntlm")
    if out_ntlm is not None and out_ntlm != 2:
        _add("GPO-AUTH-002", "Unrestricted Outgoing NTLM Traffic", "High", f"RestrictSendingNTLMTraffic={out_ntlm}", "Set outgoing NTLM traffic to Deny all (2) after Auditing (1).", "CWE-287")

    use_mach = _reg_int("usemachineid", "allow_local_system_computer_identity_ntlm")
    if use_mach == 1:
        _add("GPO-AUTH-003", "Local System Allowed to Use Computer Identity for NTLM", "Medium", "UseMachineId=1", "Disable Local System NTLM computer identity fallback where not needed.", "CWE-287")

    smb_sig = _reg_int("requiresecuritysignature", "smb_signing_required")
    if smb_sig is not None and smb_sig != 1:
        _add("GPO-SMB-001", "SMB Signing Not Enforced on Server", "High", f"RequireSecuritySignature={smb_sig}", "Enable 'Microsoft network server: Digitally sign communications (always)' (1).", "CWE-345")

    hide_user = _reg_int("dontdisplaylastusername", "dont_display_last_user")
    if hide_user == 0:
        _add("GPO-LOGON-001", "Last Signed-In Username Displayed on Logon Screen", "Medium", "DontDisplayLastUserName=0", "Enable 'Interactive logon: Don't display last signed-in'.", "CWE-200")

    undock = _reg_int("undockwithoutlogon", "undock_without_logon")
    if undock == 1:
        _add("GPO-DEV-001", "Allow Undock Without Having to Log On Enabled", "Low", "UndockWithoutLogon=1", "Set 'Devices: Allow undock without having to log on' to Disabled (0).")

    llmnr = _reg_int("enablemulticast", "llmnr_enabled")
    if llmnr is not None and llmnr != 0:
        _add("GPO-NET-001", "LLMNR Multicast Name Resolution Not Disabled", "High", f"EnableMulticast={llmnr}", "Set 'Turn off Multicast Name Resolution' = Enabled (EnableMulticast=0).", "CWE-290")

    restrict_sam = policy.get("restrict_remote_sam")
    if isinstance(restrict_sam, str) and ("wd" in restrict_sam.lower() or "au" in restrict_sam.lower() or "everyone" in restrict_sam.lower()):
        _add("GPO-SAMR-001", "Overly Permissive Remote SAM Access (User Enumeration Risk)", "High", f"RestrictRemoteSAM={restrict_sam}", "Restrict remote SAM calls to Administrators only (O:BAG:BAD:(A;;RC;;;BA)).", "CWE-200")

    if policy.get("allow_server_operators_tasks") is True:
        _add("GPO-DC-001", "Server Operators Allowed to Schedule Tasks on DC", "High", "AllowServerOperatorsScheduleTasks=Enabled", "Disable 'Domain controller: Allow server operators to schedule tasks'.", "CWE-269")

    fw_defaults = policy.get("firewall_inbound_default") or {}
    if isinstance(fw_defaults, dict):
        open_profiles = [k for k, v in fw_defaults.items() if str(v).lower() not in {"block", "deny", "blockinbound"}]
        if open_profiles:
            _add("GPO-FW-001", f"Windows Firewall Inbound Default Not Block ({', '.join(sorted(open_profiles))})", "High", f"profiles={fw_defaults}", "Configure Domain, Private, and Public inbound default action to Block.", "CWE-16")

    # 3. User Rights Assignment
    def _has_principal(right_key: str, targets: tuple[str, ...]) -> bool:
        val = str(priv.get(right_key.lower(), priv.get(right_key, ""))).lower()
        return any(t in val for t in targets)

    if _has_principal("senetworklogonright", ("everyone", "*s-1-1-0")):
        _add("GPO-URA-001", "'Access this computer from the network' Includes Everyone", "High", "SeNetworkLogonRight contains Everyone", "Restrict to Administrators and Authenticated Users.")
    if _has_principal("sechangenotifyprivilege", ("everyone", "*s-1-1-0")):
        _add("GPO-URA-002", "'Bypass traverse checking' Includes Everyone", "Medium", "SeChangeNotifyPrivilege contains Everyone", "Remove Everyone per hardened baseline.")
    for rk, rid, label in (
        ("secreateglobalprivilege", "GPO-URA-003", "Create global objects"),
        ("seauditprivilege", "GPO-URA-004", "Generate security audits"),
        ("seassignprimarytokenprivilege", "GPO-URA-005", "Replace a process level token"),
        ("setimezoneprivilege", "GPO-URA-006", "Change the time zone"),
    ):
        if _has_principal(rk, ("local service", "*s-1-5-19")):
            _add(rid, f"Excessive '{label}' Right Assigned to Local Service", "Low" if rid == "GPO-URA-006" else "Medium", f"{rk} contains Local Service", f"Restrict '{label}' to Administrators/SYSTEM as required.")

    # 4. Offline AD / Hyper-V posture indicators
    if policy.get("hyperv_domain_joined") is False:
        _add("AD-HYPV-001", "Hyper-V Host Not Domain-Joined (Isolated Credentials)", "Medium", "Workgroup mode detected", "Join Hyper-V hosts to a Tier-0 OU or enforce Windows LAPS + centralized logging.")
    generic_accts = policy.get("generic_accounts") or []
    if generic_accts:
        _add("AD-USER-001", f"Generic/Shared Domain Accounts Detected ({len(generic_accts)})", "High", f"Accounts: {', '.join(str(a) for a in generic_accts[:10])}", "Rename/disable shared accounts and enforce RestrictRemoteSAM.", "CWE-287")
    if policy.get("scan_account_is_dc_admin") is True:
        _add("AD-PRIV-001", "Assessment/Scan Account Holds Elevated DC Privileges", "High", "CrackMapExec/AD marker: Pwn3d! on DC", "Remove unnecessary Domain Admin rights from the assessment account immediately.", "CWE-269")

    return findings
