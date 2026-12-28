"""Tests for offline Windows AD / GPO baseline auditor (TIRtcp)."""

from __future__ import annotations

from pathlib import Path

from analyzer.modules.host_offline.gpo_ad_audit import audit_ad_gpo_baseline, parse_secedit_inf


def test_parse_secedit_inf_and_flag_all_policy_gaps(tmp_path: Path) -> None:
    inf = tmp_path / "secpol.inf"
    inf.write_text(
        """[System Access]
MinimumPasswordLength = 8
LockoutBadCount = 0
ResetLockoutCount = 10

[Registry Values]
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,2
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0\\RestrictSendingNTLMTraffic=4,0
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\UseMachineId=4,1
MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RequireSecuritySignature=4,0
MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\DontDisplayLastUserName=4,0
MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\UndockWithoutLogon=4,1
MACHINE\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast=4,1

[Privilege Rights]
SeNetworkLogonRight = *S-1-1-0
SeChangeNotifyPrivilege = Everyone
SeCreateGlobalPrivilege = Local Service
SeAuditPrivilege = Local Service
SeAssignPrimaryTokenPrivilege = Local Service
SeTimeZonePrivilege = Local Service
""",
        encoding="utf-8",
    )
    parsed = parse_secedit_inf(inf)
    parsed["restrict_remote_sam"] = "O:BAG:BAD:(A;;RC;;;WD)"
    parsed["allow_server_operators_tasks"] = True
    parsed["firewall_inbound_default"] = {"Domain": "Allow"}
    parsed["hyperv_domain_joined"] = False
    parsed["generic_accounts"] = ["reception", "scan"]
    parsed["scan_account_is_dc_admin"] = True

    ids = {f["id"] for f in audit_ad_gpo_baseline(parsed)}
    expected = {
        "GPO-PW-001", "GPO-PW-002", "GPO-PW-003",
        "GPO-AUTH-001", "GPO-AUTH-002", "GPO-AUTH-003",
        "GPO-SMB-001", "GPO-LOGON-001", "GPO-DEV-001", "GPO-NET-001",
        "GPO-SAMR-001", "GPO-DC-001", "GPO-FW-001",
        "GPO-URA-001", "GPO-URA-002", "GPO-URA-003", "GPO-URA-004", "GPO-URA-005", "GPO-URA-006",
        "AD-HYPV-001", "AD-USER-001", "AD-PRIV-001",
    }
    assert expected.issubset(ids)
