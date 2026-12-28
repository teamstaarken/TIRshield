"""Tests for TIRinfra's AD/GPO auditing subpackage (TIRad) and CLI command."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from tirinfra.ad import (
    audit_ad_posture,
    check_ldap_anonymous_bind,
    parse_bloodhound_json,
    parse_gpo_file,
    parse_gpresult_xml,
    parse_netexec_log,
    parse_responder_log,
    parse_secedit_inf,
)
from tirinfra.cli import app


def test_parse_secedit_inf_utf16_and_audit(tmp_path: Path) -> None:
    inf_path = tmp_path / "secpol.inf"
    content = (
        "[System Access]\n"
        "MinimumPasswordLength = 8\n"
        "LockoutBadCount = 0\n"
        "ResetLockoutCount = 5\n"
        "[Registry Values]\n"
        "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,2\n"
        "MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\RestrictSendingNTLMTraffic=4,0\n"
        "MACHINE\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters\\RequireSecuritySignature=4,0\n"
        "MACHINE\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient\\EnableMulticast=4,1\n"
        "[Privilege Rights]\n"
        "SeNetworkLogonRight = *S-1-1-0,*S-1-5-32-544\n"
        "SeCreateGlobalPrivilege = *S-1-5-19\n"
    )
    inf_path.write_bytes(content.encode("utf-16"))
    parsed = parse_secedit_inf(inf_path)
    findings = audit_ad_posture("ENG-AD-1", gpo_policy=parsed)
    rule_ids = {f.rule_id for f in findings}
    assert {
        "GPO-PW-001",
        "GPO-PW-002",
        "GPO-PW-003",
        "GPO-AUTH-001",
        "GPO-AUTH-002",
        "GPO-SMB-001",
        "GPO-NET-001",
        "GPO-URA-001",
        "GPO-URA-003",
    }.issubset(rule_ids)


def test_parse_gpresult_xml_and_fw_profile(tmp_path: Path) -> None:
    xml_path = tmp_path / "gpresult.xml"
    xml_path.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<Rsop xmlns="http://www.microsoft.com/GroupPolicy/Rsop">
  <Account>
    <Name>MinimumPasswordLength</Name>
    <SettingNumber>6</SettingNumber>
  </Account>
  <SecurityOptions>
    <KeyName>MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel</KeyName>
    <SettingNumber>3</SettingNumber>
  </SecurityOptions>
  <UserRightsAssignment>
    <Name>SeNetworkLogonRight</Name>
    <Member><Name>Everyone</Name></Member>
  </UserRightsAssignment>
  <PublicProfile>
    <DefaultInboundAction>Allow</DefaultInboundAction>
  </PublicProfile>
</Rsop>
""",
        encoding="utf-8",
    )
    parsed = parse_gpresult_xml(xml_path)
    assert parse_gpo_file(xml_path)["system access"]["minimumpasswordlength"] == "6"
    findings = audit_ad_posture("ENG-AD-2", gpo_policy=parsed)
    rule_ids = {f.rule_id for f in findings}
    assert {"GPO-PW-001", "GPO-AUTH-001", "GPO-URA-001", "GPO-FW-001"}.issubset(rule_ids)


def test_netexec_responder_bloodhound_redact_hashes_and_ldap_opt_in(tmp_path: Path) -> None:
    fake_hash = "jdoe::CORP:1122334455667788:aabbccddeeff00112233445566778899:0101000000000000"
    nxc_path = tmp_path / "nxc.txt"
    nxc_path.write_text(
        "SMB 10.10.10.20 445 DC01 [*] (signing:False) (domain:CORP)\n"
        "SMB 10.10.10.21 445 SRV01 [+] CORP\\itadmin:SecretPass! (Pwn3d!)\n"
        "SMB 10.10.10.22 445 WORK01 STATUS_LOGON_FAILURE workgroup\n"
        "svc_app badpwdcount=4\n",
        encoding="utf-8",
    )
    resp_path = tmp_path / "responder.log"
    resp_path.write_text(
        f"[LLMNR] Poisoned answer sent to 10.10.10.50\n[SMB] NTLMv2-SSP Hash: {fake_hash}\n",
        encoding="utf-8",
    )
    bh_path = tmp_path / "users.json"
    bh_path.write_text(
        json.dumps({
            "data": [
                {"Properties": {"name": "SVC_SQL@CORP.LOCAL", "hasspn": True, "enabled": True}},
                {"Properties": {"name": "OLD_USER@CORP.LOCAL", "dontreqpreauth": True, "enabled": True}},
                {"Properties": {"name": "APP01$@CORP.LOCAL", "unconstraineddelegation": True}},
            ]
        }),
        encoding="utf-8",
    )

    nxc = parse_netexec_log(nxc_path)
    resp = parse_responder_log(resp_path)
    bh = parse_bloodhound_json(bh_path)
    ldap_skip = check_ldap_anonymous_bind("10.10.10.20", opt_in=False)
    assert ldap_skip["status"] == "skipped"

    findings = audit_ad_posture(
        "ENG-AD-3",
        netexec_data=nxc,
        responder_data=resp,
        bloodhound_data=bh,
        ldap_data={"host": "10.10.10.20", "port": 389, "anonymous_bind_allowed": True},
    )
    serialized = json.dumps([f.model_dump(mode="json") for f in findings])
    assert fake_hash not in serialized
    assert "SecretPass!" not in serialized
    rule_ids = {f.rule_id for f in findings}
    assert {
        "AD-NXC-SMB",
        "AD-NXC-PRIV",
        "AD-HYPV-001",
        "AD-USER-001",
        "AD-USER-002",
        "AD-RESP-001",
        "AD-BH-KERB",
        "AD-BH-ASREP",
        "AD-BH-DELEG",
        "AD-LDAP-001",
    }.issubset(rule_ids)


def test_ad_audit_cli_persists_findings_and_writes_json(tmp_path: Path) -> None:
    inf_path = tmp_path / "secpol.inf"
    inf_path.write_text("[System Access]\nMinimumPasswordLength = 7\n", encoding="utf-8")
    out_json = tmp_path / "ad_out.json"
    home_dir = tmp_path / "tirinfra_home"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "ad-audit",
            "--engagement",
            "ENG-AD-CLI",
            "--gpo",
            str(inf_path),
            "--output",
            str(out_json),
            "--home",
            str(home_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["mode"] == "ad_audit"
    assert data["count"] >= 1
    assert any(f["rule_id"] == "GPO-PW-001" for f in data["findings"])
