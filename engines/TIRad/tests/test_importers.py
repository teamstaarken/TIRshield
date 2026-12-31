from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from tirad.core.database import db_stats
from tirad.core.scope import ScopeEngine
from tirad.engine import run_assessment
from tirad.importers.bloodhound import import_bloodhound
from tirad.importers.masscan import import_masscan
from tirad.importers.nmap import import_nmap_xml


def test_nmap_xml_import_xxe_guard_and_scope(tmp_path: Path) -> None:
    bad_xml = tmp_path / "xxe.xml"
    bad_xml.write_text('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun/>', encoding="utf-8")
    with pytest.raises(ValueError, match="XXE"):
        import_nmap_xml(bad_xml)

    xml_p = tmp_path / "scan.xml"
    xml_p.write_text(
        """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="10.10.5.10" addrtype="ipv4"/>
            <hostnames><hostname name="erp-app01.lab.local"/></hostnames>
            <ports>
              <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Samba" version="4.18"/></port>
              <port protocol="udp" portid="161"><state state="open"/><service name="snmp" product="net-snmp" version="v2c"/></port>
            </ports>
          </host>
          <host>
            <status state="up"/>
            <address addr="10.10.99.5" addrtype="ipv4"/>
            <ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/></port></ports>
          </host>
        </nmaprun>""",
        encoding="utf-8",
    )
    scope = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], denylist=["10.10.99.0/24"])
    assets, snmp_recs, fnds = import_nmap_xml(xml_p, scope=scope)
    assert len(assets) == 2 and assets[0]["zone"] == "erp"
    assert assets[1]["blocked_by_scope"] is True
    assert len(snmp_recs) == 1 and fnds[0].finding_id == "TIRNET-IMP-NMAP"


def test_masscan_import_trailing_comma_json_and_list(tmp_path: Path) -> None:
    mc_json = tmp_path / "masscan.json"
    mc_json.write_text('[\n{"ip": "10.10.6.10", "ports": [{"port": 1433, "proto": "tcp", "status": "open"}]},\n]\n', encoding="utf-8")
    scope = ScopeEngine.from_lists(allowlist=["10.10.0.0/16"], denylist=["10.10.99.0/24"])
    assets, fnds = import_masscan(mc_json, scope=scope)
    assert len(assets) == 1 and assets[0]["zone"] == "database"
    assert fnds[0].finding_id == "TIRNET-IMP-MASSCAN"

    mc_list = tmp_path / "masscan.list"
    mc_list.write_text("# header\nopen tcp 445 10.10.99.5 1700000000\n", encoding="utf-8")
    assets_l, _ = import_masscan(mc_list, scope=scope)
    assert assets_l[0]["blocked_by_scope"] is True


def test_bloodhound_sharphound_v4_v5_zip_import_and_zip_slip_guard(tmp_path: Path) -> None:
    bad_zip = tmp_path / "bad_bh.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.json", '{"data": []}')
    with pytest.raises(ValueError, match="Unsafe path"):
        import_bloodhound(bad_zip)

    bh_zip = tmp_path / "sharphound.zip"
    with zipfile.ZipFile(bh_zip, "w") as zf:
        zf.writestr("20260101_domains.json", json.dumps({
            "meta": {"type": "domains", "version": 5},
            "data": [{
                "ObjectIdentifier": "S-1-5-21-100",
                "Properties": {"name": "CORP.LOCAL", "functionallevel": "2012 R2"},
                "Trusts": [{"TargetDomainName": "PARTNER.LOCAL", "TrustDirection": 3, "TrustType": "External", "SidFilteringEnabled": False, "SelectiveAuthentication": False, "TGTDelegation": True}],
                "Aces": [
                    {"PrincipalSID": "S-1-5-21-200", "RightName": "GetChanges"},
                    {"PrincipalSID": "S-1-5-21-200", "RightName": "GetChangesAll"},
                ],
            }],
        }))
        zf.writestr("20260101_users.json", json.dumps({
            "meta": {"type": "users", "version": 5},
            "data": [{"ObjectIdentifier": "S-1-5-21-200", "Properties": {"name": "SVC_BH@CORP.LOCAL", "samaccountname": "svc_bh", "enabled": True, "hasspn": True, "dontreqpreauth": True, "admincount": True}}],
        }))
        zf.writestr("20260101_groups.json", json.dumps({
            "meta": {"type": "groups", "version": 5},
            "data": [{"ObjectIdentifier": "S-1-5-21-512", "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "highvalue": True}, "Members": [{"ObjectIdentifier": "S-1-5-21-200"}], "Aces": [{"PrincipalSID": "S-1-5-21-200", "RightName": "WriteDacl"}]}],
        }))

    ad_data, fnds = import_bloodhound(bh_zip)
    assert ad_data["domain"] == "corp.local"
    assert len(ad_data["users"]) == 1 and ad_data["users"][0]["dont_req_preauth"] is True
    assert len(ad_data["trusts"]) == 1 and ad_data["trusts"][0]["sid_filtering_enabled"] is False
    assert len(ad_data["acls"]) == 3 and fnds[0].finding_id == "TIRAD-IMP-BH"

    xml_p = tmp_path / "net.xml"
    xml_p.write_text('<nmaprun><host><status state="up"/><address addr="10.10.0.10" addrtype="ipv4"/><hostnames><hostname name="veeam-bkp01.corp.local"/></hostnames><ports><port protocol="tcp" portid="445"><state state="open"/><service name="smb"/></port></ports></host></nmaprun>', encoding="utf-8")
    out_dir = tmp_path / "imp_out"
    report, arts = run_assessment(
        engagement_id="IMP-E2E",
        out_dir=out_dir,
        nmap_xml_path=xml_p,
        bloodhound_path=bh_zip,
        allowlist=["10.10.0.0/16"],
        enable_live_service_probes=False,
        formats=["all", "pdf"],
    )
    fids = {f.finding_id for f in report.findings}
    assert {"TIRNET-IMP-NMAP", "TIRAD-IMP-BH", "TIRAD-ACL-DCSYNC", "TIRAD-TRUST-001", "TIRAD-TRUST-002", "TIRAD-TRUST-003"}.issubset(fids)
    assert report.attack_paths["tier0_path_count"] >= 1
    assert db_stats(out_dir / "tirad.db")["counts"]["findings"] == len(report.findings)
    assert "pdf_status" in arts and "message" in arts["pdf_status"]
