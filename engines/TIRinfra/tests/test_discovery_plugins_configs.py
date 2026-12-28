"""Tests for importers, classification, protocol engine, offline config auditors, and YAML plugins."""

from __future__ import annotations

from pathlib import Path

from tirinfra.analysis.baselines import evaluate_baselines, load_baselines
from tirinfra.classification.classifier import classify_asset
from tirinfra.configs.parsers import audit_config_text
from tirinfra.core.enums import DeviceCategory, ZoneType
from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.importers.inventory import export_assets, import_inventory
from tirinfra.importers.network_tables import import_flows
from tirinfra.importers.nmap_xml import import_nmap_xml
from tirinfra.plugins.loader import PluginCatalog


def test_classifier_refuses_single_port_guess_and_tags_ot_safety() -> None:
    single_port = AssetRecord(
        asset_id="A-1",
        engagement_id="E1",
        ip="10.1.1.1",
        services=[ServiceRecord(port=9100)],
    )
    classified = classify_asset(single_port)
    assert classified.device_category == DeviceCategory.UNKNOWN

    multi_signal = AssetRecord(
        asset_id="A-2",
        engagement_id="E1",
        ip="10.1.1.2",
        mac="00:11:0A:12:34:56",
        hostname="prt-hr-01",
        services=[ServiceRecord(port=9100), ServiceRecord(port=631)],
    )
    c2 = classify_asset(multi_signal)
    assert c2.device_category == DeviceCategory.PRINTER
    assert c2.profile_id == "hp_printer"
    assert c2.classification_confidence >= 0.5

    ot_dev = AssetRecord(
        asset_id="A-3",
        engagement_id="E1",
        ip="10.1.1.3",
        services=[ServiceRecord(port=502, service_name="modbus")],
    )
    c3 = classify_asset(ot_dev)
    assert c3.ot_protected is True
    assert c3.profile_id == "ot_protected"


def test_nmap_xml_and_inventory_roundtrip(tmp_path: Path) -> None:
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(
        """<nmaprun><host><status state="up"/>
        <address addr="10.20.30.50" addrtype="ipv4"/>
        <address addr="44:19:B6:11:22:33" addrtype="mac" vendor="Hikvision"/>
        <hostnames><hostname name="cam-entry-02"/></hostnames>
        <ports><port protocol="tcp" portid="554"><state state="open"/><service name="rtsp"/></port>
        <port protocol="tcp" portid="8000"><state state="open"/><service name="hikvision-sdk"/></port></ports>
        </host></nmaprun>""",
        encoding="utf-8",
    )
    assets = import_nmap_xml(xml_path, "ENG-T")
    assert len(assets) == 1
    classified = classify_asset(assets[0])
    assert classified.device_category == DeviceCategory.IP_CAMERA
    assert classified.profile_id == "hikvision_cctv"

    xlsx_path = tmp_path / "out.xlsx"
    csv_path = tmp_path / "out.csv"
    export_assets([classified], xlsx_path, "xlsx")
    export_assets([classified], csv_path, "csv")
    assert len(import_inventory(xlsx_path, "ENG-T")) == 1
    assert len(import_inventory(csv_path, "ENG-T")) == 1


def test_flow_importer(tmp_path: Path) -> None:
    p = tmp_path / "flows.csv"
    p.write_text(
        "src_ip,dst_ip,dst_port,protocol,src_zone,dst_zone,action,packet_count\n"
        "10.20.80.5,10.20.40.12,4370,tcp,guest,biometric,allow,15\n",
        encoding="utf-8",
    )
    flows = import_flows(p)
    assert len(flows) == 1
    assert flows[0].dst_zone == ZoneType.BIOMETRIC


def test_offline_config_auditors_redact_secrets() -> None:
    asset = AssetRecord(asset_id="A-CFG", engagement_id="E1", ip="10.20.1.2", vendor="Cisco", device_category=DeviceCategory.ROUTER)
    ios_cfg = """
    no service password-encryption
    ip http server
    snmp-server community SUPER_SECRET_RO RW
    line vty 0 4
     transport input telnet
    router bgp 65001
    router ospf 1
    """
    findings = audit_config_text(asset, ios_cfg, "rtr.cfg")
    rule_ids = {f.rule_id for f in findings}
    assert {"CFG-CISCO-HTTP", "CFG-CISCO-SNMP-RW", "CFG-CISCO-TELNET", "CFG-CISCO-PWDENC", "CFG-CISCO-BGP-AUTH", "CFG-CISCO-OSPF-AUTH", "CFG-CISCO-LOGGING", "CFG-CISCO-NTP"}.issubset(rule_ids)
    all_ev = " ".join(e.content for f in findings for e in f.evidence)
    assert "SUPER_SECRET_RO" not in all_ev

    forti_cfg = """
    config system interface
      edit wan1
        set allowaccess https http telnet
    config system admin
      edit admin
    set ssl-min-proto-version tls1-0
    """
    f_findings = audit_config_text(asset, forti_cfg, "fg.conf")
    assert {"CFG-FORTI-ALLOWACCESS", "CFG-FORTI-TLS", "CFG-FORTI-TRUSTHOST"}.issubset({f.rule_id for f in f_findings})

    junos_cfg = "set system services telnet\nset system services web-management http\nset system root-authentication root-login allow\n"
    j_findings = audit_config_text(asset, junos_cfg, "ex.conf")
    assert {"CFG-JUNOS-TELNET", "CFG-JUNOS-HTTP", "CFG-JUNOS-ROOTSSH"}.issubset({f.rule_id for f in j_findings})


def test_plugins_and_baselines_load_cleanly() -> None:
    catalog = PluginCatalog()
    profiles = {p.profile_id for p in catalog.list_profiles()}
    assert len(profiles) >= 17
    assert {"cisco_ios", "fortinet_fortigate", "sophos_firewall", "juniper_junos", "hp_printer", "canon_printer", "hikvision_cctv", "dahua_cctv", "zkteco_biometric", "essl_biometric", "ot_protected"}.issubset(profiles)

    packs = load_baselines()
    assert len(packs) >= 2
    bad_fw = AssetRecord(
        asset_id="A-FW",
        engagement_id="E1",
        ip="10.20.100.1",
        device_category=DeviceCategory.FIREWALL,
        zone=ZoneType.USER_CORP,
        services=[ServiceRecord(port=23)],
        config_facts={"syslog_configured": False},
    )
    b_findings = evaluate_baselines(bad_fw, packs)
    assert {"BASE-MGMT-NO-TELNET", "BASE-LOGGING-REQ", "STK-MGMT-ZONE"}.issubset({f.rule_id for f in b_findings})
