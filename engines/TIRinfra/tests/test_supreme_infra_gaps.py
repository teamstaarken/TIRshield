"""Tests for Supreme Group infrastructure gaps in TIRinfra."""

from __future__ import annotations

import json
from pathlib import Path

from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.importers.nmap_xml import import_nmap_xml
from tirinfra.protocols.adapters import _eval_oob_remote_storage, _eval_tls, audit_fleet_firmware_and_vlan


def test_intel_seed_contains_sophos_2024_2025_and_mysql_eol() -> None:
    seed_dir = Path(__file__).resolve().parent.parent / "src" / "tirinfra" / "data" / "intel_seed"
    cves = {c["cve_id"] for c in json.loads((seed_dir / "cves.json").read_text(encoding="utf-8"))}
    assert {"CVE-2025-6704", "CVE-2025-7624", "CVE-2025-7382", "CVE-2024-12727", "CVE-2024-12729"}.issubset(cves)
    eol_products = {e["product"] for e in json.loads((seed_dir / "eol.json").read_text(encoding="utf-8"))}
    assert {"mysql 4.", "mysql 5."}.issubset(eol_products)


def test_nmap_nse_scripts_and_port_rules(tmp_path: Path) -> None:
    xml_doc = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.63" addrtype="ipv4"/>
<ports>
  <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/>
    <script id="smb-security-mode" output="Message signing enabled but not required"/></port>
  <port protocol="tcp" portid="80"><state state="open"/><service name="http"/>
    <script id="http-slowloris-check" output="LIKELY VULNERABLE"/>
    <script id="http-vuln-cve2011-3192" output="State: VULNERABLE"/>
    <script id="http-methods" output="Supported Methods: GET POST TRACE"/></port>
  <port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/>
    <script id="rdp-enum-encryption" output="Native RDP, 40-bit RC4"/></port>
  <port protocol="tcp" portid="9999"><state state="open"/><service name="abyss"/></port>
  <port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port>
</ports></host></nmaprun>"""
    p = tmp_path / "nse.xml"
    p.write_text(xml_doc, encoding="utf-8")
    assets = import_nmap_xml(p, "ENG-SUP")
    by_port = {s.port: s for s in assets[0].services}
    assert by_port[445].metadata["smb_signing_required"] is False
    assert by_port[80].metadata["http_slowloris_vulnerable"] is True
    assert by_port[80].metadata["cve_2011_3192_vulnerable"] is True
    assert by_port[80].metadata["http_trace_enabled"] is True
    assert by_port[3389].metadata["rdp_legacy_encryption"] is True

    r80 = {f.rule_id for f in _eval_oob_remote_storage(assets[0], by_port[80])}
    assert {"PROTO-DOS-001", "PROTO-DOS-002", "PROTO-HTTP-TRACE-001"}.issubset(r80)
    r3389 = {f.rule_id for f in _eval_oob_remote_storage(assets[0], by_port[3389])}
    assert "PROTO-RDP-002" in r3389
    assert any(f.rule_id == "PROTO-LIC-9999" for f in _eval_oob_remote_storage(assets[0], by_port[9999]))
    assert any(f.rule_id == "PROTO-DB-3306" for f in _eval_oob_remote_storage(assets[0], by_port[3306]))


def test_placeholder_tls_cert_and_fleet_vlan_firmware_drift() -> None:
    a1 = AssetRecord(
        asset_id="A1",
        engagement_id="E1",
        ip="192.0.2.201",
        model="DAP-X2850",
        firmware_version="v1.10B04",
        config_facts={"vlan_1_active_access_ports": True, "syslog_configured": False},
    )
    a2 = AssetRecord(asset_id="A2", engagement_id="E1", ip="192.0.2.202", model="DAP-X2850", firmware_version="v1.10B12")
    svc = ServiceRecord(port=443, tls_enabled=True, cert_self_signed=True, cert_subject="O=common,C=FR")
    assert any(f.rule_id == "PROTO-TLS-007" for f in _eval_tls(a1, svc))
    warns = {w["rule_id"] for w in audit_fleet_firmware_and_vlan([a1, a2])}
    assert {"NET-VLAN-001", "NET-LOG-001", "NET-FW-DRIFT"}.issubset(warns)
