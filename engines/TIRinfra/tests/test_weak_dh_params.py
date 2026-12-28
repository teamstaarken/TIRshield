"""Tests for TIRinfra weak Diffie-Hellman (DH) detection and nmap ssl-dh-params ingestion."""

from __future__ import annotations

from pathlib import Path

from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.importers.nmap_xml import import_nmap_xml, parse_nmap_dh_params_text
from tirinfra.protocols.adapters import _eval_tls


def test_parse_nmap_dh_params_text_extracts_1024_bit_and_cipher() -> None:
    sample = (
        "VULNERABLE:\n"
        "Diffie-Hellman Key Exchange Insufficient Group Strength\n"
        "State: VULNERABLE\n"
        "WEAK DH GROUP 1\n"
        "Cipher Suite: TLS_DHE_RSA_WITH_AES_128_CBC_SHA\n"
        "Modulus Type: Safe prime\n"
        "Key Length: 1024\n"
    )
    bits, cipher = parse_nmap_dh_params_text(sample)
    assert bits == 1024
    assert cipher == "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"


def test_import_nmap_xml_and_eval_tls_flags_weak_dh_1024(tmp_path: Path) -> None:
    xml_doc = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.11" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8443">
        <state state="open"/>
        <service name="https" tunnel="ssl"/>
        <script id="ssl-dh-params" output="VULNERABLE WEAK DH GROUP 1 Key Length: 1024 TLS_DHE_RSA_WITH_AES_128_CBC_SHA"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" tunnel="ssl"/>
        <script id="ssl-dh-params" output="Key Length: 2048"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
    xml_path = tmp_path / "dh_scan.xml"
    xml_path.write_text(xml_doc, encoding="utf-8")
    assets = import_nmap_xml(xml_path, "ENG-DH")
    assert len(assets) == 1
    by_port = {s.port: s for s in assets[0].services}
    assert by_port[8443].tls_dh_bits == 1024
    assert by_port[443].tls_dh_bits == 2048

    weak_findings = _eval_tls(assets[0], by_port[8443])
    assert any(f.rule_id == "PROTO-TLS-006" and "1024-bit" in f.title for f in weak_findings)
    strong_findings = _eval_tls(assets[0], by_port[443])
    assert not any(f.rule_id == "PROTO-TLS-006" for f in strong_findings)
