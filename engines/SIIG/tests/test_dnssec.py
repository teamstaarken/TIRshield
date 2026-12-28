"""Tests for SIIG DNSSEC parser and opt-in guard."""

from __future__ import annotations

from siig.dnssec import check_dnssec_live, parse_dig_dnssec_output


def test_parse_dig_dnssec_output_detects_missing_and_present() -> None:
    unsigned = ";; flags: qr rd ra; QUERY: 1, ANSWER: 1\nexample.in. 300 IN A 192.0.2.1\n"
    res1 = parse_dig_dnssec_output("example.in", unsigned)
    assert res1["dnssec_enabled"] is False
    assert res1["severity"] == "Low" and res1["cwe"] == "CWE-345"

    signed = ";; flags: qr rd ra ad; QUERY: 1, ANSWER: 2\nexample.in. 300 IN RRSIG A 13 2 300\n"
    res2 = parse_dig_dnssec_output("example.in", signed)
    assert res2["dnssec_enabled"] is True
    assert "RRSIG" in res2["records_found"] and res2["severity"] == "Info"


def test_check_dnssec_live_skips_by_default() -> None:
    res = check_dnssec_live("example.in")
    assert res["status"] == "skipped"
