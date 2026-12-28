"""Integration test verifying 100% offline execution, historical diff, and evidence SHA-256 integrity."""

from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path

from tirwifi.core.models import AccessPointRecord, Band
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.modules.m01_discovery import WirelessDiscoveryModule
from tirwifi.modules.m15_engagement import EngagementManager
from tirwifi.reporting.generator import ReportGenerator


def test_offline_assessment_without_internet_and_historical_diff(tmp_path: Path, monkeypatch) -> None:
    # Block external socket connections to prove core discovery, analysis & reporting need ZERO internet
    real_create_conn = socket.create_connection

    def _deny_external(address, *args, **kwargs):
        host = address[0]
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise OSError("Internet access disabled during offline verification test")
        return real_create_conn(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", _deny_external)

    db = TIRwifiStorage(db_path=tmp_path / "offline.db")
    mgr = EngagementManager(db)
    e1 = mgr.create_engagement(
        engagement_id="ENG-JAN",
        client_name="Offline Corp",
        corporate_ssids=["Corp-WiFi"],
        authorization_confirmed=True,
        evidence_directory=str(tmp_path / "ev1"),
    )
    e2 = mgr.create_engagement(
        engagement_id="ENG-FEB",
        client_name="Offline Corp",
        corporate_ssids=["Corp-WiFi"],
        authorization_confirmed=True,
        evidence_directory=str(tmp_path / "ev2"),
    )

    ap1 = AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:00:00:01", band=Band.BAND_5GHZ, channel=36, security_mode="WPA2-Personal")
    ap2 = AccessPointRecord(ssid="Corp-WiFi", bssid="00:0B:86:00:00:02", band=Band.BAND_5GHZ, channel=40, security_mode="WPA3-Enterprise")

    WirelessDiscoveryModule(db).run(e1, preloaded_aps=[ap1], live_scan=False)
    WirelessDiscoveryModule(db).run(e2, preloaded_aps=[ap1, ap2], live_scan=False)

    # Verify SHA-256 hash matches on saved evidence file
    evs = db.list_evidence("ENG-JAN")
    assert len(evs) == 1
    ev_path = Path(evs[0].file_path)
    assert hashlib.sha256(ev_path.read_bytes()).hexdigest() == evs[0].sha256_hash

    gen = ReportGenerator(db)
    produced = gen.generate_all(engagement_id="ENG-FEB", output_dir=tmp_path / "out", formats=["html", "json", "csv", "pdf"])
    assert Path(produced["csv"]).read_text(encoding="utf-8").count("\n") >= 3

    diff = gen.compare_engagements("ENG-JAN", "ENG-FEB")
    assert "00:0B:86:00:00:02" in diff["new_bssids"]
    feb_bundle = json.loads(Path(produced["json"]).read_text(encoding="utf-8"))
    assert feb_bundle["engagement"]["engagement_id"] == "ENG-FEB"
    assert feb_bundle["execution_summary"]["assessed"] is True
    # Report generation must stay pure read-only and never append phantom M12 DB runs
    assert [r["module_id"] for r in db.list_assessment_results("ENG-FEB")].count("M12") == 0
    assert "<svg" not in db.list_evidence("ENG-FEB")[0].summary

    # Unassessed engagement must NEVER claim "Strong Posture — No Exploitable Weaknesses Confirmed"
    mgr.create_engagement(
        engagement_id="ENG-EMPTY",
        client_name="Unassessed Co",
        authorization_confirmed=True,
        client_authorization_ref="SOW-EMPTY",
        corporate_test_targets=["192.168.1.1"],
    )
    empty_json = tmp_path / "empty_out" / "ENG-EMPTY_report.json"
    gen.generate_json("ENG-EMPTY", empty_json)
    empty_bundle = json.loads(empty_json.read_text(encoding="utf-8"))
    assert empty_bundle["execution_summary"]["assessed"] is False
    assert "Not Assessed" in empty_bundle["execution_summary"]["overall_posture"]
    assert "vlan_isolation" in db.get_engagement("ENG-EMPTY").permitted_tests
