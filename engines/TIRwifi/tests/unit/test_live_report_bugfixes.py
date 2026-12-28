"""Regression unit/integration tests for bugs uncovered during live Windows ENG-2026-001 execution."""

from __future__ import annotations

import json
from pathlib import Path

from tirwifi.core.evidence import EvidenceManifestSigner
from tirwifi.core.models import (
    AccessPointRecord,
    Band,
    PMFStatus,
    RetestStatus,
    RogueClassification,
    Severity,
    ValidationStatus,
)
from tirwifi.hardware.network_probe import parse_netsh_connected_ssid
from tirwifi.hardware.wifi_adapter import parse_netsh_networks
from tirwifi.modules.m01_discovery import WirelessDiscoveryModule
from tirwifi.modules.m02_rogue_ap import RogueAPDetectionModule
from tirwifi.modules.m05_evil_twin import EvilTwinAssessmentModule
from tirwifi.modules.m06_vlan_isolation import VLANIsolationModule
from tirwifi.modules.m13_pentest_validation import PentestValidationModule
from tirwifi.modules.m15_engagement import EngagementManager
from tirwifi.reporting.generator import ReportGenerator


def test_parse_netsh_networks_hidden_ssid_and_malformed_bssid_guard() -> None:
    sample = """
Interface name : Wi-Fi

SSID 1 : Airtel_savi_3960
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 44:99:5b:4d:bc:37
         Signal             : 88%
         Radio type         : 802.11ac
         Channel            : 48

SSID 2 : 
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 06:33:75:6f:44:b2
         Signal             : 24%
         Radio type         : 802.11n
         Channel            : 6
    BSSID 2                 : 
         Signal             : 10%
"""
    aps = parse_netsh_networks(sample)
    assert len(aps) == 2
    assert aps[0].ssid == "Airtel_savi_3960"
    assert aps[0].is_hidden is False
    assert aps[0].bssid == "44:99:5B:4D:BC:37"

    assert aps[1].ssid == "<hidden>"
    assert aps[1].is_hidden is True
    assert aps[1].bssid == "06:33:75:6F:44:B2"
    assert all("Network type" not in ap.ssid for ap in aps)


def test_parse_netsh_connected_ssid() -> None:
    connected_out = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Airtel_savi_3960
    AP BSSID               : 44:99:5b:4d:bc:37
    Signal                 : 91%
"""
    disconnected_out = """
    Name                   : Wi-Fi
    State                  : disconnected
    SSID                   : Airtel_savi_3960
"""
    assert parse_netsh_connected_ssid(connected_out) == "Airtel_savi_3960"
    assert parse_netsh_connected_ssid(disconnected_out) == ""


def test_m05_dual_band_uniform_unlisted_ap_no_false_positive() -> None:
    eng_aps = [
        AccessPointRecord(
            ssid="Airtel_savi_3960",
            bssid="44:99:5B:4D:BC:33",
            oui_vendor="Unknown / Unlisted",
            band=Band.BAND_2_4GHZ,
            channel=6,
            rssi_dbm=-64,
            security_mode="WPA2-Personal",
            pmf_status=PMFStatus.UNKNOWN,
        ),
        AccessPointRecord(
            ssid="Airtel_savi_3960",
            bssid="44:99:5B:4D:BC:37",
            oui_vendor="Unknown / Unlisted",
            band=Band.BAND_5GHZ,
            channel=48,
            rssi_dbm=-56,
            security_mode="WPA2-Personal",
            pmf_status=PMFStatus.UNKNOWN,
        ),
    ]
    from tirwifi.core.models import EngagementRecord

    eng = EngagementRecord(
        engagement_id="ENG-DUAL-01",
        client_name="DualBand Test",
        corporate_ssids=["Airtel_savi_3960"],
        authorization_confirmed=True,
    )
    m02 = RogueAPDetectionModule().run(eng, access_points=eng_aps)
    m05 = EvilTwinAssessmentModule().run(eng, access_points=m02.access_points)
    assert not any(f.check_id == "M05-EVIL-TWIN-INDICATOR" for f in m05.findings)

    # Now introduce a controller-corroborated Open Evil Twin AP on the same SSID -> MUST still validate
    evil_aps = list(m02.access_points) + [
        AccessPointRecord(
            ssid="Airtel_savi_3960",
            bssid="02:AA:BB:CC:DD:EE",
            oui_vendor="MediaTek / Unverified",
            band=Band.BAND_2_4GHZ,
            channel=6,
            security_mode="Open",
            pmf_status=PMFStatus.DISABLED,
            rogue_classification=RogueClassification.CONFIRMED_ROGUE,
            controller_confirmed=True,
        )
    ]
    m05_real = EvilTwinAssessmentModule().run(eng, access_points=evil_aps)
    assert any(
        f.check_id == "M05-EVIL-TWIN-INDICATOR" and f.validation_status == ValidationStatus.CONFIRMED
        for f in m05_real.findings
    )


def test_m06_corporate_ssid_context_prevents_guest_isolation_false_positive(
    temp_storage, tmp_path: Path
) -> None:
    mgr = EngagementManager(temp_storage)
    eng = mgr.create_engagement(
        engagement_id="ENG-VLAN-CTX",
        client_name="Staarken",
        corporate_ssids=["Airtel_savi_3960"],
        guest_ssids=["Guest"],
        authorized_cidrs=["192.168.1.0/24"],
        corporate_test_targets=["192.168.1.1"],
        client_authorization_ref="SOW-VLAN-01",
        authorization_confirmed=True,
        evidence_directory=str(tmp_path / "ev"),
    )

    class _StubProber:
        def probe_tcp_port(self, host: str, port: int) -> dict[str, object]:
            return {"reachable": port in (80, 443), "error": ""}

        def check_dns_resolution(self, fqdn: str) -> dict[str, object]:
            return {"fqdn": fqdn, "resolved": False, "resolved_private_ip": False, "ips": []}

    # Connected to corporate SSID -> NEVER emit Critical/Confirmed "Guest Wi-Fi Lacks Isolation"
    corp_res = VLANIsolationModule(temp_storage).run(
        eng,
        target_hosts=["192.168.1.1"],
        ports=[80, 443],
        gateway_ip="192.168.1.1",
        active_confirmed=True,
        prober_override=_StubProber(),  # type: ignore[arg-type]
        local_context_override={
            "hostname": "assessor-win",
            "local_ipv4s": ["192.168.1.69"],
            "connected_ssid": "Airtel_savi_3960",
        },
    )
    assert not any(f.check_id.startswith("M06-VLAN-INTERNAL") for f in corp_res.findings)
    assert not any(f.check_id == "M06-GATEWAY-EXPOSED" for f in corp_res.findings)
    assert len(corp_res.findings) == 1
    assert corp_res.findings[0].check_id == "M06-VLAN-NON-GUEST-CONTEXT"
    assert corp_res.findings[0].severity == Severity.INFORMATIONAL
    assert corp_res.findings[0].validation_status == ValidationStatus.UNABLE_TO_DETERMINE

    # Connected to Guest SSID -> MUST still raise Confirmed isolation finding
    guest_res = VLANIsolationModule(temp_storage).run(
        eng,
        target_hosts=["192.168.1.1"],
        ports=[80, 443],
        active_confirmed=True,
        prober_override=_StubProber(),  # type: ignore[arg-type]
        local_context_override={
            "hostname": "assessor-win",
            "local_ipv4s": ["172.16.50.10"],
            "connected_ssid": "Guest",
        },
    )
    assert any(
        f.check_id == "M06-VLAN-INTERNAL_SERVER" and f.validation_status == ValidationStatus.CONFIRMED
        for f in guest_res.findings
    )


def test_repeated_runs_and_reporting_preserve_dedup_and_manifest_validity(
    temp_storage, tmp_path: Path
) -> None:
    mgr = EngagementManager(temp_storage)
    eng = mgr.create_engagement(
        engagement_id="ENG-DEDUP-MAN",
        client_name="Dedup Bank",
        corporate_ssids=["Corp-WPA2"],
        guest_ssids=["Corp-Guest"],
        authorized_cidrs=["192.168.1.0/24"],
        authorization_confirmed=True,
        evidence_directory=str(tmp_path / "evidence"),
    )

    aps = [
        AccessPointRecord(
            ssid="Corp-WPA2",
            bssid="44:99:5B:4D:BC:33",
            band=Band.BAND_2_4GHZ,
            channel=6,
            rssi_dbm=-62,
            security_mode="WPA2-Personal",
            wps_enabled=True,
            wps_locked=False,
        ),
        AccessPointRecord(
            ssid="Corp-WPA2",
            bssid="44:99:5B:4D:BC:37",
            band=Band.BAND_5GHZ,
            channel=48,
            rssi_dbm=-55,
            security_mode="WPA2-Personal",
        ),
    ]

    # Pre-run discovery + rogue module creating initial TEMP-* findings & pre-existing evidence
    WirelessDiscoveryModule(temp_storage).run(eng, preloaded_aps=aps, live_scan=False)
    pre_rogue = RogueAPDetectionModule(temp_storage).run(eng, access_points=aps)
    assert pre_rogue.findings and pre_rogue.findings[0].finding_id.startswith("TEMP-")
    temp_storage.update_remediation(
        eng.engagement_id,
        pre_rogue.findings[0].finding_id,
        RetestStatus.PARTIALLY_FIXED,
        assigned_to="SecOps",
        notes="Tracking unapproved BSSID allowlist update",
    )

    # Run full validation TWICE back-to-back
    validator = PentestValidationModule(temp_storage)
    res1 = validator.run(eng, preloaded_aps=aps, live_scan=False)
    first_count = len(temp_storage.list_findings(eng.engagement_id))
    assert first_count == len(res1.findings) > 0
    assert not any(f.finding_id.startswith("TEMP-") for f in temp_storage.list_findings(eng.engagement_id))

    # Human remediation note migrated onto canonical TIRWIFI-NNN finding
    rems = temp_storage.list_remediations(eng.engagement_id)
    assert any(r.assigned_to == "SecOps" and "allowlist" in r.notes and not r.finding_id.startswith("TEMP-") for r in rems)

    res2 = validator.run(eng, preloaded_aps=aps, live_scan=False)
    db_findings = temp_storage.list_findings(eng.engagement_id)
    assert len(db_findings) == first_count == len(res2.findings)
    assert not any(f.finding_id.startswith("TEMP-") for f in db_findings)

    # Report generation must keep Ed25519 Signed Manifest valid across multiple runs
    gen = ReportGenerator(temp_storage)
    out1 = gen.generate_all(engagement_id=eng.engagement_id, output_dir=tmp_path / "reports1", formats=["html", "json"])
    out2 = gen.generate_all(engagement_id=eng.engagement_id, output_dir=tmp_path / "reports2", formats=["html", "json"])

    j1 = json.loads(Path(out1["json"]).read_text(encoding="utf-8"))
    j2 = json.loads(Path(out2["json"]).read_text(encoding="utf-8"))
    assert j1["execution_summary"]["signed_manifest_valid"] is True
    assert j2["execution_summary"]["signed_manifest_valid"] is True

    manifest = temp_storage.get_latest_manifest(eng.engagement_id)
    assert manifest is not None
    ok, msg = EvidenceManifestSigner.verify_manifest(
        manifest,
        evidence_items=temp_storage.list_evidence(eng.engagement_id),
        findings=temp_storage.list_findings(eng.engagement_id),
    )
    assert ok is True, msg
