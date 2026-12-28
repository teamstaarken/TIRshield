"""Unit tests for core models, 12-table SQLite isolation, safety gates, secrets, and CVSS."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tirwifi.core.cvss import calculate_cvss31_score, calculate_cvss40_score
from tirwifi.core.models import EngagementRecord, Finding, RetestStatus, Severity
from tirwifi.core.oui import OUIEntrezRegistry, is_locally_administered_mac, normalize_mac
from tirwifi.core.safety import (
    AuthorizationError,
    EmergencyStopError,
    ProhibitedTestError,
    SafetyGuard,
    ScopeViolationError,
    TestingWindowError,
)
from tirwifi.core.secrets import EncryptedSecretVault, SecretRedactor
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.modules.m15_engagement import EngagementManager


def test_storage_creates_all_12_sow_tables_and_isolates_engagements(tmp_path: Path) -> None:
    db = TIRwifiStorage(db_path=tmp_path / "iso.db")
    tables = set(db.list_tables())
    for req in db.REQUIRED_TABLES:
        assert req in tables, f"Missing required SOW table: {req}"

    mgr = EngagementManager(db)
    mgr.create_engagement(engagement_id="ENG-A", client_name="Client Alpha", authorization_confirmed=True)
    mgr.create_engagement(engagement_id="ENG-B", client_name="Client Beta", authorization_confirmed=True)

    f_a = Finding(
        finding_id="TIRWIFI-001",
        title="Alpha Finding",
        severity=Severity.HIGH,
        affected_asset="Alpha-SSID",
        evidence="ev",
        description="desc",
        impact="imp",
        poc="poc",
        remediation="rem",
        engagement_id="ENG-A",
        module_id="M03",
    )
    f_b = Finding(
        finding_id="TIRWIFI-001",
        title="Beta Finding",
        severity=Severity.LOW,
        affected_asset="Beta-SSID",
        evidence="ev",
        description="desc",
        impact="imp",
        poc="poc",
        remediation="rem",
        engagement_id="ENG-B",
        module_id="M03",
    )
    db.save_findings("ENG-A", [f_a])
    db.save_findings("ENG-B", [f_b])

    assert [f.title for f in db.list_findings("ENG-A")] == ["Alpha Finding"]
    assert [f.title for f in db.list_findings("ENG-B")] == ["Beta Finding"]

    rec = db.update_remediation("ENG-A", "TIRWIFI-001", RetestStatus.FIXED, notes="Verified WPA3")
    assert rec.status == RetestStatus.FIXED
    assert db.list_findings("ENG-B")[0].retest_status == RetestStatus.OPEN


def test_safety_guard_blocks_unauthorized_scope_window_prohibited_and_stop(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    eng = EngagementRecord(
        engagement_id="ENG-SAFE",
        authorization_confirmed=False,
        authorized_ssids=["Corp-WiFi"],
        authorized_cidrs=["10.10.0.0/16"],
        testing_window_start=(now - timedelta(hours=1)).isoformat(),
        testing_window_end=(now + timedelta(hours=1)).isoformat(),
    )
    guard = SafetyGuard(eng)
    with pytest.raises(AuthorizationError):
        guard.assert_authorized(active_test=False)

    eng.authorization_confirmed = True
    with pytest.raises(AuthorizationError):
        guard.assert_authorized(active_test=True, active_confirmed=False)
    guard.assert_authorized(active_test=True, active_confirmed=True)

    guard.scope.assert_target_in_scope("Corp-WiFi", kind="ssid")
    guard.scope.assert_target_in_scope("10.10.5.5", kind="ip")
    with pytest.raises(ScopeViolationError):
        guard.scope.assert_target_in_scope("Neighbor-WiFi", kind="ssid")
    with pytest.raises(ScopeViolationError):
        guard.scope.assert_target_in_scope("192.168.1.50", kind="ip")

    with pytest.raises(ProhibitedTestError):
        guard.assert_test_permitted("deauth_flood")

    # Out of window check
    eng_past = eng.model_copy(update={"testing_window_end": (now - timedelta(minutes=5)).isoformat()})
    with pytest.raises(TestingWindowError):
        SafetyGuard(eng_past).assert_within_testing_window()

    # Stop flag & stop file checks
    stop_file = tmp_path / "STOP"
    stop_file.write_text("halt", encoding="utf-8")
    with pytest.raises(EmergencyStopError):
        SafetyGuard(eng, stop_file=stop_file).check_stop_procedure()

    eng.stop_requested = True
    with pytest.raises(EmergencyStopError):
        SafetyGuard(eng).check_stop_procedure()


def test_secret_vault_redaction_oui_and_cvss(tmp_path: Path) -> None:
    vault = EncryptedSecretVault(vault_dir=tmp_path / "vault", passphrase="TestVaultPass!99", kdf_iterations=100_000)
    vault.set_secret("ENG-1", "aruba-api", "audit_ro", "SuperSecretToken!123")
    loaded = vault.get_secret("ENG-1", "aruba-api")
    assert loaded == ("audit_ro", "SuperSecretToken!123")

    raw_xml = "<keyMaterial>MyPlaintextPSK99</keyMaterial> psk=HiddenKey123 radius_secret=RadPass"
    redacted = SecretRedactor.redact_text(raw_xml)
    assert "MyPlaintextPSK99" not in redacted
    assert "HiddenKey123" not in redacted
    assert "RadPass" not in redacted

    reg = OUIEntrezRegistry()
    assert normalize_mac("00-0b-86-11-22-33") == "00:0B:86:11:22:33"
    assert "Aruba" in reg.lookup_mac("00:0B:86:11:22:33")["vendor"]
    assert reg.lookup_mac("50:C7:BF:11:22:33")["consumer_grade"] is True
    assert is_locally_administered_mac("DA:A1:19:22:33:44") is True
    assert is_locally_administered_mac("34:E6:AD:11:22:33") is False

    s31, sev31 = calculate_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert s31 == 9.8 and sev31 == Severity.CRITICAL
    s40, _ = calculate_cvss40_score("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N")
    assert s40 >= 7.0
