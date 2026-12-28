"""Tests for machine-enforced RoE scope validation (IPv4+IPv6) and safety guardrails."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from tirinfra.core.enums import DeviceCategory, ExecutionProfile, Severity, SkipReason
from tirinfra.core.models import AssetRecord, AuthorizationInfo, ScopeDefinition
from tirinfra.core.scope import compute_scope_digest, validate_scope
from tirinfra.engine.safety import SafetyController


def test_scope_ipv4_ipv6_and_exclusion_always_overrides() -> None:
    scope = ScopeDefinition(
        engagement_id="ENG-SCOPE-1",
        client_name="Client",
        assessment_name="Test",
        profile=ExecutionProfile.DISCOVERY,
        authorization=AuthorizationInfo(
            approved=True,
            ticket_id="ROE-99",
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
        ),
        allowed_cidrs=["10.20.0.0/16", "fd00:20::/64"],
        exclusions=["10.20.70.50/32", "fd00:20::99/128"],
    )
    res = validate_scope(scope, now_utc=datetime(2026, 6, 1, tzinfo=UTC))
    assert res.valid is True
    assert res.is_target_authorized("10.20.1.5")[0] is True
    assert res.is_target_authorized("10.20.70.50") == (
        False,
        SkipReason.EXCLUDED_BY_SCOPE,
        "Target 10.20.70.50 matches explicit exclusion list",
    )
    assert res.is_target_authorized("fd00:20::5")[0] is True
    assert res.is_target_authorized("fd00:20::99")[0] is False
    assert res.is_target_authorized("192.168.1.1")[0] is False


def test_scope_fails_closed_without_auth_or_expired_window_or_bad_digest() -> None:
    unapproved = ScopeDefinition(
        engagement_id="ENG-NOAUTH",
        client_name="C",
        assessment_name="A",
        profile=ExecutionProfile.SAFE,
        allowed_cidrs=["10.0.0.0/24"],
    )
    assert validate_scope(unapproved).valid is False

    expired = unapproved.model_copy(
        update={
            "authorization": AuthorizationInfo(
                approved=True,
                ticket_id="T1",
                valid_from="2020-01-01T00:00:00Z",
                valid_until="2020-12-31T00:00:00Z",
            )
        }
    )
    assert validate_scope(expired, now_utc=datetime(2026, 6, 1, tzinfo=UTC)).valid is False

    tampered = unapproved.model_copy(
        update={
            "authorization": AuthorizationInfo(
                approved=True, ticket_id="T1", signed_digest="deadbeef"
            )
        }
    )
    assert validate_scope(tampered).valid is False

    good_digest = compute_scope_digest(unapproved)
    assert len(good_digest) == 64


def test_safety_controller_blocks_prohibited_ot_killswitch_and_high_impact(tmp_path: Path) -> None:
    stop_file = tmp_path / "STOP"
    scope = ScopeDefinition(
        engagement_id="ENG-SAF",
        client_name="C",
        assessment_name="A",
        profile=ExecutionProfile.SAFE,
        authorization=AuthorizationInfo(approved=True, ticket_id="T1", maintenance_window=False),
        allowed_cidrs=["10.20.0.0/16"],
        exclusions=["10.20.99.99/32"],
    )
    sres = validate_scope(scope)
    ctrl = SafetyController(scope_result=sres, profile=ExecutionProfile.SAFE, kill_switch_paths=[stop_file])

    for act in ("unlock_door", "modify_biometric_template", "extract_live_video", "download_print_document", "password_spray", "brute_force", "auto_exploit"):
        dec = ctrl.evaluate_action(act)
        assert dec.allowed is False
        assert dec.skip_reason == SkipReason.SAFETY_BLOCKED

    ot_asset = AssetRecord(asset_id="A1", engagement_id="ENG-SAF", ip="10.20.70.10", device_category=DeviceCategory.OT_ICS, ot_protected=True)
    dec_ot = ctrl.evaluate_check(ot_asset, check_id="PROBE", active_network_probe=True)
    assert dec_ot.allowed is False
    assert dec_ot.skip_reason == SkipReason.OT_PROTECTED

    bio_asset = AssetRecord(asset_id="A2", engagement_id="ENG-SAF", ip="10.20.40.1", device_category=DeviceCategory.BIOMETRIC)
    dec_bio = ctrl.evaluate_check(bio_asset, check_id="BIO-ACTIVE", active_network_probe=True, passive_only_profile=True)
    assert dec_bio.allowed is False
    assert dec_bio.skip_reason == SkipReason.SAFETY_BLOCKED

    normal = AssetRecord(asset_id="A3", engagement_id="ENG-SAF", ip="10.20.1.5", device_category=DeviceCategory.ROUTER)
    dec_hi = ctrl.evaluate_check(normal, check_id="HI-CHECK", requires_approval=True, risk_level=Severity.HIGH)
    assert dec_hi.allowed is False
    assert dec_hi.skip_reason == SkipReason.APPROVAL_REQUIRED

    # Circuit breaker
    ctrl.record_host_error("10.20.1.5")
    ctrl.record_host_error("10.20.1.5")
    ctrl.record_host_error("10.20.1.5")
    assert ctrl.evaluate_check(normal, check_id="OK").skip_reason == SkipReason.CIRCUIT_BREAKER_OPEN

    # Kill switch
    stop_file.write_text("stop", encoding="utf-8")
    assert ctrl.evaluate_check(AssetRecord(asset_id="A4", engagement_id="ENG-SAF", ip="10.20.1.6"), check_id="OK").skip_reason == SkipReason.SAFETY_BLOCKED
