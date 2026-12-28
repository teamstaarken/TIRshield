"""Unit tests for versioned SQLite storage and Safe Testing Engine controls."""

from __future__ import annotations

import pytest

from tirdb.core.models import EngagementRecord, Finding, RetestStatus, SafetyOptions, Severity, TargetAsset
from tirdb.core.safety import (
    AuthorizationError,
    EmergencyStopError,
    LockoutGuard,
    PayloadSafetyValidator,
    RateLimiter,
    SafetyGuard,
    ScopeViolationError,
)
from tirdb.core.storage import DB_SCHEMA_VERSION, TIRdbStorage


def test_sqlite_schema_migrations_and_crud(storage: TIRdbStorage) -> None:
    assert storage.get_schema_version() == DB_SCHEMA_VERSION
    eng = EngagementRecord(
        engagement_id="ENG-2026-UNIT",
        client_name="Test Corp",
        authorized_targets=["10.0.0.10"],
    )
    storage.save_engagement(eng)
    loaded = storage.get_engagement("ENG-2026-UNIT")
    assert loaded is not None and loaded.client_name == "Test Corp"

    tgt = TargetAsset(engagement_id="ENG-2026-UNIT", host="10.0.0.10", port=3306, database_type="mysql")
    storage.save_target(tgt)
    assert len(storage.list_targets("ENG-2026-UNIT")) == 1

    f = Finding(
        finding_id="TIRDB-001",
        title="Weak TLS",
        severity=Severity.MEDIUM,
        cwe="CWE-326",
        database_type="mysql",
        host="10.0.0.10",
        port=3306,
        affected_component="TLS",
        description="TLS 1.0 enabled",
        impact="Downgrade",
        evidence="password=ShouldBeRedacted",
        reproduction_steps=["Check TLS"],
        poc="TLSv1.0",
        root_cause="Legacy config",
        remediation="Disable TLS 1.0",
    )
    storage.save_findings("ENG-2026-UNIT", [f])
    stored = storage.get_finding("ENG-2026-UNIT", "TIRDB-001")
    assert stored is not None
    assert "ShouldBeRedacted" not in stored.evidence

    updated = storage.update_finding_status("ENG-2026-UNIT", "TIRDB-001", RetestStatus.FIXED, notes="Patched")
    assert updated.retest_status == RetestStatus.FIXED
    assert len(storage.list_remediation_updates("ENG-2026-UNIT")) == 1


def test_scope_and_authorization_guards() -> None:
    eng = EngagementRecord(
        engagement_id="ENG-SCOPE",
        authorized_targets=["192.168.10.0/24", "http://127.0.0.1:8000"],
        authorization_confirmed=False,
    )
    guard = SafetyGuard(eng, SafetyOptions(allow_intrusive=False, authorization_confirmed=False))
    guard.assert_target_in_scope("192.168.10.55")
    guard.assert_target_in_scope("http://127.0.0.1:8000/login")

    with pytest.raises(ScopeViolationError):
        guard.assert_target_in_scope("8.8.8.8")

    with pytest.raises(AuthorizationError):
        guard.require_intrusive_authorization("controlled_password_spray")


def test_payload_safety_rate_lockout_and_emergency_stop(tmp_path) -> None:
    allowed, _ = PayloadSafetyValidator.validate_payload("' OR '1'='1'-- -", read_only=True)
    assert allowed
    blocked_sql, reason = PayloadSafetyValidator.validate_payload("'; DROP TABLE users;--", read_only=True)
    assert not blocked_sql and "DROP TABLE" in reason
    blocked_nosql, _ = PayloadSafetyValidator.validate_payload("db.dropDatabase()", read_only=True)
    assert not blocked_nosql

    limiter = RateLimiter(max_requests=2, rate_limit_rps=1000)
    assert limiter.acquire() == 1
    assert limiter.acquire() == 2
    with pytest.raises(EmergencyStopError):
        limiter.acquire()

    lg = LockoutGuard(max_attempts_per_account=2)
    assert lg.can_attempt("127.0.0.1:3306", "root")[0]
    lg.record_attempt("127.0.0.1:3306", "root", success=False, server_message="Access denied")
    lg.record_attempt("127.0.0.1:3306", "root", success=False, server_message="Account is locked")
    can_more, reason_lock = lg.can_attempt("127.0.0.1:3306", "root")
    assert not can_more and "lockout" in reason_lock.lower()

    eng = EngagementRecord(engagement_id="ENG-STOP", authorized_targets=["localhost"])
    stop_file = tmp_path / ".emergency_stop"
    guard = SafetyGuard(eng, stop_file=stop_file)
    guard.trigger_emergency_stop("Unit test halt")
    with pytest.raises(EmergencyStopError):
        guard.check_active()
