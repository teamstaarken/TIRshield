"""Tests for signed offline intel packs (M19), CVE confidence rules (M10), segmentation, risk, drift & remediation."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from tirinfra.analysis.drift import compare_snapshots
from tirinfra.analysis.remediation import RemediationManager
from tirinfra.core.config import get_runtime_paths
from tirinfra.core.db import Database
from tirinfra.core.enums import ConfidenceTier, ExecutionProfile, FindingStatus, ZoneType
from tirinfra.core.models import AssetRecord
from tirinfra.core.security import generate_ed25519_keypair
from tirinfra.demo import build_demo_bundle
from tirinfra.engine.orchestrator import run_assessment
from tirinfra.intel.matcher import match_vulnerabilities
from tirinfra.intel.store import IntelStore, create_signed_bundle


def test_signed_offline_intel_bundle_verify_downgrade_zipslip_and_rollback(tmp_path: Path) -> None:
    paths = get_runtime_paths(tmp_path / "home")
    db = Database(paths.db_path)
    store = IntelStore(paths, db)
    priv, pub = generate_ed25519_keypair()
    pub_hex = pub.hex()

    src = tmp_path / "pack_src"
    src.mkdir()
    (src / "cves.json").write_text(json.dumps([{"cve_id": "CVE-2099-0001", "vendor": "acme", "product": "router", "affected_below": "2.0", "severity": "high", "title": "Test Advisory"}]), encoding="utf-8")
    (src / "eol.json").write_text("[]", encoding="utf-8")
    (src / "signatures.json").write_text("[]", encoding="utf-8")

    b1 = tmp_path / "pack_v1.zip"
    create_signed_bundle(src, b1, priv, "tirinfra-intel-core", "2027.01.0")
    res1 = store.install_signed_bundle(b1, pub_hex)
    assert res1["version"] == "2027.01.0"
    assert store.status()["cve_entries"] == 1

    # Wrong key rejected
    _, bad_pub = generate_ed25519_keypair()
    with pytest.raises(ValueError, match="signature"):
        store.install_signed_bundle(b1, bad_pub.hex())

    # Downgrade / replay rejected
    with pytest.raises(ValueError, match="Downgrade"):
        store.install_signed_bundle(b1, pub_hex)

    # Zip Slip rejected
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("manifest.json", "{}")
        zf.writestr("../escape.txt", "nope")
    with pytest.raises(ValueError, match="Unsafe path"):
        store.install_signed_bundle(evil, pub_hex)

    # Install v2 and rollback to v1
    b2 = tmp_path / "pack_v2.zip"
    create_signed_bundle(src, b2, priv, "tirinfra-intel-core", "2027.02.0")
    store.install_signed_bundle(b2, pub_hex)
    assert store.status()["active_version"] == "2027.02.0"
    assert store.rollback("tirinfra-intel-core", "2027.01.0") is True
    assert store.status()["active_version"] == "2027.01.0"


def test_cve_matcher_never_confirms_from_version_alone(tmp_path: Path) -> None:
    paths = get_runtime_paths(tmp_path / "home")
    db = Database(paths.db_path)
    store = IntelStore(paths, db)

    with_fw = AssetRecord(asset_id="A1", engagement_id="E1", ip="10.20.1.1", vendor="Fortinet", model="FortiGate", firmware_version="7.2.5")
    hits = match_vulnerabilities(with_fw, store)
    assert any(h.cve_id == "CVE-2024-21762" for h in hits)
    for h in hits:
        assert h.confidence_tier != ConfidenceTier.CONFIRMED

    no_fw = AssetRecord(asset_id="A2", engagement_id="E1", ip="10.20.1.2", vendor="Hikvision", model="Camera")
    unv = match_vulnerabilities(no_fw, store)
    assert any(h.confidence_tier == ConfidenceTier.UNVERIFIED_MATCH for h in unv)


def test_full_orchestrator_segmentation_attack_paths_remediation_and_drift(tmp_path: Path) -> None:
    paths = get_runtime_paths(tmp_path / "home")
    db = Database(paths.db_path)
    eng, assets, flows, _ = build_demo_bundle("ENG-T-ORCH")
    db.upsert_engagement(eng)
    for a in assets:
        db.upsert_asset(a)

    s1 = run_assessment(db, paths, "ENG-T-ORCH", profile=ExecutionProfile.PASSIVE, flows=flows, snapshot_label="initial")
    assert s1.assets_assessed == len(assets)
    assert s1.findings_total > 15
    assert s1.segmentation is not None and len(s1.segmentation.violations) >= 5
    assert len(s1.attack_paths) >= 4
    assert any(sk["reason"] == "ot_protected" for sk in s1.skipped_checks)

    # Remediation workflow: risk acceptance requires expiry date
    findings = db.list_findings("ENG-T-ORCH")
    target_f = findings[0]
    rem = RemediationManager(db)
    with pytest.raises(ValueError):
        rem.transition(target_f.finding_id, FindingStatus.RISK_ACCEPTED, actor="lead")

    rem.transition(target_f.finding_id, FindingStatus.RISK_ACCEPTED, actor="lead", exception_expires_at="2020-01-01", comment="Legacy")
    reopened = rem.expire_exceptions("ENG-T-ORCH", now_date="2026-12-27")
    assert target_f.finding_id in reopened

    # Regression detection when a Closed finding reappears
    rem.transition(target_f.finding_id, FindingStatus.REMEDIATED, actor="owner")
    rem.transition(target_f.finding_id, FindingStatus.CLOSED, actor="lead")
    db.save_snapshot(
        "SNAP-CLOSED-BASE",
        "ENG-T-ORCH",
        "closed-baseline",
        db.list_assets("ENG-T-ORCH"),
        db.list_findings("ENG-T-ORCH"),
    )
    s2 = run_assessment(db, paths, "ENG-T-ORCH", profile=ExecutionProfile.PASSIVE, flows=flows, snapshot_label="retest")
    assert s2.regressed_findings >= 1

    # Drift comparison between closed-baseline snapshot and retest snapshot
    drift = compare_snapshots(db.get_snapshot("SNAP-CLOSED-BASE"), db.get_snapshot(s2.snapshot_id))
    assert target_f.finding_id in drift.reappeared_findings
    assert drift.baseline_label != drift.current_label
    assert ZoneType.BIOMETRIC.value == "biometric"
