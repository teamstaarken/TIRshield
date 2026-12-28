"""Shared pytest fixtures for TIRwifi unit, integration, controlled lab, and security tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from tirwifi.core.storage import TIRwifiStorage
from tirwifi.modules.m15_engagement import EngagementManager


@pytest.fixture()
def temp_storage(tmp_path: Path) -> TIRwifiStorage:
    return TIRwifiStorage(db_path=tmp_path / "tirwifi_test.db")


@pytest.fixture()
def authorized_engagement(temp_storage: TIRwifiStorage, tmp_path: Path):
    mgr = EngagementManager(temp_storage)
    eng = mgr.create_engagement(
        engagement_id="ENG-TEST-001",
        client_name="Staarken Test Bank",
        project_name="Branch Wireless VAPT",
        assessor_name="QA Security Lead",
        authorized_ssids=["Corp-WiFi", "Guest-WiFi"],
        corporate_ssids=["Corp-WiFi"],
        guest_ssids=["Guest-WiFi"],
        authorized_cidrs=["127.0.0.1/32", "10.0.0.0/8"],
        authorization_confirmed=True,
        evidence_directory=str(tmp_path / "evidence"),
    )
    eng.permitted_tests.extend(["vlan_isolation", "controlled_evil_twin_simulation"])
    temp_storage.save_engagement(eng)
    return eng
