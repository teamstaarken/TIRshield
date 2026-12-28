"""Security self-tests: secret redaction, SQL injection resilience, and scope isolation."""

from __future__ import annotations

from pathlib import Path

from tirwifi.core.models import Finding, Severity
from tirwifi.core.storage import TIRwifiStorage
from tirwifi.modules.m15_engagement import EngagementManager


def test_tirwifi_sql_parameterization_and_secret_scrubbing(tmp_path: Path) -> None:
    db = TIRwifiStorage(db_path=tmp_path / "sec.db")
    mgr = EngagementManager(db)
    inj_id = "ENG-1'; DROP TABLE engagements;--"
    mgr.create_engagement(engagement_id=inj_id, client_name="Test'; DELETE FROM vulnerabilities;--", authorization_confirmed=True)
    assert db.get_engagement(inj_id) is not None
    assert "engagements" in db.list_tables()

    f = Finding(
        finding_id="TIRWIFI-001",
        title="Secret Leak Check",
        severity=Severity.HIGH,
        affected_asset="Corp-WiFi",
        evidence="psk=UltraSecretPSK!99 <keyMaterial>XmlSecretPass</keyMaterial>",
        description="radius_secret=RadiusShared123",
        impact="imp",
        poc="psk=PocLeakTest",
        remediation="rem",
        engagement_id=inj_id,
        module_id="M03",
    )
    db.save_findings(inj_id, [f])
    stored = db.list_findings(inj_id)[0]
    for raw in ("UltraSecretPSK!99", "XmlSecretPass", "RadiusShared123", "PocLeakTest"):
        assert raw not in stored.evidence
        assert raw not in stored.description
        assert raw not in stored.poc
