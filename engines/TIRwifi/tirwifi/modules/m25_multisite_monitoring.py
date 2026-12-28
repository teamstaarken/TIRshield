"""M25: Multi-Site Wireless Security Monitoring (distributed sensors, offline sync, branch comparison)."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx

from ..core.ecosystem import TIREcosystemBridge
from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    ModuleExecutionResult,
    SensorRecord,
    utc_now_iso,
)
from ..core.rbac import hash_operator_secret
from .base import BaseWirelessModule


class MultiSiteMonitoringModule(BaseWirelessModule):
    """M25: Coordinates distributed branch sensors, health monitoring, offline bundle sync, and site comparisons."""

    module_id = "M25"
    module_name = "Multi-Site Wireless Security Monitoring"

    def register_sensor(
        self,
        *,
        sensor_id: str,
        site_id: str,
        site_name: str,
        hostname: str = "",
        os_platform: str = "",
        endpoint_url: str = "",
        api_token: str = "",
        status: str = "online",
        capabilities: dict[str, Any] | None = None,
    ) -> SensorRecord:
        existing = self.storage.get_sensor(sensor_id) if self.storage is not None else None
        token_hash = hash_operator_secret(api_token) if api_token else (existing.api_token_hash if existing else "")
        rec = SensorRecord(
            sensor_id=sensor_id,
            site_id=site_id,
            site_name=site_name,
            hostname=hostname,
            os_platform=os_platform,
            endpoint_url=endpoint_url,
            api_token_hash=token_hash,
            status=status,  # type: ignore[arg-type]
            capabilities=dict(capabilities or {}),
            last_heartbeat=utc_now_iso(),
        )
        if self.storage is not None:
            self.storage.save_sensor(rec)
            self.log_audit("", "sensor_registered", target=rec.sensor_id, details=f"Site={rec.site_id}")
        return rec

    def push_sensor_bundle(
        self,
        *,
        engagement_id: str,
        sensor_id: str,
        server_url: str,
        sensor_token: str = "",
        target_engagement_id: str | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> dict[str, Any]:
        """Push an authenticated M25 sensor telemetry & findings bundle to central TIRwifi dashboard."""
        if self.storage is None:
            raise RuntimeError("Storage is required to export and push sensor bundles.")
        eng = self.storage.get_engagement(engagement_id)
        if eng is None:
            raise KeyError(f"Engagement '{engagement_id}' not found.")
        payload = TIREcosystemBridge.export_engagement_bundle(
            engagement=eng,
            networks=self.storage.list_wireless_networks(engagement_id),
            access_points=self.storage.list_access_points(engagement_id),
            clients=self.storage.list_wireless_clients(engagement_id),
            bluetooth_devices=self.storage.list_bluetooth_devices(engagement_id),
            findings=self.storage.list_findings(engagement_id),
            evidence=self.storage.list_evidence(engagement_id),
        )
        payload["sensor_id"] = sensor_id
        payload["site_id"] = eng.site_id
        payload["site_name"] = eng.location
        payload["target_engagement_id"] = target_engagement_id or engagement_id
        headers = {"Content-Type": "application/json", "X-Sensor-ID": sensor_id}
        if sensor_token:
            headers["Authorization"] = f"Bearer {sensor_token}"
        with httpx.Client(timeout=timeout, transport=transport) as client:
            resp = client.post(f"{server_url.rstrip('/')}/api/v1/sensors/sync", json=payload, headers=headers)
            resp.raise_for_status()
            return dict(resp.json())

    def sync_offline_sensor_bundle(self, *, bundle_path: Path, target_engagement_id: str) -> dict[str, Any]:
        """Ingest an offline sensor assessment bundle into central multi-site database."""
        raw = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        site_id = str(raw.get("engagement", {}).get("site_id") or raw.get("site_id") or "SITE-REMOTE")
        sensor_id = str(raw.get("engagement", {}).get("sensor_id") or raw.get("sensor_id") or f"SNS-{uuid.uuid4().hex[:6].upper()}")

        if self.storage is not None:
            imported = TIREcosystemBridge.import_external_bundle(
                source_tool="tirwifi",
                file_path=bundle_path,
                engagement_id=target_engagement_id,
            )
            if imported:
                self.storage.save_findings(target_engagement_id, imported)
            self.register_sensor(
                sensor_id=sensor_id,
                site_id=site_id,
                site_name=str(raw.get("engagement", {}).get("location", site_id)),
                status="online",
            )
            return {"sensor_id": sensor_id, "site_id": site_id, "imported_findings": len(imported)}
        return {"sensor_id": sensor_id, "site_id": site_id, "imported_findings": 0}

    def run(
        self,
        engagement: EngagementRecord,
        *,
        sync_bundles: list[Path] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        synced: list[dict[str, Any]] = []
        for b in sync_bundles or []:
            synced.append(self.sync_offline_sensor_bundle(bundle_path=b, target_engagement_id=engagement.engagement_id))

        sensors = self.storage.list_sensors() if self.storage else []
        all_engs = self.storage.list_engagements() if self.storage else [engagement]

        branch_rollup: list[dict[str, Any]] = []
        for e in all_engs:
            findings = self.storage.list_findings(e.engagement_id) if self.storage else []
            aps = self.storage.list_access_points(e.engagement_id) if self.storage else []
            alerts = self.storage.list_alerts(e.engagement_id) if self.storage else []
            branch_rollup.append(
                {
                    "engagement_id": e.engagement_id,
                    "site_id": e.site_id,
                    "location": e.location,
                    "ap_count": len(aps),
                    "findings_count": len(findings),
                    "critical_high_count": sum(1 for f in findings if f.severity.value in ("Critical", "High")),
                    "alerts_count": len(alerts),
                }
            )

        sensor_health = {
            "total": len(sensors),
            "online": sum(1 for s in sensors if s.status == "online"),
            "offline": sum(1 for s in sensors if s.status == "offline"),
            "degraded": sum(1 for s in sensors if s.status == "degraded"),
        }

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="multisite_monitoring",
            title="M25 Multi-Site Sensor & Branch Posture Rollup",
            content={"sensor_health": sensor_health, "branches": branch_rollup, "synced": synced},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m25_multisite.json",
        )
        multi_cnt = len(branch_rollup) + len(sensors)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if multi_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=multi_cnt,
            assets_in_scope=multi_cnt,
            assets_eligible=multi_cnt,
            assets_tested=multi_cnt,
            assets_assessed_ok=multi_cnt,
            coverage_pct=100.0 if multi_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            evidence_items=[ev],
            artifacts={"sensor_health": sensor_health, "branches": branch_rollup, "synced_bundles": synced},
            summary=f"Consolidated {len(branch_rollup)} branch engagement(s) and {len(sensors)} sensor(s) ({sensor_health['online']} online).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "multisite_monitor", details=result.summary)
        return result
