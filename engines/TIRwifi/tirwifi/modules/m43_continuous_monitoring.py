"""M43: Continuous Wireless Monitoring & Alerting Module (sweeps, impersonation, device deltas, alerts & correlation)."""

from __future__ import annotations

import time
from typing import Any

from ..core.alerting import AlertDispatcher
from ..core.lifecycle import FindingLifecycleEngine
from ..core.models import (
    AccessPointRecord,
    AlertRecord,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    ModuleExecutionResult,
    ModuleExecutionStatus,
)
from .base import BaseWirelessModule
from .m02_rogue_ap import RogueAPDetectionModule
from .m11_monitoring import WirelessMonitoringModule
from .m42_config_drift import WirelessConfigDriftModule


class ContinuousMonitoringAlertModule(BaseWirelessModule):
    """M43: Unifies rogue/impersonation/security/device-delta/deauth/config-drift monitoring & historical alert dispatch."""

    module_id = "M43"
    module_name = "Continuous Wireless Monitoring & Alerting"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        current_aps: list[AccessPointRecord] | None = None,
        baseline_aps: list[AccessPointRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        baseline_bt_addresses: list[str] | None = None,
        deauth_events: list[dict[str, Any]] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
        alert_config: dict[str, Any] | None = None,
        deauth_threshold: int = 10,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        cur_aps = list(current_aps or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        cur_bts = list(bluetooth_devices or (self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else []))

        m02 = RogueAPDetectionModule(self.storage, self.compliance).run(engagement, access_points=cur_aps)
        m11 = WirelessMonitoringModule(self.storage, self.compliance).run(
            engagement,
            current_aps=cur_aps,
            baseline_aps=baseline_aps,
            deauth_events=deauth_events,
            deauth_threshold=deauth_threshold,
        )
        m42 = (
            WirelessConfigDriftModule(self.storage, self.compliance).run(
                engagement,
                access_points=cur_aps,
                controller_snapshot=controller_snapshot,
                baseline_snapshot=baseline_snapshot,
            )
            if baseline_snapshot is not None
            else None
        )

        # New Bluetooth peripheral detection relative to historical baseline addresses
        alerts: list[AlertRecord] = list(m02.alerts) + list(m11.alerts)
        new_bt_addrs: list[str] = []
        if baseline_bt_addresses is not None:
            known_bt = {a.upper() for a in baseline_bt_addresses}
            new_bt_addrs = [b.address for b in cur_bts if b.address.upper() not in known_bt]
            if new_bt_addrs:
                alerts.append(
                    AlertRecord(
                        alert_id=f"ALT-BT-NEW-{len(alerts)+1}",
                        engagement_id=engagement.engagement_id,
                        alert_type="new_bluetooth_devices",
                        severity="Low",  # type: ignore[arg-type]
                        classification="observed_anomaly",
                        affected_asset=f"{len(new_bt_addrs)} new BT device(s)",
                        site_id=engagement.site_id,
                        message=f"Detected {len(new_bt_addrs)} new Bluetooth peripheral(s) not present in baseline.",
                    )
                )

        if alert_config and alerts:
            AlertDispatcher.dispatch(alerts, alert_config)

        merged_findings = FindingLifecycleEngine.deduplicate_and_assign_ids(
            list(m02.findings) + list(m11.findings) + (list(m42.findings) if m42 else [])
        )
        for f in merged_findings:
            f.module_id = self.module_id

        scope_cnt = len(cur_aps) + len(cur_bts) + len(deauth_events or [])
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="continuous_monitoring_rollup",
            title="M43 Continuous Wireless Monitoring & Historical Alert Stream",
            content={
                "aps_monitored": len(cur_aps),
                "bt_monitored": len(cur_bts),
                "new_bt_devices": len(new_bt_addrs),
                "alerts_count": len(alerts),
                "drift_included": m42 is not None,
            },
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            evidence_level=EvidenceLevel.E1,
            filename_hint="m43_continuous_monitoring.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED if scope_cnt > 0 else ModuleExecutionStatus.NOT_APPLICABLE,
            assets_discovered=scope_cnt,
            assets_in_scope=scope_cnt,
            assets_eligible=scope_cnt,
            assets_tested=scope_cnt,
            assets_assessed_ok=scope_cnt,
            coverage_pct=100.0 if scope_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            findings=merged_findings,
            alerts=alerts,
            evidence_items=[ev],
            artifacts={"new_bt_addresses": new_bt_addrs, "alerts_dispatched": len(alerts)},
            summary=f"Continuous monitoring evaluated {scope_cnt} asset/event signal(s): {len(alerts)} alert(s), {len(merged_findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "continuous_monitoring_run", details=res.summary)
        return res
