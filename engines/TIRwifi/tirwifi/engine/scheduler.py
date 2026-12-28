"""Scheduled authorized wireless monitoring, real-time alert dispatch, and daemon service templates."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any

from ..core.alerting import AlertDispatcher
from ..core.models import AccessPointRecord, AuditLogEntry, EngagementRecord
from ..core.safety import SafetyGuard
from ..core.storage import TIRwifiStorage
from ..hardware.network_probe import collect_full_network_context
from ..modules.m01_discovery import WirelessDiscoveryModule
from ..modules.m02_rogue_ap import RogueAPDetectionModule
from ..modules.m11_monitoring import WirelessMonitoringModule
from .autodiscovery import NetworkChangeDetector


class ScheduledMonitorRunner:
    """Executes scheduled authorized passive sweeps, baseline drift alerts, and real-time alert dispatch."""

    def __init__(self, storage: TIRwifiStorage | None = None) -> None:
        self.storage = storage or TIRwifiStorage()

    def run_cycles(
        self,
        engagement: EngagementRecord,
        *,
        cycles: int = 1,
        interval_sec: float = 0.0,
        capture_path: Path | None = None,
        live_scan: bool = True,
        preloaded_aps: list[AccessPointRecord] | None = None,
        deauth_threshold: int = 10,
        stop_file: Path | None = None,
        alert_config: dict[str, Any] | None = None,
        stop_event: threading.Event | None = None,
        abort_on_network_change: bool = True,
        cycle_contexts_override: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        guard = SafetyGuard(engagement, stop_file=stop_file)
        guard.assert_authorized(active_test=False)
        guard.assert_within_testing_window()

        initial_ctx = (
            dict(cycle_contexts_override[0])
            if cycle_contexts_override
            else (collect_full_network_context(allow_subprocess=False) if not live_scan else collect_full_network_context(allow_subprocess=True))
        )
        summaries: list[dict[str, Any]] = []
        total = max(1, cycles)
        for idx in range(total):
            if stop_event is not None and stop_event.is_set():
                break
            guard.check_stop_procedure()

            cur_ctx = (
                dict(cycle_contexts_override[min(idx, len(cycle_contexts_override) - 1)])
                if cycle_contexts_override
                else (collect_full_network_context(allow_subprocess=False) if not live_scan else collect_full_network_context(allow_subprocess=True))
            )
            net_ev = NetworkChangeDetector.compare_contexts(initial_ctx, cur_ctx, active_tests_running=False)
            if net_ev.changed and abort_on_network_change:
                self.storage.append_audit_log(
                    AuditLogEntry(
                        engagement_id=engagement.engagement_id,
                        action="monitor_paused_network_change",
                        module_id="M11",
                        target=net_ev.current_ssid or net_ev.current_signature,
                        status="PAUSED",
                        details="; ".join(net_ev.changes),
                    )
                )
                summaries.append(
                    {
                        "cycle": idx + 1,
                        "paused_due_to_network_change": True,
                        "network_change": net_ev.model_dump(mode="json"),
                    }
                )
                break

            baseline = self.storage.list_access_points(engagement.engagement_id)
            m01 = WirelessDiscoveryModule(self.storage).run(
                engagement,
                capture_path=capture_path,
                live_scan=live_scan,
                preloaded_aps=preloaded_aps,
            )
            m02 = RogueAPDetectionModule(self.storage).run(
                engagement,
                access_points=m01.access_points,
            )
            m11 = WirelessMonitoringModule(self.storage).run(
                engagement,
                current_aps=m01.access_points,
                baseline_aps=baseline,
                deauth_events=m01.artifacts.get("deauth_events"),
                deauth_threshold=deauth_threshold,
            )
            all_alerts = list(m02.alerts) + list(m11.alerts)
            dispatch_res = AlertDispatcher.dispatch(all_alerts, alert_config) if alert_config else {}
            summaries.append(
                {
                    "cycle": idx + 1,
                    "aps_observed": len(m01.access_points),
                    "rogue_findings": len(m02.findings),
                    "alerts": len(all_alerts),
                    "alerts_unsuppressed": sum(1 for a in all_alerts if not a.suppressed),
                    "dispatch": dispatch_res,
                }
            )
            if idx + 1 < total and interval_sec > 0:
                if stop_event is not None:
                    if stop_event.wait(interval_sec):
                        break
                else:
                    time.sleep(interval_sec)
        return summaries

    def run_daemon(
        self,
        engagement: EngagementRecord,
        *,
        interval_sec: float = 60.0,
        max_cycles: int | None = None,
        stop_event: threading.Event | None = None,
        alert_config: dict[str, Any] | None = None,
        deauth_threshold: int = 10,
        live_scan: bool = True,
        preloaded_aps: list[AccessPointRecord] | None = None,
    ) -> list[dict[str, Any]]:
        """Run background scheduled sweeps until `max_cycles` or `stop_event` signals exit."""
        ev = stop_event or threading.Event()
        cycles = max_cycles if max_cycles is not None else 10_000_000
        return self.run_cycles(
            engagement,
            cycles=cycles,
            interval_sec=interval_sec,
            live_scan=live_scan,
            preloaded_aps=preloaded_aps,
            deauth_threshold=deauth_threshold,
            alert_config=alert_config,
            stop_event=ev,
        )

    @staticmethod
    def generate_service_template(
        *,
        target_os: str,
        engagement_id: str,
        interval_minutes: int = 15,
    ) -> str:
        """Generate ready-to-deploy systemd timer (Linux) or Task Scheduler XML (Windows)."""
        os_l = target_os.strip().lower()
        if os_l in ("linux", "systemd"):
            return (
                "[Unit]\nDescription=TIRwifi Scheduled Passive Monitoring\n\n"
                "[Service]\nType=oneshot\n"
                f"ExecStart=tirwifi monitor run --engagement-id {engagement_id} --cycles 1\n\n"
                "[Install]\nWantedBy=multi-user.target\n"
                f"# Schedule timer: OnCalendar=*:0/{max(1, interval_minutes)}\n"
            )
        return (
            f"<!-- Windows Task Scheduler Trigger (Every {max(1, interval_minutes)} min) -->\n"
            f'schtasks /Create /SC MINUTE /MO {max(1, interval_minutes)} /TN "TIRwifi_{engagement_id}" '
            f'/TR "tirwifi monitor run --engagement-id {engagement_id} --cycles 1" /F\n'
        )
