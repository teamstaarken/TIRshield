"""M34: Wireless Assessment Coverage & Completeness Engine Module."""

from __future__ import annotations

import time
from typing import Any

from ..core.coverage import AssessmentCoverageEngine
from ..core.models import (
    AccessPointRecord,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    NetworkServiceRecord,
    RFSpectrumObservation,
    WirelessClientRecord,
)
from ..hardware.capabilities import CapabilityDetector
from .base import BaseWirelessModule


class AssessmentCoverageModule(BaseWirelessModule):
    """M34: Records explicit denominator asset coverage, module states, missing inputs & hardware limits."""

    module_id = "M34"
    module_name = "Wireless Assessment Coverage & Completeness Engine"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        clients: list[WirelessClientRecord] | None = None,
        rf_observations: list[RFSpectrumObservation] | None = None,
        network_services: list[NetworkServiceRecord] | None = None,
        module_results: list[ModuleExecutionResult] | None = None,
        findings: list[Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        nac_data: dict[str, Any] | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
        has_monitor_capture: bool = False,
        has_sdr_capture: bool = False,
        vlan_tested: bool = False,
        profiles_count: int = 0,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        bts = list(bluetooth_devices or (self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else []))
        cls = list(clients or (self.storage.list_wireless_clients(engagement.engagement_id) if self.storage else []))
        rf_obs = list(rf_observations or (self.storage.list_rf_observations(engagement.engagement_id) if self.storage else []))
        svcs = list(network_services or (self.storage.list_network_services(engagement.engagement_id) if self.storage else []))

        caps = CapabilityDetector().detect_all().get("global_feature_matrix", {})
        cov = AssessmentCoverageEngine.build_coverage_report(
            engagement,
            access_points=aps,
            bluetooth_devices=bts,
            clients=cls,
            rf_observations=rf_obs,
            network_services=svcs,
            module_results=module_results,
            findings=findings,
            controller_snapshot=controller_snapshot,
            nac_data=nac_data,
            iot_devices=iot_devices,
            capability_matrix=caps,
            has_monitor_capture=has_monitor_capture,
            has_sdr_capture=has_sdr_capture,
            vlan_tested=vlan_tested,
            profiles_count=profiles_count,
        )
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="assessment_coverage_report",
            title="M34 Assessment Coverage, Completeness & Capability Gap Report",
            content=cov,
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m34_coverage_report.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED,
            assets_in_scope=int(cov["total_assets_in_scope"]),
            assets_tested=int(cov["total_assets_tested"]),
            coverage_pct=float(cov["overall_coverage_pct"]),
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            evidence_items=[ev],
            artifacts=cov,
            summary=(
                f"Computed coverage: {cov['overall_coverage_pct']}% overall "
                f"({cov['total_assets_tested']}/{cov['total_assets_in_scope']} scoped assets); "
                f"{len(cov['missing_inputs'])} gap(s) documented."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "coverage_audit", details=res.summary)
        return res
