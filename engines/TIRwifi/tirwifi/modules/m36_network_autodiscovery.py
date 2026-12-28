"""M36: Intelligent Network Auto-Discovery & Configuration Module."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    ModuleExecutionResult,
    ModuleExecutionStatus,
)
from ..engine.autodiscovery import NetworkAutoDiscoveryEngine, NetworkChangeDetector
from .base import BaseWirelessModule


class IntelligentAutoDiscoveryModule(BaseWirelessModule):
    """M36: Auto-detects network/adapter/profile context, credential refs, network transitions, and execution plan."""

    module_id = "M36"
    module_name = "Intelligent Network Auto-Discovery & Configuration"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        host_context_override: dict[str, Any] | None = None,
        capabilities_override: dict[str, Any] | None = None,
        preloaded_aps: list[AccessPointRecord] | None = None,
        previous_context: dict[str, Any] | None = None,
        live_wifi_scan: bool = False,
        capture_path: Path | None = None,
        bt_capture_path: Path | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        client_profile_paths: list[Path] | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        engine = NetworkAutoDiscoveryEngine(storage=self.storage)
        plan, profile = engine.run_preflight(
            engagement=engagement,
            host_context_override=host_context_override,
            capabilities_override=capabilities_override,
            preloaded_aps=preloaded_aps,
            live_wifi_scan=live_wifi_scan,
            capture_path=capture_path,
            bt_capture_path=bt_capture_path,
            controller_snapshot=controller_snapshot,
            client_profile_paths=client_profile_paths,
            active_confirmed=active_confirmed,
            create_provisional_profile=True,
        )

        host_ctx = dict(plan.host_context)
        change_event = (
            NetworkChangeDetector.compare_contexts(previous_context, host_ctx, active_tests_running=False)
            if previous_context is not None
            else None
        )
        detected_caps = dict(plan.hardware_capabilities)
        avail_creds = engine.profiles.available_credential_refs(profile)
        scope_cnt = 1 + len(plan.selected_modules) + len(plan.skipped_or_blocked_modules)
        tested_cnt = 1 + len(plan.selected_modules)

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="network_autodiscovery_preflight",
            title="M36 Intelligent Network Auto-Discovery & Preflight Plan",
            content={
                "ssid": host_ctx.get("ssid", ""),
                "bssid": host_ctx.get("bssid", ""),
                "gateway": host_ctx.get("ip_configuration", {}).get("default_gateways", []),
                "matched_profile_id": profile.profile_id,
                "profile_name": profile.profile_name,
                "authorization_verified": profile.authorization_verified,
                "selected_access_mode": plan.selected_access_mode.value,
                "credential_refs_available": avail_creds,
                "hardware_capabilities": detected_caps,
                "selected_modules_count": len(plan.selected_modules),
                "deferred_modules_count": len(plan.skipped_or_blocked_modules),
                "network_changed": bool(change_event and change_event.changed),
            },
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            evidence_level=EvidenceLevel.E1,
            filename_hint="m36_network_autodiscovery.json",
        )

        missing: list[str] = []
        if not profile.authorization_verified:
            missing.append("Verified client authorization on matched network profile")
        if not avail_creds and not controller_snapshot:
            missing.append("Vault credentials for controller/API access")

        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED if profile.authorization_verified else ModuleExecutionStatus.PARTIAL,
            assets_discovered=scope_cnt,
            assets_in_scope=scope_cnt,
            assets_eligible=tested_cnt,
            assets_tested=tested_cnt,
            assets_assessed_ok=tested_cnt,
            assets_skipped=len(plan.skipped_or_blocked_modules),
            coverage_pct=round((tested_cnt / max(1, scope_cnt)) * 100.0, 1),
            missing_inputs=missing,
            execution_reason=plan.access_mode_reason,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            evidence_items=[ev],
            artifacts={
                "preflight_plan": plan.model_dump(mode="json"),
                "profile": profile.model_dump(mode="json"),
                "network_change": change_event.model_dump(mode="json") if change_event else None,
            },
            summary=(
                f"Auto-discovered SSID='{host_ctx.get('ssid') or 'Unknown'}', matched profile '{profile.profile_name}' "
                f"({plan.selected_access_mode.value}), planned {len(plan.selected_modules)} active module(s)."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "intelligent_autodiscovery", details=res.summary)
        return res
