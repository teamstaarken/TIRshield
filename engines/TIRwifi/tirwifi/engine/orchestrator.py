"""End-to-end wireless assessment orchestrator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..controllers.api_clients import LiveControllerAPIClient
from ..controllers.base import WirelessControllerClient
from ..core.models import (
    AccessPointRecord,
    AssessmentAccessMode,
    AuditLogEntry,
    BluetoothDeviceRecord,
    EngagementRecord,
    ModuleExecutionResult,
)
from ..core.storage import TIRwifiStorage
from ..hardware.network_probe import collect_full_network_context
from ..modules.m13_pentest_validation import PentestValidationModule
from ..modules.m14_reporting import ReportingEvidenceModule
from ..modules.m15_engagement import EngagementManager
from .autodiscovery import NetworkAutoDiscoveryEngine, NetworkChangeDetector


class AssessmentOrchestrator:
    """Coordinates full authorized wireless assessments (M01..M25) and reporting."""

    def __init__(self, storage: TIRwifiStorage | None = None) -> None:
        self.storage = storage or TIRwifiStorage()

    def run_full_assessment(
        self,
        engagement: EngagementRecord,
        *,
        capture_path: Path | None = None,
        bt_capture_path: Path | None = None,
        controller_path: Path | None = None,
        client_profile_paths: list[Path] | None = None,
        psk_audit_inputs: dict[str, str] | None = None,
        vlan_targets: list[str] | None = None,
        gateway_ip: str | None = None,
        internal_dns_names: list[str] | None = None,
        peer_guest_ip: str | None = None,
        isolated_sim_endpoint: tuple[str, int] | None = None,
        nac_data: dict[str, Any] | None = None,
        services_telemetry: dict[str, Any] | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
        spectrum_capture_path: Path | None = None,
        dhcp_nac_corroborated_bssids: list[str] | None = None,
        active_confirmed: bool = False,
        require_formal_auth_record: bool = False,
        live_scan: bool = False,
        preloaded_aps: list[AccessPointRecord] | None = None,
        preloaded_bt: list[BluetoothDeviceRecord] | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
        custom_benchmark_path: Path | None = None,
        output_dir: Path | None = None,
        report_formats: list[str] | None = None,
        stop_file: Path | None = None,
    ) -> dict[str, Any]:
        controller_snap = (
            WirelessControllerClient.load_controller_snapshot(controller_path)
            if controller_path is not None
            else None
        )
        if controller_snap:
            existing = {a.bssid: a for a in engagement.approved_aps}
            for ap in controller_snap.get("managed_aps", []):
                existing.setdefault(ap.bssid, ap)
            engagement.approved_aps = list(existing.values())
            self.storage.save_engagement(engagement)

        val_res: ModuleExecutionResult = PentestValidationModule(self.storage).run(
            engagement,
            capture_path=capture_path,
            bt_capture_path=bt_capture_path,
            controller_snapshot=controller_snap,
            client_profile_paths=client_profile_paths,
            psk_audit_inputs=psk_audit_inputs,
            vlan_targets=vlan_targets,
            gateway_ip=gateway_ip,
            internal_dns_names=internal_dns_names,
            peer_guest_ip=peer_guest_ip,
            isolated_sim_endpoint=isolated_sim_endpoint,
            nac_data=nac_data,
            services_telemetry=services_telemetry,
            iot_devices=iot_devices,
            spectrum_capture_path=spectrum_capture_path,
            dhcp_nac_corroborated_bssids=dhcp_nac_corroborated_bssids,
            active_confirmed=active_confirmed,
            require_formal_auth_record=require_formal_auth_record,
            live_scan=live_scan,
            preloaded_aps=preloaded_aps,
            preloaded_bt=preloaded_bt,
            baseline_snapshot=baseline_snapshot,
            custom_benchmark_path=custom_benchmark_path,
            stop_file=stop_file,
        )

        reports: dict[str, str] = {}
        if output_dir is not None:
            rep_res = ReportingEvidenceModule(self.storage).run(
                engagement,
                output_dir=output_dir,
                formats=report_formats or ["html", "json", "csv", "pdf"],
            )
            reports = rep_res.artifacts

        return {"validation": val_res, "reports": reports}

    def run_auto_assessment(
        self,
        *,
        engagement_id: str | None = None,
        capture_path: Path | None = None,
        bt_capture_path: Path | None = None,
        controller_path: Path | None = None,
        baseline_snapshot: dict[str, Any] | None = None,
        custom_benchmark_path: Path | None = None,
        client_profile_paths: list[Path] | None = None,
        output_dir: Path | None = None,
        report_formats: list[str] | None = None,
        active_confirmed: bool = False,
        live_scan: bool = True,
        preloaded_aps: list[AccessPointRecord] | None = None,
        preloaded_bt: list[BluetoothDeviceRecord] | None = None,
        host_context_override: dict[str, Any] | None = None,
        post_host_context_override: dict[str, Any] | None = None,
        capabilities_override: dict[str, Any] | None = None,
        stop_file: Path | None = None,
    ) -> dict[str, Any]:
        """Full 8-step network-aware autonomous assessment with preflight, vault retrieval & continuity check."""
        auto = NetworkAutoDiscoveryEngine(self.storage)
        engagement = self.storage.get_engagement(engagement_id) if engagement_id else None

        controller_snap = (
            WirelessControllerClient.load_controller_snapshot(controller_path)
            if controller_path is not None
            else None
        )

        # Steps 1-6: Auto-discover network/hardware, match profile, validate access & build M01..M35 plan
        plan, profile = auto.run_preflight(
            engagement=engagement,
            host_context_override=host_context_override,
            capabilities_override=capabilities_override,
            preloaded_aps=preloaded_aps,
            live_wifi_scan=live_scan and capture_path is None,
            capture_path=capture_path,
            bt_capture_path=bt_capture_path,
            controller_snapshot=controller_snap,
            client_profile_paths=client_profile_paths,
            active_confirmed=active_confirmed,
        )

        # Pull API controller snapshot automatically via vault token when profile has controller_url
        if controller_snap is None and profile.controller_url and profile.authorization_verified:
            for cand_ref in ("controller_api_token", "api_token", f"{profile.controller_vendor}_api_token"):
                sec = auto.profiles.retrieve_credential(profile.profile_id, cand_ref)
                if sec and sec[1]:
                    try:
                        controller_snap = LiveControllerAPIClient(
                            vendor=profile.controller_vendor or "cisco",
                            base_url=profile.controller_url,
                            api_token=sec[1],
                        ).fetch_snapshot()
                        break
                    except Exception:
                        pass

        # Resolve or create engagement anchored cleanly to the matched/provisional profile
        if engagement is None:
            eid = engagement_id or profile.engagement_id or f"ENG-AUTO-{profile.profile_id[-8:]}"
            engagement = self.storage.get_engagement(eid)
            if engagement is None:
                mgr = EngagementManager(self.storage)
                eng_corp = list(profile.corporate_ssids or ([profile.ssid] if profile.ssid and profile.scope_type != "guest" else []))
                eng_guest = list(profile.guest_ssids or ([profile.ssid] if profile.ssid and profile.scope_type == "guest" else []))
                # Do not treat unverified local/Hyper-V/WSL host subnets as Authorized CIDRs/Targets
                eng_cidrs = list(profile.vlan_cidrs) if profile.authorization_verified else []
                eng_targets = list(profile.vlan_targets) if profile.authorization_verified else []
                engagement = mgr.create_engagement(
                    engagement_id=eid,
                    client_name=profile.profile_name.replace("Provisional: ", ""),
                    project_name=f"Auto-Discovered Wireless Assessment ({profile.ssid or 'Local Network'})",
                    corporate_ssids=eng_corp,
                    guest_ssids=eng_guest,
                    authorized_ssids=profile.authorized_ssids,
                    authorized_cidrs=eng_cidrs,
                    corporate_test_targets=eng_targets,
                    client_authorization_ref=profile.authorization_ref if profile.authorization_verified else "",
                    authorization_confirmed=profile.authorization_verified,
                )
        if profile.approved_aps:
            existing = {a.bssid: a for a in engagement.approved_aps}
            for ap in profile.approved_aps:
                existing.setdefault(ap.bssid, ap)
            engagement.approved_aps = list(existing.values())
            self.storage.save_engagement(engagement)

        # Enforce passive engagement readiness on Mode 1 so provisional discovery runs cleanly without active testing
        if not engagement.authorization_confirmed and plan.selected_access_mode == AssessmentAccessMode.MODE_1_PASSIVE:
            engagement.authorization_confirmed = True
            self.storage.save_engagement(engagement)
            provisional_passive_only = True
        else:
            provisional_passive_only = False

        # Gate active VLAN testing strictly to Mode 2/3 AND verified explicit authorization (never on Mode 1)
        allow_vlan = (
            plan.selected_access_mode == AssessmentAccessMode.MODE_3_ADVANCED
            and not provisional_passive_only
            and bool(profile.vlan_targets or engagement.corporate_test_targets)
            and any(m.module_id == "M06" for m in plan.selected_modules)
        )
        vlan_targets = (profile.vlan_targets or engagement.corporate_test_targets) if allow_vlan else None

        # Step 7: Execute selected assessment pipeline & verify network continuity
        val_res: ModuleExecutionResult = PentestValidationModule(self.storage).run(
            engagement,
            capture_path=capture_path,
            bt_capture_path=bt_capture_path,
            controller_snapshot=controller_snap,
            client_profile_paths=client_profile_paths,
            vlan_targets=vlan_targets,
            active_confirmed=allow_vlan and active_confirmed,
            require_formal_auth_record=bool(vlan_targets),
            live_scan=live_scan and capture_path is None,
            preloaded_aps=preloaded_aps,
            preloaded_bt=preloaded_bt,
            baseline_snapshot=baseline_snapshot,
            custom_benchmark_path=custom_benchmark_path,
            stop_file=stop_file,
        )

        # Check mid-run Network Change / Continuity Event
        post_ctx = (
            dict(post_host_context_override)
            if post_host_context_override is not None
            else (dict(host_context_override) if host_context_override is not None else collect_full_network_context(allow_subprocess=True))
        )
        continuity = NetworkChangeDetector.compare_contexts(
            plan.host_context,
            post_ctx,
            active_tests_running=bool(allow_vlan),
        )
        if continuity.changed:
            self.storage.append_audit_log(
                AuditLogEntry(
                    engagement_id=engagement.engagement_id,
                    action="network_change_continuity",
                    module_id="M13",
                    target=continuity.current_ssid or continuity.current_signature,
                    status="PAUSED",
                    details=f"{continuity.action_taken}: {'; '.join(continuity.changes)}",
                )
            )
            plan.warnings.append(f"Network transition detected during run ({'; '.join(continuity.changes)}); revalidation required.")

        # Restore unverified status on provisional engagements so DB stays strictly accurate
        if provisional_passive_only:
            engagement.authorization_confirmed = False
            self.storage.save_engagement(engagement)

        # Step 8: Generate reports reflecting preflight plan, access mode & coverage
        reports: dict[str, str] = {}
        if output_dir is not None:
            rep_res = ReportingEvidenceModule(self.storage).run(
                engagement,
                output_dir=output_dir,
                formats=report_formats or ["html", "json", "csv", "pdf"],
            )
            reports = rep_res.artifacts

        return {
            "preflight": plan,
            "profile": profile,
            "continuity": continuity,
            "validation": val_res,
            "reports": reports,
        }
