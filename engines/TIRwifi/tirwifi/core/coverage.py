"""Centralized Wireless Assessment Coverage & Completeness Engine (M34 / Issue 6)."""

from __future__ import annotations

from typing import Any

from .models import (
    AccessPointRecord,
    BluetoothDeviceRecord,
    CapabilityStatus,
    CoverageAreaRecord,
    EngagementRecord,
    Finding,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    NetworkServiceRecord,
    RFSpectrumObservation,
    WirelessClientRecord,
)


class AssessmentCoverageEngine:
    """Centralized single authoritative module execution & coverage engine (M01..M44)."""

    @staticmethod
    def reconcile_module_result(result: ModuleExecutionResult) -> ModuleExecutionResult:
        """Normalize status, asset counters, missing inputs, and mathematical coverage_pct."""
        res = result.model_copy(deep=False)
        if res.assets_discovered == 0:
            found_from_records = (
                len(res.access_points)
                or len(res.bluetooth_devices)
                or len(res.wireless_clients)
                or len(res.rf_observations)
                or len(res.network_services)
                or res.assets_in_scope
            )
            res.assets_discovered = max(res.assets_in_scope, found_from_records)
        if res.assets_in_scope == 0 and res.assets_discovered > 0:
            res.assets_in_scope = res.assets_discovered
        if res.assets_blocked > 0 and res.assets_tested == 0:
            res.status = ModuleExecutionStatus.BLOCKED
        if res.assets_tested == 0 and res.status == ModuleExecutionStatus.COMPLETED:
            if res.module_id in {"M14", "M15", "M34", "M35", "M44"}:
                if res.assets_in_scope == 0:
                    res.assets_in_scope = max(1, len(res.findings) + len(res.evidence_items))
                    res.assets_discovered = max(res.assets_discovered, res.assets_in_scope)
                res.assets_eligible = res.assets_in_scope
                res.assets_tested = res.assets_in_scope
                res.assets_assessed_ok = res.assets_in_scope
            else:
                res.status = (
                    ModuleExecutionStatus.NOT_TESTED
                    if res.assets_in_scope > 0
                    else ModuleExecutionStatus.NOT_APPLICABLE
                )
        if res.assets_eligible == 0 and res.assets_in_scope > 0 and res.status not in (
            ModuleExecutionStatus.NOT_TESTED,
            ModuleExecutionStatus.NOT_APPLICABLE,
            ModuleExecutionStatus.BLOCKED,
            ModuleExecutionStatus.UNSUPPORTED,
            ModuleExecutionStatus.FAILED,
        ):
            res.assets_eligible = max(
                res.assets_tested,
                res.assets_in_scope - res.assets_blocked - res.assets_unsupported,
            )
        if res.assets_assessed_ok == 0 and res.assets_tested > 0 and res.status in (
            ModuleExecutionStatus.COMPLETED,
            ModuleExecutionStatus.PARTIAL,
        ):
            res.assets_assessed_ok = res.assets_tested
        if res.assets_skipped == 0 and res.assets_in_scope > (
            res.assets_tested + res.assets_blocked + res.assets_unsupported
        ):
            res.assets_skipped = max(
                0,
                res.assets_in_scope - res.assets_tested - res.assets_blocked - res.assets_unsupported,
            )
        if not res.missing_inputs and res.limitations and res.status in (
            ModuleExecutionStatus.PARTIAL,
            ModuleExecutionStatus.NOT_TESTED,
            ModuleExecutionStatus.BLOCKED,
            ModuleExecutionStatus.UNSUPPORTED,
        ):
            res.missing_inputs = list(res.limitations)
        if res.assets_in_scope > 0:
            res.coverage_pct = round(min(100.0, (res.assets_tested / res.assets_in_scope) * 100.0), 1)
        else:
            res.coverage_pct = 0.0
        return res

    @staticmethod
    def build_coverage_report(
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        clients: list[WirelessClientRecord] | None = None,
        rf_observations: list[RFSpectrumObservation] | None = None,
        network_services: list[NetworkServiceRecord] | None = None,
        module_results: list[ModuleExecutionResult] | None = None,
        findings: list[Finding] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        nac_data: dict[str, Any] | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
        capability_matrix: dict[str, CapabilityStatus | str] | None = None,
        has_monitor_capture: bool = False,
        has_sdr_capture: bool = False,
        vlan_tested: bool = False,
        profiles_count: int = 0,
    ) -> dict[str, Any]:
        aps = list(access_points or [])
        bts = list(bluetooth_devices or [])
        cls = list(clients or [])
        rf_obs = list(rf_observations or [])
        svcs = list(network_services or [])
        results = list(module_results or [])
        f_list = list(findings or [])
        iots = list(iot_devices or [])

        # Explicit denominators combine discovered + expected scope inventory
        expected_bssids = {a.bssid.upper() for a in engagement.approved_aps if a.bssid}
        discovered_bssids = {a.bssid.upper() for a in aps if a.bssid}
        ap_denom = max(len(expected_bssids | discovered_bssids), len(aps))

        enterprise_aps = [a for a in aps if "ENTERPRISE" in a.security_mode.upper() or "802.1X" in a.security_mode.upper()]
        eap_denom = len(enterprise_aps) + (1 if (controller_snapshot or {}).get("radius_servers") else 0)
        eap_tested = len(enterprise_aps) if (enterprise_aps or (controller_snapshot or {}).get("radius_servers")) else 0

        fw_assets = sum(1 for a in aps if a.firmware_version) + (1 if controller_snapshot and controller_snapshot.get("firmware_version") else 0)
        fw_denom = ap_denom + (1 if controller_snapshot else 0)

        client_denom = len(cls) + profiles_count

        vlan_targets_cnt = len(engagement.corporate_test_targets) or (1 if engagement.authorized_cidrs else 0)
        vlan_blocked = any(
            getattr(f, "check_id", "") == "M06-VLAN-NON-GUEST-CONTEXT" for f in f_list
        )
        vlan_status = (
            ModuleExecutionStatus.BLOCKED
            if vlan_blocked
            else (
                ModuleExecutionStatus.COMPLETED
                if vlan_tested and vlan_targets_cnt > 0
                else (ModuleExecutionStatus.NOT_TESTED if vlan_targets_cnt > 0 else ModuleExecutionStatus.NOT_APPLICABLE)
            )
        )

        # Missing input tracking
        missing_inputs: list[str] = []
        if not controller_snapshot:
            missing_inputs.append("Controller/AP configuration snapshot not supplied (limits M08/M09/M22/M27/M28/M29 depth).")
        if not has_monitor_capture:
            missing_inputs.append("Raw 802.11 monitor-mode PCAP capture not supplied (limits EAPOL/FT/deauth/client PNL depth).")
        if not has_sdr_capture:
            missing_inputs.append("Dedicated RF spectrum SDR capture not supplied (M17 uses Wi-Fi BSS heuristics only).")
        if profiles_count == 0 and len(cls) == 0:
            missing_inputs.append("Zero wireless client captures or endpoint WLAN profiles supplied (M10/M21 skipped/partial).")
        if not nac_data and not (controller_snapshot or {}).get("nac_policy"):
            missing_inputs.append("NAC / RADIUS / MAB policy export not supplied (M18/M27 limited).")
        if vlan_blocked:
            missing_inputs.append("Assessor connected to Corporate/Non-Guest SSID; reconnect to Guest SSID to verify Guest-to-Corporate isolation.")

        # Reconcile every supplied ModuleExecutionResult first so counters & percentages never disagree
        results = [AssessmentCoverageEngine.reconcile_module_result(r) for r in results]
        results_by_id = {r.module_id: r for r in results}

        # Align M17 RF coverage denominator cleanly with M17 module execution if executed
        m17_res = results_by_id.get("M17")
        rf_in_scope = m17_res.assets_in_scope if m17_res is not None else len(aps)
        rf_tested = m17_res.assets_tested if m17_res is not None else (len(aps) if rf_obs else 0)
        rf_cov = round((rf_tested / rf_in_scope) * 100.0, 1) if rf_in_scope > 0 else 0.0
        rf_status: ModuleExecutionStatus = (
            ModuleExecutionStatus(m17_res.status)
            if m17_res is not None
            else (
                ModuleExecutionStatus.COMPLETED
                if has_sdr_capture
                else (ModuleExecutionStatus.PARTIAL if rf_tested > 0 else ModuleExecutionStatus.UNSUPPORTED)
            )
        )

        # Align M04 Enterprise EAP / RADIUS denominator consistently
        m04_res = results_by_id.get("M04")
        eap_area_in_scope = (
            m04_res.assets_in_scope
            if (m04_res is not None and not ((controller_snapshot or {}).get("radius_servers")))
            else eap_denom
        )
        eap_area_tested = m04_res.assets_tested if (m04_res is not None and not ((controller_snapshot or {}).get("radius_servers"))) else eap_tested

        areas: list[CoverageAreaRecord] = [
            CoverageAreaRecord(
                area="Wi-Fi Access Points",
                assets_found=len(aps),
                assets_discovered=len(aps),
                assets_in_scope=ap_denom,
                assets_eligible=ap_denom,
                assets_tested=len(aps),
                assets_assessed_ok=len(aps),
                coverage_pct=round((len(aps) / ap_denom) * 100.0, 1) if ap_denom else 0.0,
                status=ModuleExecutionStatus.COMPLETED if (aps and has_monitor_capture) else (ModuleExecutionStatus.PARTIAL if aps else ModuleExecutionStatus.NOT_APPLICABLE),
                notes="OS scan + IE inspection" if not has_monitor_capture else "Full PCAP/radio IE coverage",
            ),
            CoverageAreaRecord(
                area="Enterprise EAP / RADIUS",
                assets_found=eap_denom,
                assets_discovered=eap_denom,
                assets_in_scope=eap_area_in_scope,
                assets_eligible=eap_area_in_scope,
                assets_tested=eap_area_tested,
                assets_assessed_ok=eap_area_tested,
                assets_skipped=max(0, eap_area_in_scope - eap_area_tested),
                coverage_pct=round((eap_area_tested / eap_area_in_scope) * 100.0, 1) if eap_area_in_scope else 0.0,
                status=(
                    ModuleExecutionStatus.COMPLETED
                    if ((controller_snapshot or {}).get("radius_servers") and has_monitor_capture)
                    else (
                        ModuleExecutionStatus.PARTIAL
                        if eap_area_tested > 0
                        else (ModuleExecutionStatus.NOT_TESTED if eap_area_in_scope > 0 else ModuleExecutionStatus.NOT_APPLICABLE)
                    )
                ),
                missing_inputs=[] if (controller_snapshot or {}).get("radius_servers") else ["RADIUS / EAP server snapshot"],
            ),
            CoverageAreaRecord(
                area="Firmware & CVE Verification",
                assets_found=fw_assets,
                assets_discovered=fw_denom,
                assets_in_scope=fw_denom,
                assets_eligible=fw_assets,
                assets_tested=fw_assets,
                assets_assessed_ok=fw_assets,
                assets_skipped=max(0, fw_denom - fw_assets),
                coverage_pct=round((fw_assets / fw_denom) * 100.0, 1) if fw_denom else 0.0,
                status=ModuleExecutionStatus.COMPLETED if fw_assets > 0 and fw_assets >= fw_denom else (ModuleExecutionStatus.PARTIAL if fw_assets > 0 else ModuleExecutionStatus.NOT_TESTED if fw_denom > 0 else ModuleExecutionStatus.NOT_APPLICABLE),
                missing_inputs=[] if fw_assets > 0 else ["AP/WLC firmware version inventory (KRACK/CVE checks marked UNVERIFIED)"],
            ),
            CoverageAreaRecord(
                area="Bluetooth / BLE",
                assets_found=len(bts),
                assets_discovered=len(bts),
                assets_in_scope=len(bts),
                assets_eligible=len(bts),
                assets_tested=len(bts),
                assets_assessed_ok=len(bts),
                coverage_pct=100.0 if bts else 0.0,
                status=ModuleExecutionStatus.COMPLETED if bts else ModuleExecutionStatus.NOT_APPLICABLE,
            ),
            CoverageAreaRecord(
                area="Wireless Clients & Profiles",
                assets_found=client_denom,
                assets_discovered=client_denom,
                assets_in_scope=client_denom,
                assets_eligible=client_denom,
                assets_tested=client_denom,
                assets_assessed_ok=client_denom,
                coverage_pct=100.0 if (cls and profiles_count) else (round((client_denom / client_denom) * 100.0, 1) if client_denom else 0.0),
                status=ModuleExecutionStatus.COMPLETED if (cls and profiles_count) else (ModuleExecutionStatus.PARTIAL if client_denom else ModuleExecutionStatus.NOT_APPLICABLE),
                missing_inputs=[] if profiles_count > 0 else ["Saved OS WLAN profiles"],
            ),
            CoverageAreaRecord(
                area="VLAN / Segmentation",
                assets_found=vlan_targets_cnt,
                assets_discovered=vlan_targets_cnt,
                assets_in_scope=vlan_targets_cnt,
                assets_eligible=0 if vlan_blocked else vlan_targets_cnt,
                assets_tested=0 if vlan_blocked else (vlan_targets_cnt if vlan_tested else 0),
                assets_assessed_ok=0 if vlan_blocked else (vlan_targets_cnt if vlan_tested else 0),
                assets_blocked=vlan_targets_cnt if vlan_blocked else 0,
                assets_skipped=0 if vlan_blocked else (0 if vlan_tested else vlan_targets_cnt),
                coverage_pct=0.0 if (vlan_blocked or not vlan_tested or not vlan_targets_cnt) else 100.0,
                status=vlan_status,
                missing_inputs=["Test execution from Guest SSID"] if vlan_blocked else ([] if vlan_tested else ["Active VLAN target validation"]),
            ),
            CoverageAreaRecord(
                area="RF Spectrum & Interference",
                assets_found=len(rf_obs),
                assets_discovered=rf_in_scope,
                assets_in_scope=rf_in_scope,
                assets_eligible=rf_in_scope,
                assets_tested=rf_tested,
                assets_assessed_ok=rf_tested,
                assets_unsupported=0 if has_sdr_capture else (max(0, rf_in_scope - rf_tested)),
                coverage_pct=rf_cov,
                status=rf_status,
                missing_inputs=[] if has_sdr_capture else ["External SDR hardware"],
            ),
            CoverageAreaRecord(
                area="Network Services / IoT",
                assets_found=len(svcs) + len(iots),
                assets_discovered=len(svcs) + len(iots),
                assets_in_scope=len(svcs) + len(iots),
                assets_eligible=len(svcs) + len(iots),
                assets_tested=len(svcs) + len(iots),
                assets_assessed_ok=len(svcs) + len(iots),
                coverage_pct=100.0 if (svcs or iots) else 0.0,
                status=ModuleExecutionStatus.COMPLETED if (svcs or iots) else ModuleExecutionStatus.NOT_APPLICABLE,
            ),
        ]

        total_in_scope = sum(a.assets_in_scope for a in areas)
        total_tested = sum(a.assets_tested for a in areas)
        applicable_areas = [a for a in areas if a.status != ModuleExecutionStatus.NOT_APPLICABLE]
        overall_cov = (
            round(sum(a.coverage_pct for a in applicable_areas) / len(applicable_areas), 1)
            if applicable_areas
            else 0.0
        )

        # Module status tally
        status_counts: dict[str, int] = {s.value: 0 for s in ModuleExecutionStatus}
        module_statuses: list[dict[str, Any]] = []
        for r in results:
            st = r.status.value if isinstance(r.status, ModuleExecutionStatus) else str(r.status)
            status_counts[st] = status_counts.get(st, 0) + 1
            module_statuses.append(
                {
                    "module_id": r.module_id,
                    "module_name": r.module_name,
                    "status": st,
                    "assets_discovered": r.assets_discovered,
                    "assets_in_scope": r.assets_in_scope,
                    "assets_eligible": r.assets_eligible,
                    "assets_tested": r.assets_tested,
                    "assets_assessed_ok": r.assets_assessed_ok,
                    "assets_skipped": r.assets_skipped,
                    "assets_blocked": r.assets_blocked,
                    "assets_unsupported": r.assets_unsupported,
                    "missing_inputs": list(r.missing_inputs or r.limitations),
                    "coverage_pct": r.coverage_pct,
                    "reason": r.execution_reason or r.summary,
                }
            )

        caps_clean = {
            str(k): (v.value if isinstance(v, CapabilityStatus) else str(v))
            for k, v in (capability_matrix or {}).items()
        }

        return {
            "overall_coverage_pct": overall_cov,
            "total_assets_in_scope": total_in_scope,
            "total_assets_tested": total_tested,
            "areas": [a.model_dump(mode="json") for a in areas],
            "module_status_counts": status_counts,
            "module_statuses": module_statuses,
            "hardware_capabilities": caps_clean,
            "missing_inputs": missing_inputs,
        }
