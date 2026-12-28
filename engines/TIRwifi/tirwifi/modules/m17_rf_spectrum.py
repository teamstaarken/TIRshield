"""M17: RF Spectrum & Wireless Interference Analysis (explicitly gates non-Wi-Fi SDR hardware)."""

from __future__ import annotations

import time
from collections import Counter
from pathlib import Path
from typing import Any

from ..core.models import (
    AccessPointRecord,
    Band,
    CapabilityStatus,
    DetectionMethod,
    EngagementRecord,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    RFSpectrumObservation,
    Severity,
)
from ..hardware.spectrum_adapter import detect_spectrum_hardware, load_spectrum_file, run_live_rtl_power_sweep
from .base import BaseWirelessModule


class RFSpectrumModule(BaseWirelessModule):
    """M17: Analyzes channel congestion, co/adjacent-channel overlap, coverage dead-zones, and spectrum sensor data."""

    module_id = "M17"
    module_name = "RF Spectrum & Wireless Interference Analysis"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        spectrum_capture_path: Path | None = None,
        has_spectrum_hardware: bool = False,
        baseline_rf: list[RFSpectrumObservation] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        observations: list[RFSpectrumObservation] = []
        limitations: list[str] = []

        if spectrum_capture_path and Path(spectrum_capture_path).exists():
            observations.extend(
                load_spectrum_file(Path(spectrum_capture_path), engagement_id=engagement.engagement_id)
            )
            has_spectrum_hardware = True
        elif has_spectrum_hardware:
            hw = detect_spectrum_hardware()
            if hw["available"] and "rtl_power" in hw.get("tools_found", []):
                try:
                    observations.extend(run_live_rtl_power_sweep(engagement_id=engagement.engagement_id))
                except Exception as exc:
                    limitations.append(f"Live SDR sweep fallback to Wi-Fi heuristic: {exc}")
                    has_spectrum_hardware = False
            else:
                limitations.append("Requested SDR hardware was not detected locally (REQUIRES_EXTERNAL_HARDWARE); falling back to Wi-Fi heuristic.")
                has_spectrum_hardware = False

        if not observations:
            if not has_spectrum_hardware:
                limitations.append(
                    "Standard Wi-Fi NIC cannot perform full non-Wi-Fi RF spectrum sweeps (REQUIRES_EXTERNAL_HARDWARE); "
                    "channel utilization and interference metrics below are derived from observed 802.11 BSS density & RSSI only."
                )
            # Build heuristic Wi-Fi channel occupancy observations
            by_ch: Counter[tuple[Band, int]] = Counter()
            for ap in aps:
                if ap.channel > 0:
                    by_ch[(ap.band, ap.channel)] += 1

            all_24_channels = [c for (b, c) in by_ch if b == Band.BAND_2_4GHZ]
            for (band, ch), count in sorted(by_ch.items()):
                adj = 0
                if band == Band.BAND_2_4GHZ:
                    adj = sum(1 for c in all_24_channels if 0 < abs(c - ch) <= 4)
                util = min(100.0, count * 14.0 + adj * 6.0)
                observations.append(
                    RFSpectrumObservation(
                        engagement_id=engagement.engagement_id,
                        band=band,
                        channel=ch,
                        channel_utilization_pct=util,
                        co_channel_aps=max(0, count - 1),
                        adjacent_channel_aps=adj,
                        non_wifi_interference_detected=None,
                        hardware_source="Wi-Fi BSS Scan Heuristic" if not has_spectrum_hardware else "Dedicated Spectrum Sensor",
                        capability_status=CapabilityStatus.SUPPORTED if has_spectrum_hardware else CapabilityStatus.PARTIAL,
                    )
                )

        # Evaluate interference & consolidate overlapping 2.4 GHz channel plan observations into ONE parent finding
        overlapping_24_obs: list[RFSpectrumObservation] = []
        for obs in observations:
            if obs.non_wifi_interference_detected:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M17-NON-WIFI-INTERFERENCE",
                        title=f"Non-Wi-Fi RF Interference Detected on {obs.band.value} Channel {obs.channel}",
                        affected_asset=f"{obs.band.value} Channel {obs.channel}",
                        evidence=f"Spectrum sensor '{obs.hardware_source}' detected non-Wi-Fi interference ({obs.interference_source or 'unclassified RF'}); utilization={obs.channel_utilization_pct}%, noise={obs.noise_floor_dbm} dBm.",
                        description="Persistent non-802.11 RF energy degrades SNR and wireless availability.",
                        impact="Packet loss, latency spikes, and roaming instability.",
                        poc=f"Inspect spectrum waterfall on {obs.band.value} Ch {obs.channel}.",
                        remediation="Locate and mitigate non-Wi-Fi interferer or steer WLAN channels away from affected band.",
                        severity_override=Severity.MEDIUM,
                        cwe="CWE-400",
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                        hardware_or_source_used=obs.hardware_source,
                    )
                )
            elif obs.band == Band.BAND_2_4GHZ and obs.channel not in (1, 6, 11) and obs.channel <= 13:
                overlapping_24_obs.append(obs)

        if overlapping_24_obs:
            reg = (engagement.regulatory_region or "IN").upper()
            plan_note = (
                "channels 1/6/11 (20 MHz) or regional 4-channel ETSI/IN plan 1/5/9/13 only when no legacy 1/6/11 neighbors coexist"
                if reg in ("IN", "EU", "ETSI", "GB", "AU", "JP")
                else "non-overlapping channels 1, 6, and 11 at 20 MHz width"
            )
            ch_list = sorted({o.channel for o in overlapping_24_obs})
            child_records: list[dict[str, Any]] = []
            affected_bssids_all: list[str] = []
            ev_parts: list[str] = []
            for o in sorted(overlapping_24_obs, key=lambda x: x.channel):
                ch_aps = [
                    f"{a.bssid} ({a.ssid or '<hidden>'})"
                    for a in aps
                    if a.band == Band.BAND_2_4GHZ and a.channel == o.channel
                ]
                affected_bssids_all.extend(a.bssid for a in aps if a.band == Band.BAND_2_4GHZ and a.channel == o.channel)
                child_records.append(
                    {
                        "channel": o.channel,
                        "co_channel_aps": o.co_channel_aps,
                        "adjacent_channel_aps": o.adjacent_channel_aps,
                        "ap_count": len(ch_aps),
                        "affected_aps": ch_aps,
                        "source": o.hardware_source,
                    }
                )
                ev_parts.append(
                    f"Ch {o.channel} (APs={len(ch_aps)}, adjacent_2.4GHz_aps={o.adjacent_channel_aps}, BSSIDs={ch_aps[:5]})"
                )
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M17-OVERLAPPING-24GHZ",
                    title=(
                        f"RF Channel Plan Observation: Overlapping 2.4 GHz Channels "
                        f"({', '.join(str(c) for c in ch_list)})"
                    ),
                    affected_asset=f"2.4 GHz Channels {', '.join(str(c) for c in ch_list)} ({len(set(affected_bssids_all))} BSSID(s))",
                    evidence=(
                        f"Region={reg}; Passive BSS scan observed AP(s) on overlapping 2.4 GHz channels: "
                        + "; ".join(ev_parts)
                        + ". Note: Passive OS scan counts co-located AP channels only and does not represent measured RF interference or true airtime utilization without dedicated SDR spectrum capture."
                    ),
                    description="Observed 2.4 GHz BSSIDs operating outside standard non-overlapping channel boundaries. Without physical-layer RF spectrum telemetry, this represents a channel-plan coexistence observation rather than measured interference or an exploitable security vulnerability.",
                    impact="Potential adjacent-channel contention or reduced throughput if unmanaged neighbors occupy overlapping spectra (performance/availability).",
                    poc="Measure actual RF spectrum utilization, noise floor, and retry rates across 2.4 GHz channels using an external SDR or site survey analyzer.",
                    remediation=(
                        f"Verify 2.4 GHz channel plan with actual RF spectrum measurements for region '{reg}' using {plan_note}, "
                        "and steer enterprise clients to 5 GHz / 6 GHz where supported."
                    ),
                    severity_override=Severity.INFORMATIONAL,
                    category=FindingCategory.PERFORMANCE_AVAILABILITY,
                    finding_classification=FindingClassification.OBSERVED_CONDITION,
                    cwe="RF-Coexistence",
                    detection_method=DetectionMethod.PASSIVE_OS_SCAN,
                    limitations="Channel density heuristic from passive OS scan; dedicated SDR hardware required to measure actual RF interference/utilization.",
                    consolidated_children=child_records,
                )
            )

        # Coverage / dead-zone analysis across corporate APs
        corp_aps = [a for a in aps if a.network_role == "corporate" and a.rssi_dbm is not None]
        if corp_aps and max(a.rssi_dbm for a in corp_aps if a.rssi_dbm is not None) < -75:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M17-WEAK-COVERAGE-DEADZONE",
                    title="RF Performance Observation: Weak Corporate Wi-Fi Coverage / Dead-Zone",
                    affected_asset="Corporate WLAN Coverage",
                    evidence=f"Strongest corporate AP RSSI measured at survey point was {max(a.rssi_dbm for a in corp_aps if a.rssi_dbm is not None)} dBm (< -75 dBm).",
                    description="Insufficient RF signal strength degrades client stability and throughput.",
                    impact="Poor wireless availability and roaming instability.",
                    poc="Measure RSSI levels across site survey grid.",
                    remediation="Conduct active/passive predictive RF site survey and adjust AP placement/power across 5/6 GHz.",
                    severity_override=Severity.INFORMATIONAL,
                    category=FindingCategory.PERFORMANCE_AVAILABILITY,
                    finding_classification=FindingClassification.OBSERVED_CONDITION,
                    cwe="RF-Coverage",
                    detection_method=DetectionMethod.PASSIVE_OS_SCAN,
                )
            )

        hist_diff: dict[str, Any] = {}
        if baseline_rf:
            base_map = {(r.band.value, r.channel): r.channel_utilization_pct for r in baseline_rf}
            for o in observations:
                prev = base_map.get((o.band.value, o.channel))
                if prev is not None and abs(o.channel_utilization_pct - prev) >= 20.0:
                    hist_diff[f"{o.band.value}/Ch{o.channel}"] = {"baseline": prev, "current": o.channel_utilization_pct}

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="rf_spectrum_analysis",
            title="M17 RF Spectrum & Channel Interference Telemetry",
            content={"observations": [o.model_dump(mode="json") for o in observations], "historical_delta": hist_diff, "limitations": limitations},
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m17_rf_spectrum.json",
        )
        cap_status = (
            CapabilityStatus.SUPPORTED
            if (has_spectrum_hardware or spectrum_capture_path)
            else CapabilityStatus.PARTIAL
        )
        mod_status = (
            ModuleExecutionStatus.COMPLETED
            if (has_spectrum_hardware or spectrum_capture_path)
            else (ModuleExecutionStatus.PARTIAL if observations else ModuleExecutionStatus.UNSUPPORTED)
        )
        rf_in_scope = len(aps) if aps else len(observations)
        rf_tested = len(aps) if (aps and observations) else len(observations)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=mod_status,
            assets_discovered=rf_in_scope,
            assets_in_scope=rf_in_scope,
            assets_eligible=rf_in_scope,
            assets_tested=rf_tested,
            assets_assessed_ok=rf_tested,
            coverage_pct=round((rf_tested / rf_in_scope) * 100.0, 1) if rf_in_scope > 0 else 0.0,
            missing_inputs=[] if (has_spectrum_hardware or spectrum_capture_path) else ["Dedicated RF spectrum SDR hardware/capture"],
            execution_reason=(
                "Dedicated spectrum sensor telemetry analyzed."
                if has_spectrum_hardware
                else "Wi-Fi BSS density heuristic only (non-Wi-Fi SDR sweep unavailable)."
            ),
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            capability_status=cap_status,
            hardware_or_source_used="Dedicated Spectrum Sensor" if has_spectrum_hardware else "Wi-Fi Scan Heuristic",
            unsupported_capabilities=[] if has_spectrum_hardware else ["non_wifi_rf_spectrum_analysis (REQUIRES_EXTERNAL_HARDWARE)"],
            limitations=limitations,
            rf_observations=observations,
            findings=findings,
            evidence_items=[ev],
            artifacts={"historical_delta": hist_diff},
            summary=f"Analyzed {len(observations)} RF channel observation(s) (non-Wi-Fi SDR={'available' if has_spectrum_hardware else 'unavailable'}); raised {len(findings)} observation(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "rf_spectrum_assess", details=result.summary)
        return result
