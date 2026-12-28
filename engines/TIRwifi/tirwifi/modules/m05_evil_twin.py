"""M5: Evil Twin & Wireless Impersonation Assessment (passive divergence + isolated synthetic-client check)."""

from __future__ import annotations

import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    EvilTwinClassification,
    Finding,
    FindingCategory,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    PMFStatus,
    RogueClassification,
    Severity,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber
from .base import BaseWirelessModule
from .m04_enterprise_eap import inspect_linux_eap_profile, inspect_windows_wlan_xml


class EvilTwinAssessmentModule(BaseWirelessModule):
    """M5: Detects impersonation indicators and validates synthetic client trust rejection in isolated lab."""

    module_id = "M05"
    module_name = "Evil Twin & Wireless Impersonation Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        client_profile_paths: list[Path] | None = None,
        isolated_sim_endpoint: tuple[str, int] | None = None,
        trusted_ca_file: Path | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        tiers: list[DetectionMethod] = [DetectionMethod.PASSIVE_OS_SCAN]
        protected_ssids = set(engagement.corporate_ssids + engagement.guest_ssids + engagement.authorized_ssids)

        by_ssid: dict[str, list[AccessPointRecord]] = defaultdict(list)
        for ap in aps:
            if ap.ssid in protected_ssids or ap.rogue_classification in (
                RogueClassification.APPROVED,
                RogueClassification.CONFIRMED_ROGUE,
                RogueClassification.SUSPICIOUS,
            ):
                by_ssid[ap.ssid].append(ap)

        duplicate_classifications: list[dict[str, Any]] = []
        # 1. Passive Duplicate SSID / Security Divergence / Suspicious Impersonation / Evil Twin Tiering
        for ssid, group in by_ssid.items():
            if len(group) < 2:
                continue
            secs = {ap.security_mode for ap in group}
            vendors = {ap.oui_vendor for ap in group}
            oui_prefixes = {ap.bssid[:8].upper() for ap in group if len(ap.bssid) >= 8}
            pmfs = {ap.pmf_status for ap in group}
            confirmed_rogues = [ap for ap in group if ap.rogue_classification == RogueClassification.CONFIRMED_ROGUE]
            corroborated_rogues = [
                ap
                for ap in confirmed_rogues
                if ap.controller_confirmed or ap.lan_confirmed or ap.dhcp_nac_corroborated
            ]
            approved_aps = [ap for ap in group if ap.rogue_classification == RogueClassification.APPROVED]
            suspicious_aps = [ap for ap in group if ap.rogue_classification == RogueClassification.SUSPICIOUS]

            sec_diverges = len(secs) > 1
            vendor_diverges = len(vendors) > 1 or (
                any("unknown" in v.lower() for v in vendors) and len(oui_prefixes) > 1
            )
            pmf_diverges = PMFStatus.DISABLED in pmfs and len(pmfs) > 1
            unlisted_alongside_approved = bool(approved_aps and suspicious_aps)

            if not (confirmed_rogues or sec_diverges or vendor_diverges or pmf_diverges or unlisted_alongside_approved):
                duplicate_classifications.append(
                    {
                        "ssid": ssid,
                        "classification": EvilTwinClassification.DUPLICATE_SSID.value,
                        "bssid_count": len(group),
                        "note": "Uniform BSSIDs without diverging security, OUI, PMF, or corroborated rogue telemetry.",
                    }
                )
                continue

            if corroborated_rogues:
                et_class = EvilTwinClassification.VALIDATED_EVIL_TWIN
                val_status = ValidationStatus.CONFIRMED
                ev_level = EvidenceLevel.E5
                sev_override: Severity | None = Severity.CRITICAL
                cat = FindingCategory.SECURITY_VULNERABILITY
            elif confirmed_rogues:
                et_class = EvilTwinClassification.SUSPECTED_EVIL_TWIN
                val_status = ValidationStatus.SUSPECTED
                ev_level = EvidenceLevel.E1
                sev_override = Severity.HIGH
                cat = FindingCategory.SECURITY_VULNERABILITY
            elif sec_diverges and (vendor_diverges or unlisted_alongside_approved or pmf_diverges):
                et_class = EvilTwinClassification.SUSPECTED_EVIL_TWIN
                val_status = ValidationStatus.SUSPECTED
                ev_level = EvidenceLevel.E1
                sev_override = Severity.HIGH
                cat = FindingCategory.SECURITY_VULNERABILITY
            elif sec_diverges:
                et_class = EvilTwinClassification.SECURITY_DIVERGENCE
                val_status = ValidationStatus.SUSPECTED
                ev_level = EvidenceLevel.E1
                sev_override = Severity.MEDIUM
                cat = FindingCategory.SECURITY_MISCONFIGURATION
            else:
                et_class = EvilTwinClassification.SUSPICIOUS_IMPERSONATION
                val_status = ValidationStatus.SUSPECTED
                ev_level = EvidenceLevel.E1
                sev_override = Severity.MEDIUM
                cat = FindingCategory.OPERATIONAL_WEAKNESS

            duplicate_classifications.append(
                {
                    "ssid": ssid,
                    "classification": et_class.value,
                    "validation_status": val_status.value,
                    "bssid_count": len(group),
                }
            )
            evidence_lines = [
                f"Classification: {et_class.value} — SSID '{ssid}' observed across {len(group)} BSSIDs:",
                *(
                    f"  - {ap.bssid} | Vendor={ap.oui_vendor} | Sec={ap.security_mode} | PMF={ap.pmf_status.value} | RSSI={ap.rssi_dbm} | Class={ap.rogue_classification.value}"
                    for ap in group
                ),
            ]
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M05-EVIL-TWIN-INDICATOR",
                    title=f"{et_class.value}: SSID Impersonation Analysis for '{ssid}'",
                    affected_asset=f"SSID: {ssid}",
                    mac_bssid=", ".join(ap.bssid for ap in group),
                    evidence="\n".join(evidence_lines),
                    description=(
                        "Multiple BSSIDs broadcast the same protected SSID with diverging RSN/security settings, "
                        "OUI vendors, PMF states, or corroborated rogue telemetry. Passive E1 indicators remain "
                        "Suspected until validated via controller/LAN corroboration or controlled client simulation."
                    ),
                    impact="Endpoints configured without strict server certificate pinning or strong PMF/SAE may automatically associate to an impersonating AP.",
                    poc="Compare Beacon/Probe IE parameters (OUI, RSN AKM, PMF, Channel) and controller rogue tables across sibling BSSIDs of the target SSID.",
                    remediation="Isolate unauthorized BSSIDs, mandate EAP-TLS with strict CA & SAN pinning, and enforce WPA3/802.11w PMF.",
                    severity_override=sev_override,
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                    cwe="CWE-290",
                    category=cat,
                    affected_component="SSID / RSN Beacon Trust Plane",
                    evil_twin_classification=et_class.value,
                    detection_method=DetectionMethod.PASSIVE_OS_SCAN,
                    evidence_level=ev_level,
                    validation_status=val_status,
                )
            )

        # 2. Controlled Isolated Evil Twin Synthetic Client Trust Simulation
        # Security guarantee: NEVER collects real user credentials or impersonates production auth.
        sim_details: dict[str, Any] = {}
        if isolated_sim_endpoint is not None:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            guard.assert_test_permitted("controlled_evil_twin_simulation")
            tiers.append(DetectionMethod.CONTROLLED_SIMULATION)

            host, port = isolated_sim_endpoint
            prober = BoundedNetworkProber(guard)
            tls_res = prober.inspect_tls_endpoint(
                host,
                port,
                ca_file=str(trusted_ca_file) if trusted_ca_file else None,
                server_hostname="radius.corp.local",
            )
            sim_details["isolated_tls_probe"] = tls_res
            sim_details["synthetic_account"] = "synthetic-test-client@tirwifi.lab"

            # Verify whether inspected synthetic client profiles would reject the untrusted simulated server
            for p_path in client_profile_paths or []:
                text = Path(p_path).read_text(encoding="utf-8", errors="replace")
                prof = (
                    inspect_windows_wlan_xml(text)
                    if p_path.suffix.lower() == ".xml" or "<WLANProfile" in text
                    else inspect_linux_eap_profile(text, p_path.name)
                )
                ca_ok = bool(prof.get("trusted_root_ca_configured")) and bool(prof.get("server_names_validated"))
                if not tls_res.get("trusted_by_ca") and not ca_ok:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M05-CLIENT-ACCEPTS-UNTRUSTED",
                            title=f"Controlled Evil Twin Simulation: Profile '{prof['profile_name']}' Fails Untrusted Cert Rejection",
                            affected_asset=f"Test Client Profile: {prof['profile_name']}",
                            ip_address=host,
                            evidence=(
                                f"Isolated simulated Evil Twin TLS endpoint ({host}:{port}) presented untrusted test CA "
                                f"({tls_res.get('certificate', {}).get('issuer', 'TIRWIFI-UNTRUSTED-CA')}); "
                                f"profile lacks CA/SAN validation (CA={prof.get('trusted_root_ca_configured')}, SAN={prof.get('server_names_validated')})."
                            ),
                            description="Simulated synthetic-client trust check confirms the client profile does not enforce certificate-chain trust and expected server identity validation against an untrusted server.",
                            impact="In an Evil Twin scenario, clients using this profile could submit credentials to an impersonated server.",
                            poc="Run isolated lab synthetic TLS verification with untrusted test CA against test client WLAN profile.",
                            remediation="Configure Trusted Root CA chain and expected RADIUS server identity (SAN/FQDN) validation on 802.1X client profiles.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                            cwe="CWE-295",
                            evil_twin_classification=EvilTwinClassification.VALIDATED_EVIL_TWIN.value,
                            affected_component="802.1X Supplicant Certificate Trust",
                            detection_method=DetectionMethod.CONTROLLED_SIMULATION,
                            evidence_level=EvidenceLevel.E4,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="evil_twin_assessment",
            title="Evil Twin & Impersonation Assessment Evidence",
            content={
                "duplicate_ssids_checked": list(by_ssid.keys()),
                "classifications": duplicate_classifications,
                "simulation": sim_details,
            },
            detection_method=tiers[-1],
            filename_hint="m05_evil_twin.json",
        )

        mod_status = (
            ModuleExecutionStatus.NOT_APPLICABLE
            if not aps and isolated_sim_endpoint is None
            else (
                ModuleExecutionStatus.COMPLETED
                if (isolated_sim_endpoint is not None or not by_ssid)
                else ModuleExecutionStatus.PARTIAL
            )
        )
        et_scope = len(by_ssid) + (1 if isolated_sim_endpoint is not None else 0)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=mod_status,
            assets_discovered=et_scope,
            assets_in_scope=et_scope,
            assets_eligible=et_scope,
            assets_tested=et_scope,
            assets_assessed_ok=et_scope,
            coverage_pct=100.0 if et_scope > 0 else 0.0,
            missing_inputs=[] if isolated_sim_endpoint is not None else ["Authorized isolated Evil Twin simulation endpoint"],
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value),
            findings=findings,
            evidence_items=[ev],
            artifacts={
                "duplicate_ssids": list(by_ssid.keys()),
                "classifications": duplicate_classifications,
                **sim_details,
            },
            summary=f"Evaluated {len(by_ssid)} protected SSID group(s) for Evil Twin indicators; found {len(findings)} issue(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "evil_twin_assess", details=result.summary)
        return result
