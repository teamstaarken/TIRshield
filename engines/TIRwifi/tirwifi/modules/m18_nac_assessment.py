"""M18: Wireless Network Access Control & NAC Assessment (802.1X, MAB, Dynamic VLAN, Quarantine)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..controllers.api_clients import LiveNACAPIClient
from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber, get_local_network_context
from .base import BaseWirelessModule


class NACAssessmentModule(BaseWirelessModule):
    """M18: Evaluates NAC admission controls, MAB exposure, dynamic VLANs, guest onboarding, and quarantine."""

    module_id = "M18"
    module_name = "Wireless Network Access Control & NAC Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        nac_snapshot_path: Path | None = None,
        nac_data: dict[str, Any] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        nac_api_client: LiveNACAPIClient | None = None,
        post_auth_corp_probe_targets: list[str] | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        data: dict[str, Any] = dict(nac_data or {})
        tiers: list[DetectionMethod] = [DetectionMethod.CONFIG_INSPECTION]
        if nac_snapshot_path and Path(nac_snapshot_path).exists():
            data = json.loads(Path(nac_snapshot_path).read_text(encoding="utf-8"))
        elif not data and nac_api_client is not None:
            data = nac_api_client.fetch_nac_policy()
        elif not data and controller_snapshot:
            data = dict(controller_snapshot.get("nac_policy", {}))

        findings: list[Finding] = []
        if not data:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                engagement_id=engagement.engagement_id,
                status="NOT_TESTED",
                assets_discovered=0,
                assets_in_scope=1,
                assets_eligible=0,
                assets_tested=0,
                assets_skipped=1,
                coverage_pct=0.0,
                missing_inputs=["Authorized NAC/controller policy snapshot"],
                limitations=["No authorized NAC/controller policy snapshot supplied."],
                execution_reason="No authorized NAC/controller policy snapshot supplied.",
                summary="NAC assessment not tested (no authorized NAC policy snapshot provided).",
            )

        # 1. MAB (MAC Authentication Bypass) Exposure
        mab_enabled = bool(data.get("mab_enabled", False))
        mab_strict_profiling = bool(data.get("mab_strict_device_profiling", False))
        mab_acl = bool(data.get("mab_restricted_acl", False))
        if mab_enabled and (not mab_strict_profiling or not mab_acl):
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M18-MAB-UNRESTRICTED",
                    title="MAC Authentication Bypass (MAB) Enabled Without Strict Profiling or Restricted ACL",
                    affected_asset=str(data.get("nac_server", "Wireless NAC Policy")),
                    evidence=f"mab_enabled=True, mab_strict_device_profiling={mab_strict_profiling}, mab_restricted_acl={mab_acl}.",
                    description="MAB relies solely on easily spoofed hardware MAC addresses; without strict endpoint profiling and narrow post-auth ACLs, unauthorized devices can bypass 802.1X admission.",
                    impact="Trivial unauthorized device admission onto corporate/IoT wireless VLANs via MAC spoofing.",
                    poc="Review NAC MAB authorization policy and test MAC-whitelist ACL scope.",
                    remediation="Replace MAB with 802.1X EAP-TLS wherever possible; restrict remaining MAB devices via multi-attribute profiling and minimal ACLs.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-287",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # 2. Unauthorized / Non-Compliant Device Admission & Posture Validation
        if data.get("allows_unmanaged_devices_on_corp") is True:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M18-UNMANAGED-CORP-ADMISSION",
                    title="NAC Permits Unmanaged or Non-Compliant Endpoints onto Corporate WLAN",
                    affected_asset=str(data.get("corp_ssid", "Corporate WLAN")),
                    evidence="NAC policy reports allows_unmanaged_devices_on_corp=true (no MDM/posture compliance gate).",
                    description="Authenticated users on personal or unmanaged devices can access internal corporate resources rather than being routed to quarantine/BYOD.",
                    impact="Exposes corporate network to unpatched endpoints and potential malware.",
                    poc="Inspect NAC authorization rules for MDM/machine-certificate posture enforcement.",
                    remediation="Enforce machine + user 802.1X (EAP-TLS) and MDM compliance posture checks prior to corporate VLAN assignment.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
                    cwe="CWE-284",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                )
            )

        # 3. Dynamic VLAN Assignment Validation
        if data.get("dynamic_vlan_enabled") is False:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M18-NO-DYNAMIC-VLAN",
                    title="Dynamic RADIUS VLAN Assignment Disabled on Enterprise WLAN",
                    affected_asset=str(data.get("nac_server", "Wireless NAC Policy")),
                    evidence="dynamic_vlan_enabled=false; all authenticated identities map to static VLAN.",
                    description="Without RADIUS Tunnel-Private-Group-ID dynamic VLAN assignment, contractors, IoT, and privileged staff share the same broadcast domain.",
                    impact="Weakens role-based network micro-segmentation.",
                    poc="Inspect RADIUS Access-Accept attributes and WLC AAA Override setting.",
                    remediation="Enable AAA Override / RFC 3580 Dynamic VLAN assignment mapped to identity groups.",
                    severity_override=Severity.MEDIUM,
                    cwe="CWE-284",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                )
            )

        # 4. Guest Registration & Quarantine Workflow
        if data.get("guest_self_registration_unmoderated") is True:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M18-GUEST-SELFREG-UNMODERATED",
                    title="Guest Wi-Fi Allows Unmoderated Self-Registration Without Sponsor Approval",
                    affected_asset=str(data.get("guest_ssid", "Guest WLAN")),
                    evidence="guest_self_registration_unmoderated=true.",
                    description="Anyone within RF range can self-provision guest credentials without identity verification or employee sponsor approval.",
                    impact="Unattributed external wireless access and potential abuse.",
                    poc="Inspect guest portal onboarding workflow configuration.",
                    remediation="Require employee sponsor approval or OTP/identity verification with short credential TTL.",
                    severity_override=Severity.LOW,
                    cwe="CWE-287",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                )
            )

        if data.get("quarantine_vlan_configured") is False:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M18-NO-QUARANTINE-VLAN",
                    title="Device Quarantine / CoA Remediation Workflow Not Configured",
                    affected_asset=str(data.get("nac_server", "Wireless NAC Policy")),
                    evidence="quarantine_vlan_configured=false.",
                    description="Non-compliant or compromised wireless endpoints cannot be automatically isolated via RADIUS CoA into a remediation VLAN.",
                    impact="Delayed containment of rogue or non-compliant endpoints.",
                    poc="Review NAC posture quarantine policies and RADIUS CoA configuration.",
                    remediation="Configure RADIUS CoA quarantine VLAN with remediation-only ACL.",
                    severity_override=Severity.LOW,
                    cwe="CWE-693",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        # 5. Optional Authenticated Post-Admission Segmentation Check (requires explicit auth)
        post_auth_results: list[dict[str, Any]] = []
        if post_auth_corp_probe_targets:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            prober = BoundedNetworkProber(guard)
            tiers.append(DetectionMethod.AUTHENTICATED_CONNECTION)
            local_ctx = get_local_network_context()
            for tgt in post_auth_corp_probe_targets:
                host, _, port_s = tgt.partition(":")
                port = int(port_s) if port_s.isdigit() else 443
                res = prober.probe_tcp_port(host, port)
                post_auth_results.append({**res, "local_context": local_ctx})
                if res.get("reachable") and data.get("allows_unmanaged_devices_on_corp") is True:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M18-POST-AUTH-UNRESTRICTED-ACCESS",
                            title=f"Post-Authentication NAC Validation Reached Restricted Internal Target ({host}:{port})",
                            affected_asset=f"{host}:{port}",
                            ip_address=host,
                            evidence=f"Authenticated wireless probe from {local_ctx.get('local_ipv4s')} reached {host}:{port} with unmanaged admission enabled.",
                            description="Authorized post-authentication probe confirms internal corporate reachability without restrictive NAC ACL enforcement.",
                            impact="Permits non-compliant wireless stations to access sensitive internal infrastructure directly.",
                            poc=f"Verify NAC ACL assignment and TCP reachability to {host}:{port}.",
                            remediation="Enforce downloadable ACLs (dACL) and MDM posture compliance prior to corporate VLAN placement.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
                            cwe="CWE-284",
                            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                            evidence_level=EvidenceLevel.E3,
                        )
                    )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="nac_policy_assessment",
            title="M18 Wireless NAC & Access Control Assessment",
            content={"policy": data, "post_auth_probes": post_auth_results, "findings_count": len(findings)},
            detection_method=tiers[-1],
            evidence_level=EvidenceLevel.E3 if post_auth_results else EvidenceLevel.E2,
            filename_hint="m18_nac_assessment.json",
        )
        nac_cnt = max(1, len(data))
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED",
            assets_discovered=nac_cnt,
            assets_in_scope=nac_cnt,
            assets_eligible=nac_cnt,
            assets_tested=nac_cnt,
            assets_assessed_ok=nac_cnt,
            coverage_pct=100.0,
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value),
            findings=findings,
            evidence_items=[ev],
            artifacts={"post_auth_probes": post_auth_results},
            summary=f"Assessed wireless NAC & admission policies (MAB, Dynamic VLAN, Quarantine); found {len(findings)} gap(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "nac_assess", details=result.summary)
        return result
