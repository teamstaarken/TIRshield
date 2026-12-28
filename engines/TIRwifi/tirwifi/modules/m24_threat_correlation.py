"""M24: Wireless Threat Intelligence & Attack Pattern Correlation (MITRE ATT&CK, KEV, Multi-Module Chains)."""

from __future__ import annotations

import time
import uuid
from typing import Any

from ..core.models import (
    AlertRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from .base import BaseWirelessModule


class ThreatCorrelationModule(BaseWirelessModule):
    """M24: Correlates multi-module wireless telemetry into attack chains, timelines, and MITRE ATT&CK."""

    module_id = "M24"
    module_name = "Wireless Threat Intelligence & Attack Pattern Correlation"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        findings: list[Finding] | None = None,
        alerts: list[AlertRecord] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        all_findings = list(findings or (self.storage.list_findings(engagement.engagement_id) if self.storage else []))
        all_alerts = list(alerts or (self.storage.list_alerts(engagement.engagement_id) if self.storage else []))

        check_ids = {f.check_id for f in all_findings if f.validation_status != ValidationStatus.FALSE_POSITIVE}
        correlated_chains: list[dict[str, Any]] = []
        new_findings: list[Finding] = []
        new_alerts: list[AlertRecord] = []

        # Pattern 1: Evil Twin Credential Interception Chain
        evil_signals = [c for c in check_ids if any(k in c for k in ("M02-", "M05-", "M04-MISSING-CERT", "M11-DEAUTH", "M03-NO-PMF"))]
        if len(evil_signals) >= 2 and (any("M02-" in c or "M05-" in c for c in evil_signals)):
            chain = {
                "pattern_id": "CHAIN-EVIL-TWIN-INTERCEPTION",
                "title": "Correlated Evil Twin Credential / Traffic Interception Risk Chain",
                "signals": sorted(evil_signals),
                "mitre_attack": ["T1557", "T1040", "T1557.002"],
            }
            correlated_chains.append(chain)
            new_findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M24-CHAIN-EVIL-TWIN",
                    title="Correlated Threat Chain: Wireless Impersonation & Client Interception Path",
                    affected_asset=engagement.location,
                    evidence=f"Cross-module correlation linked independent indicators: {sorted(evil_signals)}.",
                    description="Combination of rogue/impersonation signals, unprotected management frames or disconnect anomalies, and weak client certificate validation forms an actionable Evil Twin interception path.",
                    impact="High-likelihood compromise of corporate wireless authentication or session traffic.",
                    poc="Review correlated findings across M02/M03/M04/M05/M11.",
                    remediation="Enforce 802.1X EAP-TLS with CA+SAN validation, 802.11w PMF, and WIPS containment.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
                    cwe="CWE-290",
                    mitre_attack=["T1557", "T1040"],
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E5,
                )
            )
            new_alerts.append(
                AlertRecord(
                    alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    engagement_id=engagement.engagement_id,
                    alert_type="correlated_evil_twin_chain",
                    severity=Severity.HIGH,
                    classification="threat_pattern",
                    affected_asset=engagement.location,
                    site_id=engagement.site_id,
                    message=f"Correlated {len(evil_signals)} wireless signals into Evil Twin threat pattern.",
                )
            )

        # Pattern 2: NAC Bypass + Internal VLAN/IoT Lateral Pivot Chain
        pivot_signals = [c for c in check_ids if any(k in c for k in ("M06-VLAN", "M18-MAB", "M18-UNMANAGED", "M20-IOT-ON-CORP", "M19-LLMNR"))]
        if len(pivot_signals) >= 2:
            correlated_chains.append(
                {
                    "pattern_id": "CHAIN-INTERNAL-PIVOT",
                    "title": "Correlated Wireless Admission & Lateral Segmentation Pivot Path",
                    "signals": sorted(pivot_signals),
                    "mitre_attack": ["T1200", "T1021", "T1557.001"],
                }
            )
            new_findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M24-CHAIN-LATERAL-PIVOT",
                    title="Correlated Threat Chain: Wireless Admission / Segmentation Lateral Pivot Risk",
                    affected_asset=engagement.location,
                    evidence=f"Correlated NAC/VLAN/Service/IoT findings: {sorted(pivot_signals)}.",
                    description="Weak NAC admission or unsegmented guest/IoT VLANs combine with internal service exposure to enable lateral pivoting from RF entry.",
                    impact="External or guest wireless actors can traverse into internal corporate servers or management infrastructure.",
                    poc="Review correlated findings across M06/M18/M19/M20.",
                    remediation="Tighten guest/IoT VLAN ACLs, restrict MAB via profiling, and disable LLMNR/NBT-NS.",
                    cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1200", "T1021"],
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E5,
                )
            )

        # Pattern 3: Multi-Layer Wi-Fi Client Isolation Bypass (AirSnitch Chain)
        airsnitch_signals = [
            c
            for c in check_ids
            if any(
                k in c
                for k in (
                    "M06-AIRSNITCH-",
                    "M16-AIRSNITCH-",
                    "M19-AIRSNITCH-",
                    "M22-AIRSNITCH-",
                    "M09-AIRSNITCH-",
                    "M06-PEER-ISOLATION",
                    "M19-NO-ARP-PROTECTION",
                )
            )
        ]
        if len(airsnitch_signals) >= 2 and any("AIRSNITCH" in c for c in airsnitch_signals):
            correlated_chains.append(
                {
                    "pattern_id": "CHAIN-AIRSNITCH-ISOLATION-BYPASS",
                    "title": "Correlated Multi-Layer Wi-Fi Client Isolation Bypass Chain (AirSnitch)",
                    "signals": sorted(airsnitch_signals),
                    "mitre_attack": ["T1557", "T1040", "T1200"],
                }
            )
            new_findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M24-CHAIN-AIRSNITCH-BYPASS",
                    title="Correlated Threat Chain: Multi-Layer Client Isolation Bypass Surface (AirSnitch Pattern)",
                    affected_asset=engagement.location,
                    evidence=f"Cross-module correlation linked {len(airsnitch_signals)} AirSnitch/isolation signals: {sorted(airsnitch_signals)}.",
                    description=(
                        "Multiple independent isolation weaknesses (e.g., shared GTK, L3 gateway hairpinning, unhardened L2 MAC binding, "
                        "or co-hosted multi-BSSID radios) combine to allow bidirectional client-to-client MitM bypassing AP isolation."
                    ),
                    impact="Enables malicious guest/IoT peers to intercept or inject victim wireless traffic despite AP isolation.",
                    poc="Correlate findings across M06, M16, M19, and M22 AirSnitch controls.",
                    remediation="Implement per-client GTK isolation, hard VLAN/PVLAN segmentation, L3 anti-bounce ACLs, DAI+IPSG, and Zero Trust TLS.",
                    cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
                    cwe="CWE-284",
                    mitre_attack=["T1557", "T1040", "T1200"],
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E5,
                )
            )
            new_alerts.append(
                AlertRecord(
                    alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
                    engagement_id=engagement.engagement_id,
                    alert_type="correlated_airsnitch_bypass_chain",
                    severity=Severity.HIGH,
                    classification="threat_pattern",
                    affected_asset=engagement.location,
                    site_id=engagement.site_id,
                    message=f"Correlated {len(airsnitch_signals)} signals into AirSnitch client-isolation bypass pattern.",
                )
            )

        # Build chronological threat event timeline
        timeline = sorted(
            [
                {"timestamp": a.created_at, "type": "alert", "severity": a.severity.value, "summary": a.message}
                for a in all_alerts
            ]
            + [
                {"timestamp": f.created_at, "type": "finding", "severity": f.severity.value, "summary": f"{f.finding_id}: {f.title}"}
                for f in all_findings
            ],
            key=lambda x: x["timestamp"],
        )

        kev_count = sum(1 for f in all_findings if f.kev_listed)
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="threat_intelligence_correlation",
            title="M24 Wireless Threat Correlation & Timeline",
            content={"correlated_chains": correlated_chains, "kev_findings": kev_count, "timeline": timeline},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E5 if correlated_chains else EvidenceLevel.E2,
            filename_hint="m24_threat_correlation.json",
        )
        corr_denom = len(all_findings) + len(all_alerts)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if corr_denom > 0 else "NOT_APPLICABLE",
            assets_discovered=corr_denom,
            assets_in_scope=corr_denom,
            assets_eligible=corr_denom,
            assets_tested=corr_denom,
            assets_assessed_ok=corr_denom,
            coverage_pct=100.0 if corr_denom > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=new_findings,
            alerts=new_alerts,
            evidence_items=[ev],
            artifacts={"correlated_chains": correlated_chains, "kev_count": kev_count, "timeline": timeline},
            summary=f"Correlated {len(all_findings)} finding(s) and {len(all_alerts)} alert(s) into {len(correlated_chains)} threat chain(s) ({kev_count} KEV).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "threat_correlate", details=result.summary)
        return result
