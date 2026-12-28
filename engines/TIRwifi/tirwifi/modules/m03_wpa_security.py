"""M03: WPA2 / WPA3 Security Assessment (6 GHz-specific rules, SAE profile applicability, non-disclosing PSK)."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any

import yaml

from ..core.models import (
    AccessPointRecord,
    Band,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    PMFStatus,
    RogueClassification,
    Severity,
    ValidationStatus,
)
from .base import BaseWirelessModule

_POLICY_PATH = Path(__file__).resolve().parent.parent / "data" / "password_policy_patterns.yaml"


class WPASecurityModule(BaseWirelessModule):
    """M03: Evaluates Open/OWE/WEP/WPA/WPA2/WPA3-SAE configurations, 6 GHz mandates, PMF, WPS, and PSK policy."""

    module_id = "M03"
    module_name = "WPA2 / WPA3 Security Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        psk_audit_inputs: dict[str, str] | None = None,
        approved_wordlist_path: Path | None = None,
        eapol_events: list[dict[str, Any]] | None = None,
        eapol_handshake_indicators: list[dict[str, Any]] | None = None,
        audit_attestations: list[dict[str, Any]] | None = None,
        include_neighbors: bool = False,
        wpa3_require_h2e: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        target_ssids = set(engagement.authorized_ssids + engagement.corporate_ssids + engagement.guest_ssids + engagement.authorized_targets)

        policy_cfg = yaml.safe_load(_POLICY_PATH.read_text(encoding="utf-8"))
        weak_patterns: list[str] = [str(w).lower() for w in policy_cfg.get("weak_patterns", [])]
        if approved_wordlist_path and Path(approved_wordlist_path).exists():
            for line in Path(approved_wordlist_path).read_text(encoding="utf-8", errors="ignore").splitlines():
                w = line.strip().lower()
                if w:
                    weak_patterns.append(w)

        evaluated_aps = 0
        for ap in aps:
            in_scope = (
                include_neighbors
                or "*" in target_ssids
                or ap.ssid in target_ssids
                or ap.rogue_classification in (RogueClassification.APPROVED, RogueClassification.CONFIRMED_ROGUE)
            )
            if not in_scope:
                continue
            evaluated_aps += 1
            sec_u = ap.security_mode.upper()
            cipher_u = ap.cipher_suite.upper()
            asset = f"{ap.ssid} ({ap.bssid})"

            # Dedicated 6 GHz Regulatory/Protocol Assessment (mandatory WPA3/OWE & PMF Required)
            if ap.band == Band.BAND_6GHZ:
                is_6ghz_valid_auth = any(k in sec_u for k in ("WPA3", "SAE", "OWE", "SUITE-B"))
                if not is_6ghz_valid_auth:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M03-6GHZ-NON-WPA3",
                            title=f"6 GHz Network '{ap.ssid}' Violates Mandatory WPA3/OWE Requirement",
                            affected_asset=asset,
                            vendor_model=ap.oui_vendor,
                            mac_bssid=ap.bssid,
                            evidence=f"6 GHz BSSID {ap.bssid} advertises '{ap.security_mode}' instead of WPA3-SAE/Enterprise or OWE.",
                            description="IEEE 802.11ax/be 6 GHz operation prohibits legacy Open, WEP, WPA1, and WPA2-only authentication.",
                            impact="Incompatible/non-compliant 6 GHz security posture exposing clients to legacy downgrade risk.",
                            poc=f"Inspect RSN AKM suites on 6 GHz BSSID {ap.bssid}.",
                            remediation="Configure WPA3-SAE (with H2E), WPA3-Enterprise, or OWE exclusively on 6 GHz radios.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            cwe="CWE-327",
                            detection_method=ap.detection_method,
                        )
                    )
                if ap.pmf_status != PMFStatus.REQUIRED:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M03-6GHZ-PMF",
                            title=f"6 GHz SSID '{ap.ssid}' Missing Mandatory PMF (802.11w Required)",
                            affected_asset=asset,
                            vendor_model=ap.oui_vendor,
                            mac_bssid=ap.bssid,
                            evidence=f"6 GHz BSSID {ap.bssid} reports PMF={ap.pmf_status.value}.",
                            description="Wi-Fi 6E/7 6 GHz standards mandate WPA3/OWE with PMF Required (MFPR=1).",
                            impact="Non-compliant 6 GHz security posture and exposure to management-frame spoofing.",
                            poc=f"Check RSN capabilities on 6 GHz BSSID {ap.bssid}.",
                            remediation="Set PMF (802.11w) to Required on all 6 GHz WLAN profiles.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L",
                            cwe="CWE-287",
                            detection_method=ap.detection_method,
                        )
                    )

            # 1. Open Wi-Fi (excluding OWE Enhanced Open)
            if "OPEN" in sec_u and "OWE" not in sec_u:
                is_corp = ap.network_role == "corporate"
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-OPEN-WIFI",
                        title=f"Unencrypted Open Wi-Fi Network Detected: '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"SSID '{ap.ssid}' advertises Security='{ap.security_mode}', Cipher='{ap.cipher_suite}' without OWE.",
                        description="The wireless network operates without link-layer encryption, allowing passive eavesdropping of unencrypted frames.",
                        impact="Passive RF traffic sniffing and trivial impersonation." + (" High impact on corporate SSID." if is_corp else ""),
                        poc=f"Observe Beacon capability privacy bit=0 and absence of RSN/OWE IE on BSSID {ap.bssid}.",
                        remediation="Deploy WPA3-Personal/Enterprise or Enhanced Open (OWE) for guest access with captive-portal TLS.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" if is_corp else "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-319",
                        detection_method=ap.detection_method,
                    )
                )

            # 2. WEP / Legacy WPA1 / TKIP
            if "WEP" in sec_u or "WEP" in cipher_u:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-WEP",
                        title=f"Deprecated WEP Encryption Enabled on '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"WEP privacy/cipher advertised: Security='{ap.security_mode}', Cipher='{ap.cipher_suite}'.",
                        description="WEP uses broken RC4/24-bit IV key scheduling and is cryptographically broken.",
                        impact="Complete bypass of wireless encryption and authentication.",
                        poc=f"Inspect RSN/Capability flags on BSSID {ap.bssid} confirming WEP.",
                        remediation="Decommission WEP immediately and migrate to WPA2-AES (CCMP) or WPA3-SAE.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-327",
                        detection_method=ap.detection_method,
                    )
                )
            elif "WPA-PERSONAL" in sec_u or "WPA1" in sec_u or "TKIP" in cipher_u or "MIXED" in sec_u:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-TKIP-LEGACY",
                        title=f"Deprecated WPA1/TKIP Encryption Supported on '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"Legacy cipher/protocol advertised: Security='{ap.security_mode}', Cipher='{ap.cipher_suite}'.",
                        description="TKIP/WPA1 relies on deprecated RC4/Michael MIC mechanisms.",
                        impact="Weakened wireless confidentiality and client downgrade exposure.",
                        poc=f"Inspect WPA1 vendor IE (00:50:F2:01) or TKIP cipher suite in RSN IE for BSSID {ap.bssid}.",
                        remediation="Disable WPA1 and TKIP; enforce CCMP-128 (AES) or GCMP-256 exclusively.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-327",
                        detection_method=ap.detection_method,
                    )
                )

            # 3. WPA2/WPA3 Transition Mode & Contextual WPA3-SAE H2E Applicability
            if "TRANSITION" in sec_u:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-TRANSITION-MODE",
                        title=f"WPA2/WPA3 Transition Mode Allows PSK Downgrade on '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"RSN AKMs include both PSK and SAE ({ap.akm_suites}); PMF={ap.pmf_status.value}.",
                        description="WPA2/WPA3 Transition Mode permits legacy WPA2-PSK 4-way handshakes, allowing downgrade and offline PSK auditing.",
                        impact="Negates WPA3-SAE forward secrecy and offline-dictionary resistance for dual-capable clients.",
                        poc=f"Inspect RSN AKM list {ap.akm_suites} on BSSID {ap.bssid}.",
                        remediation="Migrate clients to WPA3-only or isolate legacy devices to a separate segmented SSID.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-757",
                        detection_method=ap.detection_method,
                    )
                )

            # TECHNICAL CORRECTION: Do not automatically classify absent RSNXE H2E bit as a confirmed vulnerability!
            # Assess applicability by band/profile: 6 GHz mandates H2E; 2.4/5 GHz SAE R1/R2 may legitimately omit H2E if constant-time firmware is patched.
            if ("SAE" in sec_u or "WPA3" in sec_u) and ap.sae_h2e_supported is False:
                is_mandatory_h2e = (ap.band == Band.BAND_6GHZ) or wpa3_require_h2e
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-SAE-NO-H2E",
                        title=f"WPA3-SAE Hunting-and-Pecking Observed Without RSNXE H2E Bit on '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=(
                            f"WPA3-SAE advertised on {ap.band.value} without RSNXE H2E bit. "
                            "Absence of H2E on 2.4/5 GHz alone does not confirm side-channel exploitability without firmware/SAE Commit validation."
                        ),
                        description="Protocol-specific WPA3-SAE assessment: traditional WPA2 4-way handshake cracking does not apply to SAE. However, Hunting-and-Pecking without H2E requires verifying vendor constant-time SAE mitigations.",
                        impact="Potential side-channel timing leakage only if AP firmware lacks constant-time Dragonblood mitigations.",
                        poc=f"Inspect RSNXE Tag 244 on BSSID {ap.bssid} and verify AP firmware constant-time SAE support.",
                        remediation="Enable SAE Hash-to-Element (H2E, mandatory for 6 GHz / WPA3 R3) and confirm vendor Dragonblood patches.",
                        cve_ids=["CVE-2019-9494"],
                        severity_override=Severity.MEDIUM if is_mandatory_h2e else Severity.LOW,
                        cwe="CWE-208",
                        detection_method=ap.detection_method,
                        validation_status=ValidationStatus.CONFIRMED if is_mandatory_h2e else ValidationStatus.POTENTIALLY_AFFECTED,
                        limitations="Beacon RSNXE absence alone cannot confirm firmware timing leakage on 2.4/5 GHz.",
                    )
                )

            # 4. Missing PMF (802.11w)
            if "OPEN" not in sec_u and "WEP" not in sec_u and ap.pmf_status == PMFStatus.DISABLED:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-NO-PMF",
                        title=f"Protected Management Frames (802.11w / PMF) Disabled on '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"RSN capabilities show MFPC=0 and MFPR=0 on BSSID {ap.bssid}.",
                        description="Management frames (Deauthentication, Disassociation, Action) are unprotected against spoofing.",
                        impact="Enables unauthenticated wireless disconnect disruptions and client steering.",
                        poc=f"Inspect RSN Capabilities bits 6-7 in Beacon/Probe Response of {ap.bssid}.",
                        remediation="Enable 802.11w PMF (Capable for compatibility, Required for WPA3/modern clients).",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                        cwe="CWE-345",
                        detection_method=ap.detection_method,
                    )
                )

            # 5. WPS Enabled
            if ap.wps_enabled is True:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-WPS-ENABLED",
                        title=f"Wi-Fi Protected Setup (WPS) Enabled on '{ap.ssid}'",
                        affected_asset=asset,
                        vendor_model=ap.oui_vendor,
                        mac_bssid=ap.bssid,
                        evidence=f"WPS Vendor IE (00:50:F2:04) advertised; WPS Locked={ap.wps_locked}.",
                        description="WPS exposes PIN brute-force or Pixie-Dust PRNG recovery risks on susceptible hardware.",
                        impact="Potential unauthorized PSK recovery bypassing passphrase complexity.",
                        poc=f"Inspect Beacon Tag 221 OUI 00:50:F2:04 on BSSID {ap.bssid}.",
                        remediation="Disable WPS (PIN and PBC) permanently across enterprise and branch APs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-307",
                        detection_method=ap.detection_method,
                    )
                )

        # 6. Authorized Non-Disclosing PSK Policy Audit
        if psk_audit_inputs:
            min_rec = int(policy_cfg.get("policy", {}).get("min_length_recommended", 14))
            for ssid, candidate_psk in psk_audit_inputs.items():
                if not candidate_psk:
                    continue
                digest = hashlib.sha256(candidate_psk.encode("utf-8")).hexdigest()[:12]
                issues: list[str] = []
                if len(candidate_psk) < min_rec:
                    issues.append(f"length {len(candidate_psk)} < recommended {min_rec} characters")
                low = candidate_psk.lower()
                if any(pat in low for pat in weak_patterns):
                    issues.append("matches organization weak-pattern / dictionary rule")
                if ssid and len(ssid) >= 3 and ssid.lower() in low:
                    issues.append("contains target SSID substring")
                classes = sum(
                    [
                        any(c.islower() for c in candidate_psk),
                        any(c.isupper() for c in candidate_psk),
                        any(c.isdigit() for c in candidate_psk),
                        any(not c.isalnum() for c in candidate_psk),
                    ]
                )
                if classes < 3:
                    issues.append(f"low character class diversity ({classes}/4 classes)")

                if issues:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M03-WEAK-PSK-POLICY",
                            title=f"Weak Pre-Shared Key (PSK) Policy Compliance Failure for '{ssid}'",
                            affected_asset=f"SSID: {ssid}",
                            evidence=(
                                f"Authorized non-disclosing PSK audit (SHA-256 fingerprint prefix: {digest}...) "
                                f"identified policy weaknesses: {'; '.join(issues)}. Plaintext secret withheld."
                            ),
                            description="Authorized PSK policy assessment identified predictable or short passphrase characteristics.",
                            impact="Unauthorized users within RF range may recover weak PSKs on WPA2-PSK/Transition handshakes.",
                            poc="Perform authorized offline policy check against approved organizational ruleset (plaintext omitted).",
                            remediation="Rotate PSK to >=16-character high-entropy passphrase or migrate to WPA3-Enterprise (802.1X).",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            cwe="CWE-521",
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                            evidence_level=EvidenceLevel.E2,
                        )
                    )

        eapol_keys = [e for e in (eapol_events or []) if e.get("eapol_key")]
        handshake_indicators = list(eapol_handshake_indicators or [])

        # Non-cracking structural EAPOL 4-way handshake / PMKID capture exposure check
        if handshake_indicators:
            handshake_bssids = sorted({str(h.get("bssid", "")) for h in handshake_indicators if h.get("bssid")})
            for ap in aps:
                if ap.bssid in handshake_bssids and (
                    "WPA2-PERSONAL" in ap.security_mode.upper() or "TRANSITION" in ap.security_mode.upper()
                ):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M03-EAPOL-CAPTURE-EXPOSURE",
                            title=f"Captured WPA2/Transition EAPOL Key Frames Increase Offline Audit Surface on '{ap.ssid}'",
                            affected_asset=f"{ap.ssid} ({ap.bssid})",
                            mac_bssid=ap.bssid,
                            evidence=(
                                f"Observed {len(eapol_keys)} EAPOL-Key frame(s) on {ap.bssid} ({ap.security_mode}). "
                                "TIRwifi reports structural capture exposure without executing passphrase cracking."
                            ),
                            description="Captured 4-way EAPOL key exchanges or PMKIDs from WPA2-PSK/Transition networks are subject to offline dictionary testing by threat actors if passphrases are weak.",
                            impact="Weak pre-shared keys may be recovered offline from intercepted handshakes.",
                            poc=f"Verify EAPOL Key frames observed for BSSID {ap.bssid} and confirm high-entropy PSK / WPA3-only migration.",
                            remediation="Migrate to WPA3-only (SAE) or 802.1X EAP-TLS, and rotate PSK to >=16 high-entropy characters.",
                            severity_override=Severity.LOW,
                            cwe="CWE-326",
                            detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                            validation_status=ValidationStatus.POTENTIALLY_AFFECTED,
                        )
                    )

        # Authorized external audit attestation ingestion (metadata only, never plaintext passphrases)
        for att in audit_attestations or []:
            if att.get("weak_psk_confirmed") is True:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M03-ATTESTED-WEAK-PSK",
                        title=f"Authorized External Audit Attestation Confirmed Weak PSK on '{att.get('ssid', 'Unknown')}'",
                        affected_asset=f"SSID: {att.get('ssid', 'Unknown')}",
                        evidence=f"External authorized audit attestation ref='{att.get('audit_ref', 'N/A')}'; reason='{att.get('reason', 'weak policy/entropy')}'. Plaintext withheld.",
                        description="Authorized offline security validation attestation confirmed passphrase weakness.",
                        impact="Network passphrase can be recovered by unauthorized RF observers.",
                        poc="Review referenced signed external audit attestation (secret omitted).",
                        remediation="Rotate PSK immediately and deploy WPA3-SAE or 802.1X.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-521",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E3,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="wpa_security_assessment",
            title="WPA2/WPA3 Configuration & Non-Disclosing Audit Evidence",
            content={
                "evaluated_aps": evaluated_aps,
                "eapol_key_frames_observed": len(eapol_keys),
                "psk_ssids_audited_count": len(psk_audit_inputs or {}),
                "findings_count": len(findings),
            },
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m03_wpa_security.json",
        )

        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if evaluated_aps > 0 else "NOT_APPLICABLE",
            assets_discovered=evaluated_aps,
            assets_in_scope=evaluated_aps,
            assets_eligible=evaluated_aps,
            assets_tested=evaluated_aps,
            assets_assessed_ok=evaluated_aps,
            coverage_pct=100.0 if evaluated_aps > 0 else 0.0,
            missing_inputs=[] if evaluated_aps > 0 else ["In-scope AP inventory"],
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            findings=findings,
            evidence_items=[ev],
            summary=f"Assessed {evaluated_aps} in-scope AP(s) for WPA2/WPA3, 6 GHz, PMF, WPS, and SAE posture; generated {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "wpa_assess", details=result.summary)
        return result
