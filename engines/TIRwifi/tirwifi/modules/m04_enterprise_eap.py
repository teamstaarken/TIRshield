"""M04: WPA-Enterprise / 802.1X / EAP Assessment (contextual EAP-GTC, RADIUS/UDP & CA-chain trust)."""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..core.models import (
    AccessPointRecord,
    DetectionMethod,
    EngagementRecord,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber
from .base import BaseWirelessModule

ALWAYS_WEAK_EAP_METHODS = {"LEAP", "EAP-MD5"}


def inspect_windows_wlan_xml(xml_text: str) -> dict[str, Any]:
    """Parse authorized Windows WLAN profile XML safely (never storing raw keyMaterial)."""
    root = ET.fromstring(xml_text)
    ns = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
    name = root.findtext("w:name", default="", namespaces=ns)
    conn_mode = root.findtext("w:connectionMode", default="", namespaces=ns)
    auth = root.findtext(".//w:authEncryption/w:authentication", default="", namespaces=ns)
    enc = root.findtext(".//w:authEncryption/w:encryption", default="", namespaces=ns)

    disable_prompt = "true" in xml_text.lower() and "disableuserpromptforservervalidation" in xml_text.lower()
    has_trusted_ca = "<TrustedRootCA>" in xml_text or "<caCert" in xml_text or "<ServerValidation>" in xml_text
    has_server_names = "<ServerNames>" in xml_text
    eap_type = "Unknown"
    if "EAP-TLS" in xml_text or "<Type>13</Type>" in xml_text:
        eap_type = "EAP-TLS"
    elif "PEAP" in xml_text or "<Type>25</Type>" in xml_text:
        eap_type = "PEAP"
    elif "TTLS" in xml_text or "<Type>21</Type>" in xml_text:
        eap_type = "EAP-TTLS"
    elif "<Type>17</Type>" in xml_text:
        eap_type = "LEAP"
    elif "<Type>4</Type>" in xml_text:
        eap_type = "EAP-MD5"
    elif "<Type>6</Type>" in xml_text or "EAP-GTC" in xml_text:
        eap_type = "EAP-GTC"

    return {
        "profile_name": name,
        "connection_mode": conn_mode,
        "authentication": auth,
        "encryption": enc,
        "eap_method": eap_type,
        "tunneled_eap": eap_type in ("PEAP", "EAP-TTLS", "EAP-TLS"),
        "disable_user_prompt_for_server_validation": disable_prompt,
        "trusted_root_ca_configured": has_trusted_ca,
        "server_names_validated": has_server_names,
        "server_names_pinned": has_server_names,  # Backward compatible alias
    }


def inspect_linux_eap_profile(text: str, filename: str = "profile") -> dict[str, Any]:
    """Parse authorized NetworkManager (.nmconnection) or wpa_supplicant.conf EAP settings."""
    low = text.lower()
    eap_method = "Unknown"
    for m in ("eap=tls", "eap=peap", "eap=ttls", "eap=leap", "eap=md5", "eap=fast", "eap=gtc"):
        if m in low:
            eap_method = m.split("=", 1)[1].upper()
            break
    if eap_method == "TLS":
        eap_method = "EAP-TLS"
    elif eap_method == "TTLS":
        eap_method = "EAP-TTLS"
    elif eap_method == "MD5":
        eap_method = "EAP-MD5"
    elif eap_method == "GTC":
        eap_method = "EAP-GTC"

    inner_gtc = "phase2=\"auth=gtc\"" in low or "phase2-auth=gtc" in low or "autheap=gtc" in low
    has_ca = "ca-cert=" in low or "ca_cert=" in low or "system-ca-certs=true" in low
    has_domain_val = "domain-suffix-match=" in low or "altsubject-match=" in low or "domain_suffix_match=" in low
    auto_connect = "autoconnect=true" in low or "autoconnect=false" not in low
    return {
        "profile_name": filename,
        "eap_method": eap_method,
        "inner_method": "EAP-GTC" if inner_gtc else "",
        "tunneled_eap": eap_method in ("PEAP", "EAP-TTLS", "EAP-TLS", "EAP-FAST"),
        "trusted_root_ca_configured": has_ca,
        "server_names_validated": has_domain_val,
        "server_names_pinned": has_domain_val,
        "auto_connect": auto_connect,
    }


class EnterpriseEAPModule(BaseWirelessModule):
    """M04: Contextual 802.1X/EAP assessment (tunneling context, CA trust & SAN validation, RADIUS segmentation)."""

    module_id = "M04"
    module_name = "WPA-Enterprise / 802.1X / EAP Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        eapol_events: list[dict[str, Any]] | None = None,
        client_profile_paths: list[Path] | None = None,
        radius_tls_targets: list[tuple[str, int]] | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        active_confirmed: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        tiers: list[DetectionMethod] = []

        enterprise_aps = [
            ap for ap in aps
            if "ENTERPRISE" in ap.security_mode.upper() or any("802.1X" in a or "SUITE-B" in a for a in ap.akm_suites)
        ]
        if enterprise_aps:
            tiers.append(DetectionMethod.PASSIVE_OS_SCAN)

        # 1. Weak EAP methods observed directly unencapsulated on wire
        for eapol_ev in eapol_events or []:
            method = str(eapol_ev.get("eap_method", "")).upper()
            if method in ALWAYS_WEAK_EAP_METHODS:
                tiers.append(DetectionMethod.PASSIVE_PACKET_CAPTURE)
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M04-WEAK-EAP-WIRE",
                        title=f"Weak Legacy EAP Authentication Method Observed: {method}",
                        affected_asset=f"BSSID: {eapol_ev.get('bssid', 'Unknown')}",
                        mac_bssid=str(eapol_ev.get("bssid", "")),
                        evidence=f"EAPOL-EAP packet from {eapol_ev.get('src')} -> {eapol_ev.get('dst')} negotiated {method}.",
                        description=f"{method} lacks TLS tunnel protection and exposes challenge/credential material.",
                        impact="Allows credential interception or offline recovery.",
                        poc=f"Inspect EAP Request/Response Code in authorized capture for BSSID {eapol_ev.get('bssid')}.",
                        remediation="Disable LEAP and EAP-MD5; enforce EAP-TLS or properly validated PEAP/EAP-TTLS.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-287",
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    )
                )
            elif method == "EAP-GTC" and not eapol_ev.get("inside_tls_tunnel", False):
                tiers.append(DetectionMethod.PASSIVE_PACKET_CAPTURE)
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M04-EAP-GTC-UNENCAPSULATED",
                        title="Unencapsulated EAP-GTC Observed Outside TLS Tunnel",
                        affected_asset=f"BSSID: {eapol_ev.get('bssid', 'Unknown')}",
                        mac_bssid=str(eapol_ev.get("bssid", "")),
                        evidence=f"EAP-GTC observed as outer EAP method without PEAP/TTLS TLS tunnel on {eapol_ev.get('bssid')}.",
                        description="EAP-GTC transmits token/password challenges in plaintext if used outside an encrypted TLS tunnel (acceptable only inside validated PEAP/TTLS).",
                        impact="Cleartext OTP/credential exposure over the air.",
                        poc=f"Inspect outer EAP method type 6 in EAPOL capture for {eapol_ev.get('bssid')}.",
                        remediation="Encapsulate EAP-GTC strictly inside EAP-TTLS/PEAP with strict server certificate validation, or migrate to EAP-TLS.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-319",
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    )
                )

        # 2. Client profile certificate-chain trust & identity validation (distinct from universal pinning)
        inspected_profiles: list[dict[str, Any]] = []
        for path in client_profile_paths or []:
            tiers.append(DetectionMethod.CONFIG_INSPECTION)
            text = Path(path).read_text(encoding="utf-8", errors="replace")
            prof = (
                inspect_windows_wlan_xml(text)
                if path.suffix.lower() == ".xml" or "<WLANProfile" in text
                else inspect_linux_eap_profile(text, path.name)
            )
            inspected_profiles.append(prof)
            is_ent = (
                "WPA2" == prof.get("authentication")
                or "WPA3" == prof.get("authentication")
                or prof.get("eap_method") in ("EAP-TLS", "PEAP", "EAP-TTLS", "LEAP", "EAP-MD5", "EAP-GTC")
            )
            if not is_ent:
                continue

            if prof.get("eap_method") in ALWAYS_WEAK_EAP_METHODS:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M04-WEAK-EAP-PROFILE",
                        title=f"Client Profile '{prof['profile_name']}' Configured With Weak EAP ({prof['eap_method']})",
                        affected_asset=f"WLAN Profile: {prof['profile_name']}",
                        evidence=f"Profile allows/uses {prof['eap_method']}.",
                        description="Endpoint 802.1X profile allows legacy/unprotected EAP authentication.",
                        impact="Credentials can be intercepted by unauthorized APs.",
                        poc=f"Inspect exported WLAN configuration {path.name}.",
                        remediation="Migrate corporate profile to EAP-TLS or CA-validated PEAP/TTLS.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
                        cwe="CWE-287",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if not prof.get("trusted_root_ca_configured") or not prof.get("server_names_validated"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M04-MISSING-CERT-VAL",
                        title=f"802.1X Profile '{prof['profile_name']}' Lacks CA Chain or Server Identity Validation",
                        affected_asset=f"WLAN Profile: {prof['profile_name']}",
                        evidence=(
                            f"EAP={prof['eap_method']}; TrustedCA={prof['trusted_root_ca_configured']}; "
                            f"ServerIdentityValidated={prof['server_names_validated']}; "
                            f"DisableUserPrompt={prof.get('disable_user_prompt_for_server_validation')}."
                        ),
                        description="Endpoint WLAN profile lacks trusted CA chain verification and/or expected RADIUS server identity (SAN/FQDN) validation. Note: certificate pinning is optional when strict enterprise CA + SAN validation is enforced.",
                        impact="Susceptible to Evil Twin 802.1X impersonation where an attacker presents an untrusted or wrong-domain certificate.",
                        poc=f"Audit {path.name} for CA trust anchor and RADIUS server identity/SAN matching.",
                        remediation="Enforce enterprise Root CA trust and expected RADIUS server FQDN/SAN validation via MDM/GPO.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N",
                        cwe="CWE-295",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

        # 3. Contextual RADIUS transport & policy evaluation (UDP alone is NOT automatically a vulnerability)
        if controller_snapshot:
            tiers.append(DetectionMethod.CONFIG_INSPECTION)
            for rad in controller_snapshot.get("radius_servers", []):
                proto = str(rad.get("protocol", "")).upper()
                tls_on = rad.get("tls_enabled")
                isolated = rad.get("isolated_mgmt_vlan")
                msg_auth = rad.get("message_authenticator_enforced")
                if tls_on is False or proto == "RADIUS_UDP_PLAIN":
                    if isolated is True and msg_auth is True:
                        # Properly segmented OOB + Message-Authenticator -> Informational hardening notice
                        findings.append(
                            self.build_finding(
                                engagement_id=engagement.engagement_id,
                                check_id="M04-RADIUS-UDP-CONTEXT",
                                title=f"RADIUS Over UDP Operating in Isolated Management Segment ({rad.get('host', 'RADIUS')})",
                                affected_asset=str(rad.get("host", "RADIUS Server")),
                                ip_address=str(rad.get("host", "")),
                                evidence=f"protocol={proto}, isolated_mgmt_vlan=True, message_authenticator_enforced=True, radsec_supported={rad.get('radsec_supported')}.",
                                description="RADIUS uses UDP inside an isolated management segment with Message-Authenticator enforced. Not an immediate exposure, though migrating to RadSec provides defense-in-depth.",
                                impact="Low exposure assuming OOB management VLAN isolation and strong shared secrets are maintained.",
                                poc="Review controller RADIUS transport, Message-Authenticator, and OOB VLAN isolation.",
                                remediation="Plan migration to RadSec (RADIUS over TLS, RFC 6614) where supported by APs/RADIUS.",
                                severity_override=Severity.INFORMATIONAL,
                                cwe="CWE-319",
                                detection_method=DetectionMethod.CONFIG_INSPECTION,
                                validation_status=ValidationStatus.NOT_AFFECTED,
                            )
                        )
                    else:
                        findings.append(
                            self.build_finding(
                                engagement_id=engagement.engagement_id,
                                check_id="M04-RADIUS-PLAINTEXT",
                                title=f"RADIUS Over UDP Without Confirmed Isolation or Message-Authenticator ({rad.get('host', 'RADIUS')})",
                                affected_asset=str(rad.get("host", "RADIUS Server")),
                                ip_address=str(rad.get("host", "")),
                                evidence=(
                                    f"protocol={proto}, tls_enabled={tls_on}, isolated_mgmt_vlan={isolated}, "
                                    f"message_authenticator_enforced={msg_auth}."
                                ),
                                description="RADIUS over UDP without confirmed OOB network isolation and Message-Authenticator enforcement increases exposure to Blast-RADIUS (CVE-2024-3596) response forgery.",
                                impact="Potential RADIUS response forgery or shared-secret risk across unisolated segments.",
                                poc="Verify controller RADIUS transport, Message-Authenticator setting, and management VLAN isolation.",
                                remediation="Enforce Message-Authenticator on all RADIUS traffic, isolate to an OOB management VLAN, or migrate to RadSec (TLS).",
                                cve_ids=["CVE-2024-3596"],
                                cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N",
                                cwe="CWE-328",
                                detection_method=DetectionMethod.CONFIG_INSPECTION,
                                validation_status=ValidationStatus.POTENTIALLY_AFFECTED,
                            )
                        )

                allowed_eap = [str(m).upper() for m in rad.get("allowed_eap_methods", [])]
                weak_allowed = [m for m in allowed_eap if m in ALWAYS_WEAK_EAP_METHODS]
                if weak_allowed or (len(allowed_eap) > 1 and "PEAP" in allowed_eap and "EAP-TLS" in allowed_eap):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M04-EAP-DOWNGRADE",
                            title=f"RADIUS Policy Allows EAP Downgrade / Weak Methods ({', '.join(allowed_eap)})",
                            affected_asset=str(rad.get("host", "RADIUS Policy")),
                            ip_address=str(rad.get("host", "")),
                            evidence=f"Enabled EAP methods on RADIUS policy: {allowed_eap}.",
                            description="Allowing legacy EAP alongside EAP-TLS increases downgrade exposure to weaker credential-based authentication.",
                            impact="Increases risk of credential harvesting if clients accept weaker inner authentication.",
                            poc="Inspect RADIUS/NPS/ISE authentication policy allowed EAP protocols.",
                            remediation="Restrict corporate SSID authentication policy strictly to EAP-TLS.",
                            cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
                            severity_override=Severity.MEDIUM,
                            cwe="CWE-757",
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                        )
                    )

        # 4. Authorized live RADIUS/TLS certificate inspection
        if radius_tls_targets:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            prober = BoundedNetworkProber(guard)
            tiers.append(DetectionMethod.AUTHENTICATED_CONNECTION)
            for host, port in radius_tls_targets:
                res = prober.inspect_tls_endpoint(host, port)
                if res.get("connected") and not res.get("trusted_by_ca"):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M04-RADIUS-UNTRUSTED-CERT",
                            title=f"Untrusted or Self-Signed RADIUS/EAP TLS Certificate on {host}:{port}",
                            affected_asset=f"{host}:{port}",
                            ip_address=host,
                            evidence=f"TLS verification failed: {res.get('verify_error')}; Cert={res.get('certificate')}",
                            description="The RADIUS/RadSec TLS endpoint presents a certificate not trusted by standard/configured PKI.",
                            impact="Encourages administrators/users to disable certificate validation, enabling Evil Twin attacks.",
                            poc=f"TLS handshake inspection against {host}:{port}.",
                            remediation="Provision an internal enterprise PKI or publicly trusted certificate with valid SAN.",
                            cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
                            cwe="CWE-295",
                            detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="enterprise_eap_assessment",
            title="WPA-Enterprise / 802.1X Contextual Assessment Evidence",
            content={
                "enterprise_aps": [a.bssid for a in enterprise_aps],
                "inspected_profiles": inspected_profiles,
                "findings_count": len(findings),
            },
            detection_method=tiers[0] if tiers else DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m04_enterprise_eap.json",
        )

        total_eap_assets = len(enterprise_aps) + len(inspected_profiles) + (
            1 if any(f.check_id.startswith("M04-RADIUS") for f in findings) else 0
        )
        m04_status = "NOT_APPLICABLE" if total_eap_assets == 0 else ("COMPLETED" if (enterprise_aps or inspected_profiles) else "PARTIAL")
        m04_missing = [] if (enterprise_aps and inspected_profiles) else (
            ["WPA-Enterprise/802.1X APs or EAP supplicant profiles"] if total_eap_assets == 0 else ["Endpoint EAP supplicant XML/mobileconfig profiles"]
        )
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=m04_status,
            assets_discovered=total_eap_assets,
            assets_in_scope=total_eap_assets,
            assets_eligible=total_eap_assets,
            assets_tested=total_eap_assets,
            assets_assessed_ok=total_eap_assets,
            coverage_pct=100.0 if total_eap_assets > 0 else 0.0,
            missing_inputs=m04_missing,
            execution_reason="No WPA-Enterprise/802.1X BSSIDs or EAP profiles present." if total_eap_assets == 0 else f"Evaluated {len(enterprise_aps)} Enterprise AP(s) and {len(inspected_profiles)} profile(s).",
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value) if tiers else [DetectionMethod.PASSIVE_OS_SCAN],
            findings=findings,
            evidence_items=[ev],
            summary=f"Assessed {len(enterprise_aps)} Enterprise AP(s) and {len(inspected_profiles)} client profile(s); found {len(findings)} issue(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "enterprise_eap_assess", details=result.summary)
        return result
