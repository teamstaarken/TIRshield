"""M10: Wireless Client Security Assessment (MAC randomization, probe PNL, endpoint WLAN profiles)."""

from __future__ import annotations

import platform
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    Finding,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
    WirelessClientRecord,
)
from .base import BaseWirelessModule
from .m04_enterprise_eap import inspect_linux_eap_profile, inspect_windows_wlan_xml


def inspect_apple_mobileconfig(text: str, filename: str) -> dict[str, Any]:
    """Parse macOS/iOS .mobileconfig Wi-Fi payload settings safely."""
    low = text.lower()
    ssid = filename
    if "<key>ssid_str</key>" in low:
        after = text[low.index("<key>ssid_str</key>") :]
        if "<string>" in after and "</string>" in after:
            ssid = after.split("<string>", 1)[1].split("</string>", 1)[0].strip()
    auto_join = "<key>autojoin</key>\n\t<true/>" in low or ("autojoin" in low and "<true/>" in low)
    enc_type = "Any"
    if "encryptiontype" in low:
        for t in ("wep", "wpa", "wpa2", "wpa3", "none"):
            if f"<string>{t}</string>" in low:
                enc_type = t.upper()
                break
    return {
        "profile_name": ssid,
        "platform": "macOS/iOS",
        "authentication": "open" if enc_type == "NONE" else enc_type,
        "encryption": enc_type,
        "connection_mode": "auto" if auto_join else "manual",
        "trusted_root_ca_configured": "payloadcertificateanchoruuid" in low,
        "server_names_validated": "tlstrustedservernames" in low,
    }


def inspect_android_wificonfig(text: str, filename: str) -> dict[str, Any]:
    """Parse authorized Android WifiConfigStore.xml profile entries safely."""
    low = text.lower()
    auto_join = 'name="autojoinstatus"' in low or 'value="true"' in low
    is_open = 'name="allowedkeymgmt"' in low and ">0<" in low
    return {
        "profile_name": filename,
        "platform": "Android",
        "authentication": "open" if is_open else "WPA2/WPA3",
        "encryption": "NONE" if is_open else "CCMP",
        "connection_mode": "auto" if auto_join else "manual",
        "trusted_root_ca_configured": "cacert" in low or "caalias" in low,
        "server_names_validated": "domainsuffixmatch" in low or "altsubjectmatch" in low,
    }


def collect_local_wlan_profile_texts() -> list[tuple[str, str, str]]:
    """Safely inspect saved OS WLAN profiles read-only without exposing keyMaterial."""
    sys_name = platform.system()
    results: list[tuple[str, str, str]] = []
    if sys_name == "Windows" and shutil.which("netsh"):
        with tempfile.TemporaryDirectory() as tmp:
            # Never pass key=clear!
            subprocess.run(
                ["netsh", "wlan", "export", "profile", f"folder={tmp}"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            for xml_f in sorted(Path(tmp).glob("*.xml")):
                results.append((xml_f.name, "windows_xml", xml_f.read_text(encoding="utf-8", errors="replace")))
    elif sys_name == "Linux":
        nm_dir = Path("/etc/NetworkManager/system-connections")
        if nm_dir.exists():
            for cfg_f in sorted(nm_dir.glob("*.nmconnection")):
                try:
                    results.append((cfg_f.name, "linux_nm", cfg_f.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
    return results


class ClientSecurityModule(BaseWirelessModule):
    """M10: Evaluates wireless client posture from passive probe telemetry and authorized endpoint profiles."""

    module_id = "M10"
    module_name = "Wireless Client Security Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        clients: list[WirelessClientRecord] | None = None,
        client_profile_paths: list[Path] | None = None,
        collect_local_profiles: bool = False,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        client_list = list(clients or (self.storage.list_wireless_clients(engagement.engagement_id) if self.storage else []))
        findings: list[Finding] = []
        tiers: list[DetectionMethod] = []

        # 1. Observable client MAC randomization & PNL probe leakage
        if client_list:
            tiers.append(DetectionMethod.PASSIVE_PACKET_CAPTURE)
            non_rand = [c for c in client_list if not c.mac_randomized]
            probing_corp = [
                c for c in client_list
                if any(s in engagement.corporate_ssids for s in c.probed_ssids)
            ]
            if non_rand:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M10-STATIC-CLIENT-MAC",
                        title=f"Wireless Clients Observed Without MAC Randomization ({len(non_rand)} endpoint(s))",
                        affected_asset=f"{len(non_rand)} Client Device(s)",
                        mac_bssid=", ".join(c.client_mac for c in non_rand[:5]),
                        evidence=f"Globally unique (non-randomized) client MACs observed: {[c.client_mac for c in non_rand[:6]]}.",
                        description="Endpoints transmitting real hardware MAC addresses in Probe Requests enable physical location tracking across premises.",
                        impact="Passive device/employee tracking and hardware vendor fingerprinting.",
                        poc="Check IEEE locally administered bit (bit 1 of first MAC octet) on observed client Probe Requests.",
                        remediation="Enable per-SSID / random MAC address randomization on corporate Windows/macOS/mobile endpoints (while aligning NAC policies).",
                        severity_override=Severity.LOW,
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        cwe="CWE-200",
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    )
                )
            if probing_corp:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M10-PNL-PROBE-LEAK",
                        title=f"Clients Actively Probing Corporate SSIDs in Preferred Network List ({len(probing_corp)} client(s))",
                        affected_asset=", ".join(engagement.corporate_ssids or ["Corporate SSID"]),
                        mac_bssid=", ".join(c.client_mac for c in probing_corp[:5]),
                        evidence=f"Observed directed Probe Requests for corporate SSID(s) from clients {[c.client_mac for c in probing_corp[:5]]}.",
                        description="Clients broadcasting directed Probe Requests for corporate SSIDs advertise trusted network names to nearby attackers.",
                        impact="Facilitates targeted Evil Twin impersonation when endpoints leave corporate premises.",
                        poc="Inspect Probe Request Tag 0 SSID values in passive wireless capture.",
                        remediation="Enforce strict 802.1X EAP-TLS server certificate pinning and disable unnecessary off-premises auto-connect where policy permits.",
                        severity_override=Severity.LOW,
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                        cwe="CWE-200",
                        detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                    )
                )

        # 2. Authorized Endpoint Saved WLAN Profile Audit
        profile_inputs: list[tuple[str, str]] = []
        for path in client_profile_paths or []:
            profile_inputs.append((path.name, Path(path).read_text(encoding="utf-8", errors="replace")))
        if collect_local_profiles:
            for fname, _kind, raw_txt in collect_local_wlan_profile_texts():
                profile_inputs.append((fname, raw_txt))

        audited_profiles: list[dict[str, Any]] = []
        for fname, text in profile_inputs:
            tiers.append(DetectionMethod.CONFIG_INSPECTION)
            if fname.lower().endswith(".mobileconfig") or "com.apple.wifi.managed" in text:
                prof = inspect_apple_mobileconfig(text, fname)
            elif "WifiConfigStoreData" in text or "WifiConfiguration" in text:
                prof = inspect_android_wificonfig(text, fname)
            elif fname.lower().endswith(".xml") or "<WLANProfile" in text:
                prof = inspect_windows_wlan_xml(text)
                try:
                    root = ET.fromstring(text)
                    ns = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
                    auto_sw = root.findtext("w:autoSwitch", default="false", namespaces=ns).lower() == "true"
                except Exception:
                    auto_sw = False
                prof["auto_switch"] = auto_sw
            else:
                prof = inspect_linux_eap_profile(text, fname)
                prof["authentication"] = "open" if "key-mgmt=none" in text.lower() or "key_mgmt=none" in text.lower() else "configured"
                prof["connection_mode"] = "auto" if prof.get("auto_connect") else "manual"

            audited_profiles.append(prof)
            auth_l = str(prof.get("authentication", "")).lower()
            conn_l = str(prof.get("connection_mode", "")).lower()
            enc_l = str(prof.get("encryption", "")).lower()

            if auth_l == "open" and conn_l == "auto":
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M10-AUTOCONNECT-OPEN",
                        title=f"Endpoint Profile '{prof['profile_name']}' Configured for Auto-Connect to Open Network",
                        affected_asset=f"Endpoint Profile: {prof['profile_name']}",
                        evidence=f"Saved profile {fname} has authentication='{prof['authentication']}', connectionMode='{prof['connection_mode']}'.",
                        description="Automatic association to open/unencrypted SSIDs permits silent connection to rogue or Evil Twin hotspots.",
                        impact="Automatic traffic redirection and potential MITM/endpoint attack exposure.",
                        poc=f"Inspect saved WLAN profile {fname}.",
                        remediation="Disable auto-connect on open/guest WLAN profiles and purge stale public hotspot profiles via MDM/GPO.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-1188",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            if "tkip" in enc_l or "wep" in enc_l or auth_l == "wpa":
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M10-WEAK-PROFILE-CIPHER",
                        title=f"Endpoint Profile '{prof['profile_name']}' Permits Legacy WPA/WEP/TKIP Cipher",
                        affected_asset=f"Endpoint Profile: {prof['profile_name']}",
                        evidence=f"Profile {fname} specifies auth='{prof['authentication']}', encryption='{prof['encryption']}'.",
                        description="Saved wireless profile accepts deprecated cryptographic suites.",
                        impact="Exposes endpoint traffic to legacy protocol downgrades.",
                        poc=f"Audit {fname} authEncryption configuration.",
                        remediation="Remove legacy WEP/WPA/TKIP profiles and mandate WPA2-AES or WPA3.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        cwe="CWE-327",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="client_security_audit",
            title="Wireless Client Posture & Profile Audit",
            content={
                "clients_observed": len(client_list),
                "profiles_audited": audited_profiles,
                "findings": len(findings),
            },
            detection_method=tiers[0] if tiers else DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m10_client_security.json",
        )

        if not client_list and not audited_profiles:
            mod_stat = ModuleExecutionStatus.NOT_APPLICABLE
            exec_reason = "0 wireless clients observed and 0 saved WLAN profiles supplied."
        elif client_list and audited_profiles:
            mod_stat = ModuleExecutionStatus.COMPLETED
            exec_reason = f"Assessed {len(client_list)} wireless client(s) and {len(audited_profiles)} saved WLAN profile(s)."
        else:
            mod_stat = ModuleExecutionStatus.PARTIAL
            exec_reason = (
                "Client probe telemetry assessed without endpoint WLAN profiles."
                if client_list
                else "Saved WLAN profiles audited without over-the-air client capture."
            )

        cli_cnt = len(client_list) + len(audited_profiles)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=mod_stat,
            assets_discovered=cli_cnt,
            assets_in_scope=cli_cnt,
            assets_eligible=cli_cnt,
            assets_tested=cli_cnt,
            assets_assessed_ok=cli_cnt,
            coverage_pct=100.0 if cli_cnt > 0 else 0.0,
            missing_inputs=[] if (client_list and audited_profiles) else ["Saved OS WLAN profiles or over-the-air client capture"],
            execution_reason=exec_reason,
            detection_tiers_used=sorted(set(tiers), key=lambda x: x.value) if tiers else [DetectionMethod.CONFIG_INSPECTION],
            wireless_clients=client_list,
            findings=findings,
            evidence_items=[ev],
            summary=f"Assessed {len(client_list)} wireless client(s) and {len(audited_profiles)} saved WLAN profile(s); found {len(findings)} issue(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "client_security_assess", details=result.summary)
        return result
