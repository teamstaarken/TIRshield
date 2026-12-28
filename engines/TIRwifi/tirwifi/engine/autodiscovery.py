"""Network Auto-Discovery, Secure Network Profile Manager, Access-Mode Selector & Continuity Engine."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from ..controllers.api_clients import LiveControllerAPIClient
from ..core.models import (
    AccessPointRecord,
    ApprovedAPEntry,
    AssessmentAccessMode,
    EngagementRecord,
    ModuleApplicabilityRecord,
    ModuleExecutionStatus,
    NetworkChangeEvent,
    NetworkProfileRecord,
    PreflightPlanRecord,
    utc_now_iso,
)
from ..core.safety import AuthorizationError, SafetyGuard, TestingWindowError
from ..core.secrets import EncryptedSecretVault
from ..core.storage import TIRwifiStorage
from ..hardware.capabilities import CapabilityDetector
from ..hardware.network_probe import collect_full_network_context
from ..hardware.wifi_adapter import WiFiCollector


class SecureNetworkProfileManager:
    """Matches, creates, authorizes, and stores network profiles WITHOUT storing plaintext credentials."""

    def __init__(
        self,
        storage: TIRwifiStorage | None = None,
        vault: EncryptedSecretVault | None = None,
    ) -> None:
        self.storage = storage or TIRwifiStorage()
        self.vault = vault or EncryptedSecretVault()

    @staticmethod
    def _vault_scope(profile_id: str) -> str:
        return f"profile_{profile_id}"

    def store_credential(
        self,
        profile_id: str,
        secret_ref: str,
        username: str,
        secret_value: str,
    ) -> NetworkProfileRecord:
        """Persist API token, Wi-Fi credential, or RADIUS/SSH secret strictly in EncryptedSecretVault."""
        prof = self.storage.get_network_profile(profile_id)
        if prof is None:
            raise KeyError(f"Network profile '{profile_id}' not found.")
        self.vault.set_secret(self._vault_scope(profile_id), secret_ref, username, secret_value)
        if secret_ref not in prof.vault_secret_refs:
            prof.vault_secret_refs.append(secret_ref)
            self.storage.save_network_profile(prof)
        return prof

    def retrieve_credential(self, profile_id: str, secret_ref: str) -> tuple[str, str] | None:
        """Safely retrieve authorized credential from EncryptedSecretVault (Windows DPAPI / PBKDF2-Fernet)."""
        res = self.vault.get_secret(self._vault_scope(profile_id), secret_ref)
        if res is not None:
            return res
        prof = self.storage.get_network_profile(profile_id)
        if prof and prof.engagement_id:
            return self.vault.get_secret(prof.engagement_id, secret_ref)
        return None

    def available_credential_refs(self, profile: NetworkProfileRecord) -> list[str]:
        found: list[str] = []
        for ref in profile.vault_secret_refs:
            if self.retrieve_credential(profile.profile_id, ref) is not None:
                found.append(ref)
        return found

    def save_profile(
        self,
        *,
        profile_name: str,
        ssid: str = "",
        engagement_id: str = "",
        scope_type: str = "corporate",
        bssid_patterns: list[str] | None = None,
        gateway_ips: list[str] | None = None,
        subnets_cidr: list[str] | None = None,
        dns_suffixes: list[str] | None = None,
        corporate_ssids: list[str] | None = None,
        guest_ssids: list[str] | None = None,
        vlan_cidrs: list[str] | None = None,
        vlan_targets: list[str] | None = None,
        approved_aps: list[ApprovedAPEntry] | None = None,
        controller_vendor: str = "",
        controller_url: str = "",
        nac_vendor: str = "",
        nac_url: str = "",
        authorization_ref: str = "",
        authorization_verified: bool = False,
        notes: str = "",
        profile_id: str | None = None,
    ) -> NetworkProfileRecord:
        """Save or update a reusable non-secret network profile. Explicit auth ref required to verify authorization."""
        pid = profile_id or f"NETPROF-{hashlib.sha256(f'{profile_name}|{ssid}'.encode()).hexdigest()[:8].upper()}"
        verified = bool(authorization_verified and authorization_ref.strip())
        rec = NetworkProfileRecord(
            profile_id=pid,
            profile_name=profile_name,
            engagement_id=engagement_id,
            scope_type=scope_type if scope_type in ("corporate", "guest", "provisional", "lab") else "provisional",  # type: ignore[arg-type]
            ssid=ssid,
            bssid_patterns=list(bssid_patterns or []),
            gateway_ips=list(dict.fromkeys(gateway_ips or [])),
            subnets_cidr=list(dict.fromkeys(subnets_cidr or [])),
            dns_suffixes=list(dict.fromkeys(dns_suffixes or [])),
            authorized_ssids=list(dict.fromkeys([s for s in ([ssid, *(corporate_ssids or []), *(guest_ssids or [])]) if s])),
            corporate_ssids=list(corporate_ssids or ([ssid] if ssid and scope_type == "corporate" else [])),
            guest_ssids=list(guest_ssids or ([ssid] if ssid and scope_type == "guest" else [])),
            approved_aps=list(approved_aps or []),
            vlan_cidrs=list(vlan_cidrs or []),
            vlan_targets=list(vlan_targets or []),
            controller_vendor=controller_vendor,
            controller_url=controller_url,
            nac_vendor=nac_vendor,
            nac_url=nac_url,
            authorization_verified=verified,
            authorization_ref=authorization_ref.strip() if verified else "",
            notes=notes,
        )
        self.storage.save_network_profile(rec)
        return rec

    def authorize_profile(
        self,
        profile_id: str,
        *,
        authorization_ref: str,
        preferred_mode: AssessmentAccessMode | None = None,
    ) -> NetworkProfileRecord:
        if not authorization_ref.strip():
            raise AuthorizationError("Explicit written authorization reference is required to authorize a network profile.")
        prof = self.storage.get_network_profile(profile_id)
        if prof is None:
            raise KeyError(f"Network profile '{profile_id}' not found.")
        prof.authorization_verified = True
        prof.authorization_ref = authorization_ref.strip()
        if prof.scope_type == "provisional":
            prof.scope_type = "corporate"
        if preferred_mode is not None:
            prof.preferred_access_mode = preferred_mode
        prof.updated_at = utc_now_iso()
        self.storage.save_network_profile(prof)
        return prof

    def match_or_create_provisional(
        self,
        host_ctx: dict[str, Any],
        *,
        create_if_unmatched: bool = True,
    ) -> tuple[bool, NetworkProfileRecord]:
        """Match current network identity/topology against saved profiles or create un-authorized provisional profile."""
        wifi_id = host_ctx.get("network_identity", {})
        ip_cfg = host_ctx.get("ip_configuration", {})
        dns = host_ctx.get("dns", {})

        ssid = str(wifi_id.get("ssid", "") or host_ctx.get("connected_ssid", "") or host_ctx.get("ssid", "")).strip()
        bssid = str(wifi_id.get("bssid", "") or host_ctx.get("connected_bssid", "") or host_ctx.get("bssid", "")).strip().upper()
        gateways = [str(g) for g in ip_cfg.get("default_gateways", []) if g]
        subnets = [str(s) for s in ip_cfg.get("subnets_cidr", []) if s]
        suffixes = [str(s) for s in dns.get("dns_suffixes", []) if s]
        sig = str(host_ctx.get("network_signature", ""))

        matched = self.storage.match_network_profile(
            ssid=ssid,
            bssid=bssid,
            gateways=gateways,
            subnets=subnets,
            dns_suffixes=suffixes,
            network_signature=sig,
        )
        if matched is not None:
            return True, matched

        # Avoid naming provisional profiles after local Hyper-V/WSL/link-local virtual switch subnets
        non_virtual_subnets = [
            s for s in subnets if not s.startswith(("172.1", "172.2", "172.3", "169.254."))
        ]
        label = ssid or (non_virtual_subnets[0] if non_virtual_subnets else (subnets[0] if subnets else "Unidentified-Network"))
        pid = f"NETPROF-PROV-{sig[:8].upper() if sig else hashlib.sha256(label.encode()).hexdigest()[:8].upper()}"
        prov = NetworkProfileRecord(
            profile_id=pid,
            profile_name=f"Provisional: {label}",
            scope_type="provisional",
            ssid=ssid,
            bssid_patterns=[bssid] if bssid else [],
            gateway_ips=gateways,
            subnets_cidr=subnets,
            dns_suffixes=suffixes,
            network_signature=sig,
            authorized_ssids=[ssid] if ssid else [],
            authorization_verified=False,  # Network identity alone NEVER grants active test authorization!
            notes="Auto-created provisional profile from host discovery; active validation remains gated until authorized.",
        )
        if create_if_unmatched:
            self.storage.save_network_profile(prov)
        return False, prov


class NetworkChangeDetector:
    """Detects network transitions (SSID/BSSID/gateway/interface) and manages safe assessment continuity."""

    @staticmethod
    def compare_contexts(
        previous: dict[str, Any],
        current: dict[str, Any],
        *,
        active_tests_running: bool = False,
    ) -> NetworkChangeEvent:
        prev_ssid = str(previous.get("connected_ssid", "") or previous.get("network_identity", {}).get("ssid", ""))
        cur_ssid = str(current.get("connected_ssid", "") or current.get("network_identity", {}).get("ssid", ""))
        prev_bssid = str(previous.get("connected_bssid", "") or previous.get("network_identity", {}).get("bssid", "")).upper()
        cur_bssid = str(current.get("connected_bssid", "") or current.get("network_identity", {}).get("bssid", "")).upper()
        prev_gw = sorted(previous.get("ip_configuration", {}).get("default_gateways", previous.get("default_gateways", [])))
        cur_gw = sorted(current.get("ip_configuration", {}).get("default_gateways", current.get("default_gateways", [])))
        prev_sig = str(previous.get("network_signature", ""))
        cur_sig = str(current.get("network_signature", ""))

        prev_if = sorted(
            f"{i.get('name')}:{i.get('status')}"
            for i in previous.get("interfaces", [])
            if isinstance(i, dict)
        )
        cur_if = sorted(
            f"{i.get('name')}:{i.get('status')}"
            for i in current.get("interfaces", [])
            if isinstance(i, dict)
        )

        changes: list[str] = []
        if prev_ssid != cur_ssid:
            changes.append(f"SSID changed ('{prev_ssid or 'None'}' -> '{cur_ssid or 'None'}')")
        if prev_bssid != cur_bssid:
            changes.append(f"BSSID changed ('{prev_bssid or 'None'}' -> '{cur_bssid or 'None'}')")
        if prev_gw != cur_gw:
            changes.append(f"Gateway changed ({prev_gw} -> {cur_gw})")
        if prev_if != cur_if:
            changes.append("Network interface state changed")

        changed = bool(changes) or (bool(prev_sig and cur_sig and prev_sig != cur_sig))
        action: Any = "continue"
        if changed:
            action = "abort_active_tests" if active_tests_running else "pause_and_revalidate"

        return NetworkChangeEvent(
            changed=changed,
            previous_signature=prev_sig,
            current_signature=cur_sig,
            changes=changes or (["Network signature changed"] if changed else []),
            previous_ssid=prev_ssid,
            current_ssid=cur_ssid,
            previous_bssid=prev_bssid,
            current_bssid=cur_bssid,
            action_taken=action,
        )


class NetworkAutoDiscoveryEngine:
    """Network-aware preflight, access-mode selector & intelligent M01..M35 planner."""

    def __init__(
        self,
        storage: TIRwifiStorage | None = None,
        vault: EncryptedSecretVault | None = None,
    ) -> None:
        self.storage = storage or TIRwifiStorage()
        self.vault = vault or EncryptedSecretVault()
        self.profiles = SecureNetworkProfileManager(self.storage, self.vault)

    def discover_environment(
        self,
        *,
        host_context_override: dict[str, Any] | None = None,
        capabilities_override: dict[str, Any] | None = None,
        preloaded_aps: list[AccessPointRecord] | None = None,
        live_wifi_scan: bool = False,
        controller_url: str = "",
        controller_vendor: str = "cisco",
        controller_token: str = "",
    ) -> dict[str, Any]:
        """Collect connected network identity, IP/DNS/DHCP/interfaces, hardware caps, nearby APs & controller reachability."""
        host_ctx = (
            dict(host_context_override)
            if host_context_override is not None
            else collect_full_network_context(allow_subprocess=True)
        )
        caps = (
            dict(capabilities_override)
            if capabilities_override is not None
            else CapabilityDetector(allow_subprocess=True).detect_all()
        )
        nearby_aps: list[AccessPointRecord] = list(preloaded_aps or [])
        if live_wifi_scan and not nearby_aps:
            try:
                nearby_aps = WiFiCollector().collect_live_os()
            except Exception:
                nearby_aps = []

        ctrl_reachable = False
        if controller_url and controller_token:
            try:
                client = LiveControllerAPIClient(vendor=controller_vendor, base_url=controller_url, api_token=controller_token)
                snap = client.fetch_snapshot()
                ctrl_reachable = bool(snap)
            except Exception:
                ctrl_reachable = False

        return {
            "host_context": host_ctx,
            "hardware_capabilities": caps,
            "nearby_aps_count": len(nearby_aps),
            "nearby_aps": nearby_aps,
            "controller_reachable": ctrl_reachable,
        }

    def determine_access_mode(
        self,
        *,
        engagement: EngagementRecord | None,
        profile: NetworkProfileRecord,
        host_context: dict[str, Any],
        has_controller_creds: bool,
        has_vlan_scope: bool,
        active_confirmed: bool = False,
    ) -> tuple[AssessmentAccessMode, str]:
        """Select highest permissible assessment mode without confusing network association with active authorization."""
        auth_ok = False
        if engagement is not None and engagement.authorization_confirmed:
            try:
                guard = SafetyGuard(engagement)
                guard.assert_authorized(active_test=False)
                guard.assert_within_testing_window()
                auth_ok = True
            except (AuthorizationError, TestingWindowError):
                auth_ok = False

        has_formal_auth = bool(
            profile.authorization_verified
            or (
                engagement is not None
                and (
                    engagement.client_authorization_ref.strip()
                    or engagement.signed_authorization_hash.strip()
                    or engagement.authorization_document_path.strip()
                )
            )
        )
        connected_wifi = bool(host_context.get("connected_ssid") or host_context.get("network_identity", {}).get("connected"))
        has_ip = bool(host_context.get("ip_configuration", {}).get("ipv4_addresses") or host_context.get("local_ipv4s"))

        # Mode 3 requires explicit authorization + active confirmation + formal written auth ref + scope/creds
        if auth_ok and has_formal_auth and active_confirmed and (has_vlan_scope or has_controller_creds):
            return (
                AssessmentAccessMode.MODE_3_ADVANCED,
                "Formal written authorization, active confirmation, valid window, and authenticated/VLAN scope verified.",
            )

        # Mode 2 requires verified network/vault auth + controller creds or connected scoped internal reachability
        if (profile.authorization_verified or auth_ok) and (has_controller_creds or (connected_wifi and has_ip and has_vlan_scope)):
            return (
                AssessmentAccessMode.MODE_2_AUTHENTICATED,
                "Authenticated network/controller credentials verified without active Mode 3 validation gate.",
            )

        return (
            AssessmentAccessMode.MODE_1_PASSIVE,
            "Minimal passive discovery mode selected (provisional/unverified authorization or passive-only telemetry).",
        )

    def build_intelligent_plan(
        self,
        *,
        access_mode: AssessmentAccessMode,
        host_context: dict[str, Any],
        capabilities: dict[str, Any],
        profile: NetworkProfileRecord,
        engagement: EngagementRecord | None = None,
        capture_path: Path | None = None,
        bt_capture_path: Path | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        client_profile_paths: list[Path] | None = None,
        services_telemetry: dict[str, Any] | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
        spectrum_capture_path: Path | None = None,
        nearby_aps: list[AccessPointRecord] | None = None,
    ) -> tuple[list[ModuleApplicabilityRecord], list[ModuleApplicabilityRecord]]:
        """Decide which M01..M35 modules can meaningfully execute vs need additional access/hardware."""
        wifi_ok = bool(capabilities.get("wifi_adapters")) or capture_path is not None or bool(nearby_aps)
        bt_ok = bool(capabilities.get("bluetooth_adapters")) or bt_capture_path is not None
        monitor_ok = any(getattr(a, "monitor_mode_supported", False) for a in capabilities.get("wifi_adapters", [])) or capture_path is not None
        sdr_ok = bool(capabilities.get("spectrum_hardware_available")) or spectrum_capture_path is not None
        zigbee_ok = bool(capabilities.get("zigbee_thread_hardware_available")) or bool(iot_devices)
        ctrl_ok = bool(controller_snapshot) or bool(profile.controller_url and profile.vault_secret_refs)
        aps_available = bool(nearby_aps) or wifi_ok
        enterprise_aps = any("ENTERPRISE" in a.security_mode.upper() or "802.1X" in a.security_mode.upper() for a in (nearby_aps or []))
        has_profiles = bool(client_profile_paths)
        has_vlan_scope = bool(
            profile.vlan_targets or profile.vlan_cidrs
            or (engagement and (engagement.corporate_test_targets or engagement.authorized_cidrs))
        )
        connected_ssid = str(host_context.get("connected_ssid") or "").strip().lower()
        guest_set = {s.strip().lower() for s in ([*profile.guest_ssids, *(engagement.guest_ssids if engagement else [])]) if s.strip()}
        corp_set = {s.strip().lower() for s in ([*profile.corporate_ssids, *(engagement.corporate_ssids if engagement else [])]) if s.strip()}
        on_corp_not_guest = bool(connected_ssid and connected_ssid in corp_set and connected_ssid not in guest_set)

        mode_rank = {
            AssessmentAccessMode.MODE_1_PASSIVE: 1,
            AssessmentAccessMode.MODE_2_AUTHENTICATED: 2,
            AssessmentAccessMode.MODE_3_ADVANCED: 3,
        }
        cur_rank = mode_rank[access_mode]

        specs: list[tuple[str, str, AssessmentAccessMode, bool, ModuleExecutionStatus, str, list[str]]] = [
            ("M01", "Wireless Network Discovery", AssessmentAccessMode.MODE_1_PASSIVE, wifi_ok, ModuleExecutionStatus.COMPLETED if monitor_ok else ModuleExecutionStatus.PARTIAL, "Supported Wi-Fi adapter or capture file available." if wifi_ok else "No Wi-Fi adapter or PCAP capture available.", [] if wifi_ok else ["Wi-Fi adapter or --capture"]),
            ("M02", "Rogue AP Detection", AssessmentAccessMode.MODE_1_PASSIVE, aps_available, ModuleExecutionStatus.COMPLETED if (ctrl_ok or profile.approved_aps) else ModuleExecutionStatus.PARTIAL, "Wi-Fi observations available." if aps_available else "Requires Wi-Fi discovery.", [] if (ctrl_ok or profile.approved_aps) else ["Approved AP baseline / controller snapshot for full corroboration"]),
            ("M03", "WPA2/WPA3 Security", AssessmentAccessMode.MODE_1_PASSIVE, aps_available, ModuleExecutionStatus.COMPLETED, "Observable wireless security parameters available." if aps_available else "No wireless APs.", [] if aps_available else ["Observed AP security configurations"]),
            ("M04", "Enterprise 802.1X / EAP", AssessmentAccessMode.MODE_2_AUTHENTICATED, enterprise_aps or ctrl_ok or has_profiles, ModuleExecutionStatus.COMPLETED if (ctrl_ok and monitor_ok) else ModuleExecutionStatus.PARTIAL, "Enterprise EAP / controller / WLAN profiles present." if (enterprise_aps or ctrl_ok or has_profiles) else "No Enterprise SSIDs, RADIUS config, or EAP profiles.", [] if (enterprise_aps or ctrl_ok or has_profiles) else ["Enterprise SSID or controller/profile inputs"]),
            ("M05", "Evil Twin Assessment", AssessmentAccessMode.MODE_1_PASSIVE, aps_available, ModuleExecutionStatus.COMPLETED if cur_rank >= 3 and has_profiles else ModuleExecutionStatus.PARTIAL, "Passive impersonation indicators available; simulation gated to Mode 3." if aps_available else "No wireless APs.", [] if cur_rank >= 3 else ["Mode 3 explicit authorization for isolated simulation"]),
            ("M06", "Guest-to-Corporate VLAN Isolation", AssessmentAccessMode.MODE_3_ADVANCED, has_vlan_scope and cur_rank >= 2 and not on_corp_not_guest, ModuleExecutionStatus.BLOCKED if (has_vlan_scope and on_corp_not_guest) else (ModuleExecutionStatus.COMPLETED if has_vlan_scope else ModuleExecutionStatus.NOT_APPLICABLE), "Authorized VLAN test targets & guest-context ready." if (has_vlan_scope and not on_corp_not_guest) else ("Host currently on Corporate SSID; Guest isolation probe blocked until connected to Guest SSID." if on_corp_not_guest else "Missing authorized VLAN target scope."), ["Guest SSID association"] if on_corp_not_guest else ([] if has_vlan_scope else ["Authorized VLAN CIDR / targets"])),
            ("M07", "Bluetooth & BLE Security", AssessmentAccessMode.MODE_1_PASSIVE, bt_ok, ModuleExecutionStatus.COMPLETED, "Compatible Bluetooth/BLE adapter or capture available." if bt_ok else "No Bluetooth/BLE adapter or capture available.", [] if bt_ok else ["Bluetooth adapter or --bt-capture"]),
            ("M08", "Infrastructure Configuration", AssessmentAccessMode.MODE_2_AUTHENTICATED, ctrl_ok or aps_available, ModuleExecutionStatus.COMPLETED if ctrl_ok else ModuleExecutionStatus.PARTIAL, "Controller/AP config available." if ctrl_ok else "Only passive AP management hints available.", [] if ctrl_ok else ["Authorized controller/API snapshot"]),
            ("M09", "Firmware & Protocol CVEs", AssessmentAccessMode.MODE_1_PASSIVE, ctrl_ok or aps_available or bt_ok, ModuleExecutionStatus.COMPLETED if ctrl_ok else ModuleExecutionStatus.PARTIAL, "Controller/firmware inventory available." if ctrl_ok else "No AP/WLC firmware inventory; unknown KRACK patch levels will stay UNVERIFIED.", [] if ctrl_ok else ["AP/WLC manufacturer, model & firmware inventory"]),
            ("M10", "Client Security Posture", AssessmentAccessMode.MODE_2_AUTHENTICATED, has_profiles or monitor_ok, ModuleExecutionStatus.COMPLETED if (has_profiles and monitor_ok) else (ModuleExecutionStatus.PARTIAL if (has_profiles or monitor_ok) else ModuleExecutionStatus.NOT_APPLICABLE), "Client profiles or monitor probe capture available." if (has_profiles or monitor_ok) else "0 client captures or endpoint WLAN profiles available.", [] if (has_profiles or monitor_ok) else ["Monitor PCAP or saved WLAN profiles"]),
            ("M16", "Advanced 802.11 Protocol", AssessmentAccessMode.MODE_1_PASSIVE, aps_available, ModuleExecutionStatus.COMPLETED if monitor_ok else ModuleExecutionStatus.PARTIAL, "802.11 protocol capabilities evaluated." if aps_available else "No AP telemetry.", [] if monitor_ok else ["Raw 802.11 monitor capture for beacon/FT/EAPOL anomalies"]),
            ("M17", "RF Spectrum & Interference", AssessmentAccessMode.MODE_1_PASSIVE, sdr_ok or aps_available, ModuleExecutionStatus.COMPLETED if sdr_ok else (ModuleExecutionStatus.PARTIAL if aps_available else ModuleExecutionStatus.UNSUPPORTED), "Dedicated SDR telemetry." if sdr_ok else ("Wi-Fi channel coexistence heuristic only (no SDR)." if aps_available else "No RF spectrum hardware or AP scan data."), [] if sdr_ok else ["External SDR hardware (e.g. RTL-SDR/rtl_power)"]),
            ("M18", "Wireless NAC & MAB", AssessmentAccessMode.MODE_2_AUTHENTICATED, bool(ctrl_ok and controller_snapshot and controller_snapshot.get("nac_policy")), ModuleExecutionStatus.COMPLETED, "NAC/controller policy available." if (ctrl_ok and controller_snapshot and controller_snapshot.get("nac_policy")) else "No NAC/ClearPass/ISE policy snapshot available.", [] if ctrl_ok else ["NAC export / API credentials"]),
            ("M19", "Wireless Network Services", AssessmentAccessMode.MODE_2_AUTHENTICATED, bool(services_telemetry) or monitor_ok or cur_rank >= 2, ModuleExecutionStatus.COMPLETED if services_telemetry else ModuleExecutionStatus.PARTIAL, "Host/PCAP network services telemetry available." if (services_telemetry or monitor_ok or cur_rank >= 2) else "No services telemetry.", []),
            ("M20", "Wireless IoT & Zigbee Security", AssessmentAccessMode.MODE_2_AUTHENTICATED, zigbee_ok, ModuleExecutionStatus.COMPLETED if iot_devices else ModuleExecutionStatus.NOT_APPLICABLE, "IoT or Zigbee capture inputs available." if zigbee_ok else "No IoT devices or Zigbee radio supplied.", [] if zigbee_ok else ["IoT inventory or Zigbee dongle/ZEP capture"]),
            ("M22", "Multi-Vendor Hardening Benchmark", AssessmentAccessMode.MODE_2_AUTHENTICATED, ctrl_ok, ModuleExecutionStatus.COMPLETED, "Authorized controller config available." if ctrl_ok else "Requires controller export or API credentials.", [] if ctrl_ok else ["Controller/API configuration access"]),
            ("M26", "Wireless Attack Surface", AssessmentAccessMode.MODE_1_PASSIVE, aps_available or bool(services_telemetry), ModuleExecutionStatus.COMPLETED, "Wireless RF / gateway surface observable.", []),
            ("M27", "Advanced RADIUS & PKI Auth", AssessmentAccessMode.MODE_3_ADVANCED, ctrl_ok and bool(controller_snapshot and (controller_snapshot.get("radius_servers") or controller_snapshot.get("certificates"))), ModuleExecutionStatus.COMPLETED, "RADIUS / PKI certificate configuration supplied." if ctrl_ok else "Requires Mode 2/3 authorized RADIUS/AAA telemetry.", [] if ctrl_ok else ["RADIUS / EAP-TLS PKI telemetry"]),
            ("M28", "Resilience & Availability", AssessmentAccessMode.MODE_2_AUTHENTICATED, ctrl_ok or aps_available, ModuleExecutionStatus.COMPLETED if ctrl_ok else ModuleExecutionStatus.PARTIAL, "Architecture resilience & AP coverage check ready.", [] if ctrl_ok else ["Controller HA/backup telemetry"]),
            ("M29", "Configuration Drift Detection", AssessmentAccessMode.MODE_2_AUTHENTICATED, ctrl_ok, ModuleExecutionStatus.PARTIAL if not ctrl_ok else ModuleExecutionStatus.COMPLETED, "Controller snapshot ready for baseline diff." if ctrl_ok else "Requires baseline & current controller config.", [] if ctrl_ok else ["Golden baseline + controller config"]),
            ("M30", "Credential & Secret Exposure", AssessmentAccessMode.MODE_2_AUTHENTICATED, has_profiles or ctrl_ok, ModuleExecutionStatus.COMPLETED, "Endpoint profiles/controller exports inspected safely (non-disclosing)." if (has_profiles or ctrl_ok) else "No config exports or WLAN profiles supplied.", [] if (has_profiles or ctrl_ok) else ["WLAN profiles or controller backup"]),
            ("M31", "Multi-Zone Network Segmentation", AssessmentAccessMode.MODE_3_ADVANCED, has_vlan_scope or bool(controller_snapshot and controller_snapshot.get("segmentation_policy")), ModuleExecutionStatus.COMPLETED if cur_rank >= 3 else ModuleExecutionStatus.PARTIAL, "Multi-zone ACL policy / scoped probes ready." if (has_vlan_scope or ctrl_ok) else "Requires Mode 3 authorization & segmentation policy.", [] if cur_rank >= 3 else ["Mode 3 explicit authorization"]),
            ("M32", "Asset Fingerprinting", AssessmentAccessMode.MODE_1_PASSIVE, aps_available or bt_ok, ModuleExecutionStatus.COMPLETED, "Multi-attribute asset fingerprinting ready.", []),
            ("M33", "Compliance Benchmark", AssessmentAccessMode.MODE_1_PASSIVE, aps_available or ctrl_ok or bt_ok, ModuleExecutionStatus.COMPLETED if ctrl_ok else ModuleExecutionStatus.PARTIAL, "Applicable enterprise/Wi-Fi/BT baseline checks selected.", [] if ctrl_ok else ["Controller telemetry for admin/logging baselines"]),
            ("M34", "Assessment Coverage Engine", AssessmentAccessMode.MODE_1_PASSIVE, True, ModuleExecutionStatus.COMPLETED, "Always computes explicit scope coverage & capability gaps.", []),
            ("M35", "Finding Quality Verification Engine", AssessmentAccessMode.MODE_1_PASSIVE, True, ModuleExecutionStatus.COMPLETED, "Always verifies deduplication, E1/KRACK/RF gates & risk consistency.", []),
        ]

        selected: list[ModuleApplicabilityRecord] = []
        skipped: list[ModuleApplicabilityRecord] = []
        for mid, mname, req_mode, tech_ok, pred_stat, reason, missing in specs:
            mode_ok = cur_rank >= mode_rank[req_mode]
            if not mode_ok and mid in ("M06", "M27", "M31"):
                rec = ModuleApplicabilityRecord(
                    module_id=mid,
                    module_name=mname,
                    selected=False,
                    required_access_mode=req_mode,
                    predicted_status=ModuleExecutionStatus.BLOCKED,
                    reason=f"Requires {req_mode.value} (current mode: {access_mode.value}).",
                    missing_conditions=list(dict.fromkeys([*missing, req_mode.value])),
                )
                skipped.append(rec)
                continue
            if tech_ok:
                selected.append(
                    ModuleApplicabilityRecord(
                        module_id=mid,
                        module_name=mname,
                        selected=True,
                        required_access_mode=req_mode,
                        predicted_status=pred_stat,
                        reason=reason,
                        missing_conditions=missing,
                    )
                )
            else:
                skipped.append(
                    ModuleApplicabilityRecord(
                        module_id=mid,
                        module_name=mname,
                        selected=False,
                        required_access_mode=req_mode,
                        predicted_status=pred_stat,
                        reason=reason,
                        missing_conditions=missing,
                    )
                )
        return selected, skipped

    def run_preflight(
        self,
        *,
        engagement: EngagementRecord | None = None,
        host_context_override: dict[str, Any] | None = None,
        capabilities_override: dict[str, Any] | None = None,
        preloaded_aps: list[AccessPointRecord] | None = None,
        live_wifi_scan: bool = False,
        capture_path: Path | None = None,
        bt_capture_path: Path | None = None,
        controller_snapshot: dict[str, Any] | None = None,
        client_profile_paths: list[Path] | None = None,
        services_telemetry: dict[str, Any] | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
        spectrum_capture_path: Path | None = None,
        active_confirmed: bool = False,
        create_provisional_profile: bool = True,
    ) -> tuple[PreflightPlanRecord, NetworkProfileRecord]:
        """Execute full 6-stage startup validation & return PreflightPlanRecord + matched/provisional NetworkProfileRecord."""
        # 1 & 2: Detect network identity & collect host parameters + capabilities
        env = self.discover_environment(
            host_context_override=host_context_override,
            capabilities_override=capabilities_override,
            preloaded_aps=preloaded_aps,
            live_wifi_scan=live_wifi_scan,
        )
        host_ctx = env["host_context"]
        caps = env["hardware_capabilities"]

        # 3: Match saved profile or create provisional un-authorized profile
        matched, profile = self.profiles.match_or_create_provisional(
            host_ctx, create_if_unmatched=create_provisional_profile
        )
        if engagement is None and profile.engagement_id:
            engagement = self.storage.get_engagement(profile.engagement_id)

        # 4: Validate vault credentials & optional controller connectivity
        avail_creds = self.profiles.available_credential_refs(profile)
        ctrl_tok = ""
        for cand_ref in ("controller_api_token", "api_token", f"{profile.controller_vendor}_api_token"):
            sec = self.profiles.retrieve_credential(profile.profile_id, cand_ref)
            if sec and sec[1]:
                ctrl_tok = sec[1]
                break

        ctrl_reachable = bool(controller_snapshot)
        if not ctrl_reachable and profile.controller_url and ctrl_tok:
            probe = self.discover_environment(
                host_context_override=host_ctx,
                capabilities_override=caps,
                controller_url=profile.controller_url,
                controller_vendor=profile.controller_vendor or "cisco",
                controller_token=ctrl_tok,
            )
            ctrl_reachable = bool(probe["controller_reachable"])

        has_ctrl_creds = bool(controller_snapshot or ctrl_tok)
        has_vlan_scope = bool(
            profile.vlan_targets
            or profile.vlan_cidrs
            or (engagement and (engagement.corporate_test_targets or engagement.authorized_cidrs))
        )

        # 5: Determine highest safe access mode
        access_mode, mode_reason = self.determine_access_mode(
            engagement=engagement,
            profile=profile,
            host_context=host_ctx,
            has_controller_creds=has_ctrl_creds,
            has_vlan_scope=has_vlan_scope,
            active_confirmed=active_confirmed,
        )

        # 6: Intelligent module eligibility planning across M01..M35
        selected, skipped = self.build_intelligent_plan(
            access_mode=access_mode,
            host_context=host_ctx,
            capabilities=caps,
            profile=profile,
            engagement=engagement,
            capture_path=capture_path,
            bt_capture_path=bt_capture_path,
            controller_snapshot=controller_snapshot,
            client_profile_paths=client_profile_paths,
            services_telemetry=services_telemetry,
            iot_devices=iot_devices,
            spectrum_capture_path=spectrum_capture_path,
            nearby_aps=env["nearby_aps"],
        )

        warnings: list[str] = []
        if not matched:
            warnings.append(
                f"Unrecognized network encountered; saved provisional profile '{profile.profile_id}' (authorization_verified=False). "
                "Only Mode 1 Passive checks are allowed until an operator supplies formal authorization."
            )
        if not profile.authorization_verified and not (engagement and engagement.authorization_confirmed):
            warnings.append("Formal written authorization missing — Mode 3 active testing blocked (network identity alone is never proof of authorization).")

        wifi_id = host_ctx.get("network_identity", {})
        startup_seq = [
            f"1. Network detected: SSID='{wifi_id.get('ssid') or 'N/A'}', BSSID='{wifi_id.get('bssid') or 'N/A'}', Type='{wifi_id.get('network_type') or 'N/A'}'",
            f"2. Parameters collected: IPv4={host_ctx['ip_configuration']['ipv4_addresses']}, GW={host_ctx['ip_configuration']['default_gateways']}, DNS={host_ctx['dns']['dns_servers']}, DHCP={host_ctx['dhcp']['dhcp_servers']}",
            f"3. Network profile {'matched' if matched else 'provisioned'}: '{profile.profile_name}' ({profile.profile_id}, AuthVerified={profile.authorization_verified})",
            f"4. Access validated: {access_mode.value} (VaultCreds={len(avail_creds)}, ControllerReachable={ctrl_reachable})",
            f"5. Hardware capabilities checked: WiFi={len(caps.get('wifi_adapters', []))}, BT={len(caps.get('bluetooth_adapters', []))}, SDR={caps.get('spectrum_hardware_available')}, Zigbee={caps.get('zigbee_thread_hardware_available')}",
            f"6. Dynamic plan generated: {len(selected)} runnable modules selected, {len(skipped)} skipped/blocked",
        ]

        plan = PreflightPlanRecord(
            network_detected=bool(wifi_id.get("connected") or host_ctx["ip_configuration"]["ipv4_addresses"]),
            profile_matched=matched,
            profile_id=profile.profile_id,
            profile_name=profile.profile_name,
            engagement_id=engagement.engagement_id if engagement else profile.engagement_id,
            selected_access_mode=access_mode,
            access_mode_reason=mode_reason,
            authorization_verified=bool(profile.authorization_verified or (engagement and engagement.authorization_confirmed)),
            controller_reachable=ctrl_reachable,
            vault_credentials_available=avail_creds,
            host_context=host_ctx,
            hardware_capabilities={
                "os": caps.get("os", ""),
                "wifi_adapters": [
                    w.model_dump(mode="json") if hasattr(w, "model_dump") else w
                    for w in caps.get("wifi_adapters", [])
                ],
                "bluetooth_adapters": [
                    b.model_dump(mode="json") if hasattr(b, "model_dump") else b
                    for b in caps.get("bluetooth_adapters", [])
                ],
                "global_feature_matrix": {
                    str(k): (v.value if hasattr(v, "value") else str(v))
                    for k, v in caps.get("global_feature_matrix", {}).items()
                },
            },
            selected_modules=selected,
            skipped_or_blocked_modules=skipped,
            startup_sequence=startup_seq,
            warnings=warnings,
        )
        return plan, profile
