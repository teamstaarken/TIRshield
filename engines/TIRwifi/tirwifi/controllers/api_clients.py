"""Read-only authenticated REST API clients for Enterprise Wireless Controllers & NAC platforms."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import httpx

from ..core.models import ApprovedAPEntry
from ..core.oui import normalize_mac
from ..core.secrets import SecretRedactor

VENDOR_API_PROFILES: dict[str, dict[str, str]] = {
    "cisco": {
        "product": "Cisco Catalyst Center / WLC RESTCONF",
        "aps_path": "/dna/intent/api/v1/network-device",
        "rogues_path": "/dna/intent/api/v1/security/rogue/aps",
        "settings_path": "/dna/intent/api/v1/network-device/config",
        "auth_header": "X-Auth-Token",
    },
    "aruba": {
        "product": "HPE Aruba Central / AOS API",
        "aps_path": "/monitoring/v2/aps",
        "rogues_path": "/rapids/v1/rogue_aps",
        "settings_path": "/configuration/v1/ap_settings",
        "auth_header": "Authorization",
    },
    "fortinet": {
        "product": "Fortinet FortiGate / FortiManager API",
        "aps_path": "/api/v2/monitor/wifi/managed_ap",
        "rogues_path": "/api/v2/monitor/wifi/rogue_ap",
        "settings_path": "/api/v2/cmdb/wireless-controller/setting",
        "auth_header": "Authorization",
    },
    "juniper_mist": {
        "product": "Juniper Mist Cloud API",
        "aps_path": "/api/v1/orgs/self/devices",
        "rogues_path": "/api/v1/orgs/self/rogues",
        "settings_path": "/api/v1/orgs/self/setting",
        "auth_header": "Authorization",
    },
    "unifi": {
        "product": "Ubiquiti UniFi Network API",
        "aps_path": "/proxy/network/api/s/default/stat/device",
        "rogues_path": "/proxy/network/api/s/default/stat/rogueap",
        "settings_path": "/proxy/network/api/s/default/get/setting",
        "auth_header": "Authorization",
    },
    "ruckus": {
        "product": "Ruckus SmartZone Public API",
        "aps_path": "/wsg/api/public/v11_1/aps",
        "rogues_path": "/wsg/api/public/v11_1/rkszones/rogueaps",
        "settings_path": "/wsg/api/public/v11_1/system/summary",
        "auth_header": "Authorization",
    },
    "omada": {
        "product": "TP-Link Omada SDN OpenAPI",
        "aps_path": "/openapi/v1/sites/default/devices",
        "rogues_path": "/openapi/v1/sites/default/insight/rogue-aps",
        "settings_path": "/openapi/v1/sites/default/setting",
        "auth_header": "Authorization",
    },
    "meraki": {
        "product": "Cisco Meraki Dashboard API v1",
        "aps_path": "/api/v1/organizations/self/devices",
        "rogues_path": "/api/v1/networks/self/wireless/airMarshal",
        "settings_path": "/api/v1/networks/self/wireless/settings",
        "auth_header": "X-Cisco-Meraki-API-Key",
    },
}

NAC_API_PROFILES: dict[str, dict[str, str]] = {
    "cisco_ise": {
        "name": "Cisco ISE ERS/OpenAPI",
        "policy_path": "/ers/config/networkdevice",
        "auth_policy_path": "/api/v1/policy/network-access/policy-sets",
    },
    "aruba_clearpass": {
        "name": "HPE Aruba ClearPass Policy Manager",
        "policy_path": "/api/service",
        "auth_policy_path": "/api/enforcement-policy",
    },
}


def _validate_base_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("https", "http"):
        raise ValueError(f"Unsupported API URL scheme '{parsed.scheme}'. Use https:// or http://.")
    if not parsed.netloc:
        raise ValueError("API base URL must include host/port.")
    return url.rstrip("/")


def _normalize_ap_entry(item: dict[str, Any], vendor: str) -> ApprovedAPEntry | None:
    bssid = normalize_mac(
        str(item.get("bssid") or item.get("mac") or item.get("macAddress") or item.get("serial_mac") or "")
    )
    if not bssid or len(bssid) != 17:
        return None
    return ApprovedAPEntry(
        bssid=bssid,
        ssid=str(item.get("ssid") or item.get("essid") or ""),
        vendor=str(item.get("vendor") or vendor),
        expected_security=str(item.get("expected_security") or item.get("security") or ""),
        expected_band=str(item.get("band") or ""),
        expected_channel=int(item["channel"]) if str(item.get("channel", "")).isdigit() else None,
        location=str(item.get("location") or item.get("site") or ""),
        controller_managed=True,
    )


class LiveControllerAPIClient:
    """Read-only authenticated REST API client normalizing 7+ enterprise controller vendors."""

    def __init__(
        self,
        *,
        vendor: str,
        base_url: str,
        api_token: str = "",
        verify_tls: bool = True,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        v_key = vendor.strip().lower().replace("-", "_").replace(" ", "_")
        if v_key == "ubiquiti":
            v_key = "unifi"
        elif v_key in ("tp_link", "tplink"):
            v_key = "omada"
        elif v_key in ("mist", "juniper"):
            v_key = "juniper_mist"
        if v_key not in VENDOR_API_PROFILES:
            raise ValueError(f"Unsupported controller API vendor '{vendor}'. Supported: {sorted(VENDOR_API_PROFILES)}")
        self.vendor_key = v_key
        self.profile = VENDOR_API_PROFILES[v_key]
        self.base_url = _validate_base_url(base_url)
        self.api_token = api_token
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_token:
            hdr_name = self.profile["auth_header"]
            headers[hdr_name] = (
                f"Bearer {self.api_token}"
                if hdr_name == "Authorization" and not self.api_token.startswith(("Bearer ", "Token "))
                else self.api_token
            )
        return headers

    def _safe_get_json(self, client: httpx.Client, path: str) -> Any:
        resp = client.get(f"{self.base_url}{path}", headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def fetch_snapshot(self) -> dict[str, Any]:
        """Fetch read-only managed APs, rogues, firmware, and settings from controller API."""
        with httpx.Client(timeout=self.timeout, verify=self.verify_tls, transport=self.transport) as client:
            aps_raw = self._safe_get_json(client, self.profile["aps_path"])
            try:
                rogues_raw = self._safe_get_json(client, self.profile["rogues_path"])
            except Exception:
                rogues_raw = {}
            try:
                settings_raw = self._safe_get_json(client, self.profile["settings_path"])
            except Exception:
                settings_raw = {}

        ap_items = (
            aps_raw
            if isinstance(aps_raw, list)
            else aps_raw.get("response") or aps_raw.get("aps") or aps_raw.get("data") or aps_raw.get("results") or []
        )
        managed_aps: list[ApprovedAPEntry] = []
        for item in ap_items:
            if isinstance(item, dict):
                entry = _normalize_ap_entry(item, self.vendor_key)
                if entry is not None:
                    managed_aps.append(entry)

        rogues = (
            rogues_raw
            if isinstance(rogues_raw, list)
            else rogues_raw.get("rogues") or rogues_raw.get("data") or rogues_raw.get("response") or []
        )
        cfg_src = settings_raw.get("data", settings_raw) if isinstance(settings_raw, dict) else {}
        if isinstance(cfg_src, list) and cfg_src and isinstance(cfg_src[0], dict):
            cfg_src = cfg_src[0]

        fw = str(
            cfg_src.get("firmware_version")
            or cfg_src.get("version")
            or (ap_items[0].get("softwareVersion") if ap_items and isinstance(ap_items[0], dict) else "")
            or "Unknown"
        )
        mgmt_cfg = SecretRedactor.redact_mapping(dict(cfg_src.get("management_config") or cfg_src))
        return {
            "controller_vendor": self.vendor_key.replace("_", " ").title(),
            "controller_product": self.profile["product"],
            "firmware_version": fw,
            "managed_aps": managed_aps,
            "controller_rogue_detections": list(rogues),
            "management_config": mgmt_cfg,
            "radius_servers": list(cfg_src.get("radius_servers", [])),
            "wlan_profiles": list(cfg_src.get("wlan_profiles", [])),
            "nac_policy": dict(cfg_src.get("nac_policy", {})),
            "clients": list(cfg_src.get("clients", [])),
            "controller_events": list(cfg_src.get("controller_events", cfg_src.get("events", []))),
        }


class LiveNACAPIClient:
    """Read-only authenticated REST API client for Cisco ISE and Aruba ClearPass NAC posture."""

    def __init__(
        self,
        *,
        vendor: str,
        base_url: str,
        api_token: str = "",
        verify_tls: bool = True,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        v_key = vendor.strip().lower().replace("-", "_").replace(" ", "_")
        if v_key not in NAC_API_PROFILES:
            raise ValueError(f"Unsupported NAC vendor '{vendor}'. Supported: {sorted(NAC_API_PROFILES)}")
        self.vendor_key = v_key
        self.profile = NAC_API_PROFILES[v_key]
        self.base_url = _validate_base_url(base_url)
        self.api_token = api_token
        self.verify_tls = verify_tls
        self.timeout = timeout
        self.transport = transport

    def fetch_nac_policy(self) -> dict[str, Any]:
        """Fetch read-only NAC policy metadata normalized for M18 assessment."""
        headers = {"Accept": "application/json"}
        if self.api_token:
            headers["Authorization"] = (
                f"Bearer {self.api_token}" if not self.api_token.startswith(("Bearer ", "Basic ")) else self.api_token
            )
        with httpx.Client(timeout=self.timeout, verify=self.verify_tls, transport=self.transport) as client:
            resp = client.get(f"{self.base_url}{self.profile['auth_policy_path']}", headers=headers)
            resp.raise_for_status()
            raw = resp.json()

        data = raw.get("nac_policy", raw) if isinstance(raw, dict) else {}
        policy_items = (raw.get("response") or raw.get("items") or []) if isinstance(raw, dict) else []
        return {
            "nac_server": f"{self.profile['name']} ({self.base_url})",
            "mab_enabled": bool(data.get("mab_enabled", False)),
            "mab_strict_device_profiling": bool(data.get("mab_strict_device_profiling", False)),
            "mab_restricted_acl": bool(data.get("mab_restricted_acl", False)),
            "allows_unmanaged_devices_on_corp": bool(data.get("allows_unmanaged_devices_on_corp", False)),
            "dynamic_vlan_enabled": bool(data.get("dynamic_vlan_enabled", True)),
            "guest_self_registration_unmoderated": bool(data.get("guest_self_registration_unmoderated", False)),
            "quarantine_vlan_configured": bool(data.get("quarantine_vlan_configured", True)),
            "raw_policy_count": len(policy_items) if isinstance(policy_items, list) else 0,
        }
