"""Authorized wireless controller integration (7 enterprise vendors: JSON/YAML/CLI exports + live APIs)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from ..core.models import ApprovedAPEntry
from ..core.oui import normalize_mac
from ..core.secrets import SecretRedactor
from .parsers import parse_vendor_text_config


class WirelessControllerClient:
    """Normalizes authorized enterprise WLC inventory & configuration snapshots for M2/M8/M9/M22."""

    SUPPORTED_VENDORS = (
        "cisco",
        "aruba",
        "fortinet",
        "juniper_mist",
        "unifi",
        "ruckus",
        "omada",
        "meraki",
        "generic",
    )

    @classmethod
    def load_controller_snapshot(cls, path: Path, *, vendor_hint: str = "") -> dict[str, Any]:
        p = Path(path)
        raw_text = p.read_text(encoding="utf-8")
        if p.suffix.lower() in (".cfg", ".txt", ".conf"):
            return parse_vendor_text_config(raw_text, vendor_hint=vendor_hint)
        if p.suffix.lower() in (".yaml", ".yml"):
            data = yaml.safe_load(raw_text) or {}
        else:
            data = json.loads(raw_text)

        vendor = str(data.get("controller_vendor", "generic")).strip()
        product = str(data.get("controller_product", "WLC")).strip()
        firmware = str(data.get("firmware_version", "Unknown")).strip()

        approved_aps: list[ApprovedAPEntry] = []
        for item in data.get("managed_aps", data.get("approved_aps", [])):
            bssid = normalize_mac(str(item.get("bssid") or item.get("mac") or ""))
            if not bssid:
                continue
            approved_aps.append(
                ApprovedAPEntry(
                    bssid=bssid,
                    ssid=str(item.get("ssid", "")),
                    vendor=str(item.get("vendor", vendor)),
                    expected_security=str(item.get("expected_security", item.get("security", ""))),
                    expected_band=str(item.get("band", "")),
                    expected_channel=int(item["channel"]) if item.get("channel") else None,
                    location=str(item.get("location", "")),
                    controller_managed=True,
                )
            )

        rogue_alerts = list(data.get("controller_rogue_detections", []))
        management_cfg = SecretRedactor.redact_mapping(dict(data.get("management_config", {})))
        radius_servers = list(data.get("radius_servers", []))
        ssids_config = list(data.get("wlan_profiles", []))

        return {
            "controller_vendor": vendor,
            "controller_product": product,
            "firmware_version": firmware,
            "managed_aps": approved_aps,
            "controller_rogue_detections": rogue_alerts,
            "management_config": management_cfg,
            "radius_servers": radius_servers,
            "wlan_profiles": ssids_config,
            "nac_policy": dict(data.get("nac_policy", {})),
        }
