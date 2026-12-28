"""Offline IEEE OUI & Bluetooth SIG Company ID / GATT UUID lookup registry."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_OUI_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "oui_vendors.json"


def normalize_mac(mac: str) -> str:
    """Normalize MAC/BSSID into uppercase colon-separated AA:BB:CC:DD:EE:FF."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(cleaned) != 12:
        return (mac or "").strip().upper()
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))


def is_locally_administered_mac(mac: str) -> bool:
    """Detect IEEE 802 locally administered MAC bit (bit 1 of first octet, common in MAC randomization)."""
    norm = normalize_mac(mac)
    parts = norm.split(":")
    if len(parts) != 6:
        return False
    try:
        first_octet = int(parts[0], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


class OUIEntrezRegistry:
    """Offline lookup for Wi-Fi AP OUI vendors, consumer-grade devices, and Bluetooth SIG metadata."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or _OUI_DB_PATH)
        raw = json.loads(self.db_path.read_text(encoding="utf-8"))
        self._ouis: dict[str, dict[str, Any]] = {
            k.upper(): v for k, v in raw.get("ouis", {}).items()
        }
        self._bt_companies: dict[str, str] = {
            k.upper(): v for k, v in raw.get("bt_company_ids", {}).items()
        }
        self._gatt_uuids: dict[str, dict[str, str]] = {
            k.upper(): v for k, v in raw.get("bt_gatt_service_uuids", {}).items()
        }

    def lookup_mac(self, mac: str) -> dict[str, Any]:
        norm = normalize_mac(mac)
        prefix = norm[:8]
        info = self._ouis.get(prefix)
        randomized = is_locally_administered_mac(norm)
        if info:
            return {
                "mac": norm,
                "oui": prefix,
                "vendor": str(info.get("vendor", "Unknown")),
                "category": str(info.get("category", "unknown")),
                "consumer_grade": bool(info.get("consumer_grade", False)),
                "locally_administered": randomized,
            }
        return {
            "mac": norm,
            "oui": prefix,
            "vendor": "Locally Administered / Randomized MAC" if randomized else "Unknown",
            "category": "randomized_or_unknown" if randomized else "unknown",
            "consumer_grade": False,
            "locally_administered": randomized,
        }

    def lookup_bt_company(self, company_id: str | int) -> str:
        if isinstance(company_id, int):
            key = f"0X{company_id:04X}"
        else:
            raw = str(company_id).strip().upper()
            key = raw if raw.startswith("0X") else f"0X{raw}"
        return self._bt_companies.get(key, "Unknown")

    def lookup_gatt_uuid(self, uuid_str: str) -> dict[str, str]:
        cleaned = str(uuid_str).strip().upper().replace("-", "")
        if len(cleaned) == 32 and cleaned.endswith("00001000800000805F9B34FB"):
            short = cleaned[4:8]
        elif len(cleaned) <= 4:
            short = cleaned.zfill(4)
        else:
            short = cleaned
        return self._gatt_uuids.get(short, {"name": f"Custom/Vendor UUID ({uuid_str})", "sensitivity": "unknown"})
