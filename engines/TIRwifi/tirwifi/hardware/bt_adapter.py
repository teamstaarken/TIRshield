"""Bluetooth & BLE passive & read-only GATT collector (Windows PnP, Linux BlueZ, optional bleak, offline JSON)."""

from __future__ import annotations

import asyncio
import json
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..core.models import BluetoothDeviceRecord, DetectionMethod
from ..core.oui import OUIEntrezRegistry, is_locally_administered_mac, normalize_mac


def bleak_available() -> bool:
    try:
        __import__("bleak")
        return True
    except ImportError:
        return False


def parse_windows_pnp_bluetooth(pnp_text: str, oui_registry: OUIEntrezRegistry | None = None) -> list[BluetoothDeviceRecord]:
    """Parse Windows PnP Bluetooth enumeration output into passive inventory records."""
    reg = oui_registry or OUIEntrezRegistry()
    devices: dict[str, BluetoothDeviceRecord] = {}
    for line in pnp_text.splitlines():
        m = re.search(r"(BTHENUM|BTHLE)\\DEV_([0-9A-Fa-f]{12}).*?\|\s*(.+)$", line.strip())
        if not m:
            continue
        proto = "BLE" if m.group(1).upper() == "BTHLE" else "BR/EDR"
        addr = normalize_mac(m.group(2))
        name = m.group(3).strip()
        oui = reg.lookup_mac(addr)
        addr_type = "Random Static" if (proto == "BLE" and is_locally_administered_mac(addr)) else "Public"
        devices[addr] = BluetoothDeviceRecord(
            address=addr,
            address_type=addr_type,  # type: ignore[arg-type]
            device_name=name,
            protocol_type=proto,  # type: ignore[arg-type]
            manufacturer=oui["vendor"],
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
        )
    return list(devices.values())


def parse_linux_bluetoothctl(output: str, oui_registry: OUIEntrezRegistry | None = None) -> list[BluetoothDeviceRecord]:
    reg = oui_registry or OUIEntrezRegistry()
    out: list[BluetoothDeviceRecord] = []
    for line in output.splitlines():
        m = re.match(r"^\s*Device\s+([0-9A-Fa-f:]{17})\s+(.*)$", line.strip())
        if not m:
            continue
        addr = normalize_mac(m.group(1))
        name = m.group(2).strip()
        oui = reg.lookup_mac(addr)
        out.append(
            BluetoothDeviceRecord(
                address=addr,
                address_type="Random Static" if is_locally_administered_mac(addr) else "Public",
                device_name=name,
                protocol_type="Dual-Mode",
                manufacturer=oui["vendor"],
                detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            )
        )
    return out


class BluetoothCollector:
    """Discovers Bluetooth & BLE devices across OS APIs, optional read-only `bleak`, or normalized offline captures."""

    def __init__(self, oui_registry: OUIEntrezRegistry | None = None) -> None:
        self.oui = oui_registry or OUIEntrezRegistry()

    async def collect_live_bleak_async(
        self,
        *,
        timeout_sec: float = 4.0,
        inspect_gatt_addresses: list[str] | None = None,
        scanner_cls: Any | None = None,
        client_cls: Any | None = None,
    ) -> list[BluetoothDeviceRecord]:
        """Optional read-only BLE discovery & GATT attribute property enumeration using `bleak`."""
        if scanner_cls is None:
            from bleak import BleakClient, BleakScanner  # type: ignore[import-not-found]

            scanner_cls = BleakScanner
            client_cls = client_cls or BleakClient

        discovered = await scanner_cls.discover(timeout=timeout_sec, return_adv=True)
        out: list[BluetoothDeviceRecord] = []
        target_addrs = {normalize_mac(a) for a in (inspect_gatt_addresses or [])}

        items = discovered.values() if isinstance(discovered, dict) else [(d, None) for d in discovered]
        for entry in items:
            dev_obj, adv_obj = entry if isinstance(entry, tuple) else (entry, None)
            addr = normalize_mac(str(getattr(dev_obj, "address", "")))
            name = str(getattr(dev_obj, "name", "") or (getattr(adv_obj, "local_name", "") if adv_obj else "") or "")
            rssi = getattr(adv_obj, "rssi", None) if adv_obj is not None else getattr(dev_obj, "rssi", None)
            uuids = list(getattr(adv_obj, "service_uuids", []) or []) if adv_obj is not None else []
            mfg_data = dict(getattr(adv_obj, "manufacturer_data", {}) or {}) if adv_obj is not None else {}
            mfg = self.oui.lookup_bt_company(next(iter(mfg_data.keys()))) if mfg_data else self.oui.lookup_mac(addr)["vendor"]
            gatt_services: list[dict[str, Any]] = []

            if addr in target_addrs and client_cls is not None:
                try:
                    async with client_cls(getattr(dev_obj, "address", addr), timeout=timeout_sec) as cli:
                        svcs = getattr(cli, "services", [])
                        for svc in svcs:
                            for char in getattr(svc, "characteristics", []):
                                props = list(getattr(char, "properties", []) or [])
                                gatt_services.append(
                                    {
                                        "uuid": str(getattr(char, "uuid", "")),
                                        "service_uuid": str(getattr(svc, "uuid", "")),
                                        "properties": props,
                                        "authentication_required": None,
                                    }
                                )
                except Exception:
                    pass

            out.append(
                BluetoothDeviceRecord(
                    address=addr,
                    address_type="Random Static" if is_locally_administered_mac(addr) else "Public",
                    device_name=name,
                    protocol_type="BLE",
                    manufacturer=mfg,
                    rssi_dbm=int(rssi) if rssi is not None else None,
                    discoverable=True,
                    connectable=True if target_addrs else None,
                    advertised_uuids=[str(u) for u in uuids],
                    gatt_services=gatt_services,
                    detection_method=DetectionMethod.AUTHENTICATED_CONNECTION if gatt_services else DetectionMethod.PASSIVE_OS_SCAN,
                )
            )
        return out

    def collect_live(
        self,
        *,
        use_bleak: bool = False,
        timeout_sec: float = 4.0,
        inspect_gatt_addresses: list[str] | None = None,
    ) -> list[BluetoothDeviceRecord]:
        if use_bleak and bleak_available():
            try:
                return asyncio.run(
                    self.collect_live_bleak_async(
                        timeout_sec=timeout_sec,
                        inspect_gatt_addresses=inspect_gatt_addresses,
                    )
                )
            except Exception:
                pass

        sys_name = platform.system()
        if sys_name == "Windows":
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
                "ForEach-Object { \"$($_.InstanceId) | $($_.FriendlyName)\" }",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
            return parse_windows_pnp_bluetooth(proc.stdout or "", self.oui)

        if sys_name == "Linux" and shutil.which("bluetoothctl"):
            proc = subprocess.run(["bluetoothctl", "devices"], capture_output=True, text=True, timeout=6, check=False)
            return parse_linux_bluetoothctl(proc.stdout or "", self.oui)
        return []

    def load_capture(self, path: Path) -> list[BluetoothDeviceRecord]:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        items = raw.get("bluetooth_devices", raw if isinstance(raw, list) else [])
        out: list[BluetoothDeviceRecord] = []
        for item in items:
            dev = BluetoothDeviceRecord.model_validate(item)
            dev.address = normalize_mac(dev.address)
            if dev.manufacturer == "Unknown":
                cid = item.get("company_id") if isinstance(item, dict) else None
                if cid is not None:
                    dev.manufacturer = self.oui.lookup_bt_company(cid)
                else:
                    dev.manufacturer = self.oui.lookup_mac(dev.address)["vendor"]
            out.append(dev)
        return out
