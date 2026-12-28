"""Canonical CSV, Excel (XLSX), and JSON asset inventory importer/exporter (M15, Method B)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook, load_workbook

from tirinfra.core.enums import Criticality, DeviceCategory, ZoneType
from tirinfra.core.models import AssetRecord, ServiceRecord
from tirinfra.core.redaction import sanitize_spreadsheet_cell
from tirinfra.core.security import sha256_text

_COLUMN_ALIASES: dict[str, str] = {
    "ip": "ip",
    "ip address": "ip",
    "ip_address": "ip",
    "target_ip": "ip",
    "mac": "mac",
    "mac address": "mac",
    "mac_address": "mac",
    "hostname": "hostname",
    "host": "hostname",
    "vendor": "vendor",
    "manufacturer": "vendor",
    "model": "model",
    "device model": "model",
    "device_type": "device_category",
    "device type": "device_category",
    "device_category": "device_category",
    "category": "device_category",
    "firmware": "firmware_version",
    "firmware_version": "firmware_version",
    "os": "os_name",
    "os_name": "os_name",
    "vlan": "vlan",
    "zone": "zone",
    "network_location": "network_location",
    "location": "physical_location",
    "physical_location": "physical_location",
    "owner": "business_owner",
    "business_owner": "business_owner",
    "criticality": "criticality",
    "exclusion": "excluded",
    "excluded": "excluded",
    "assessment_profile": "profile_id",
    "assessment profile": "profile_id",
    "profile_id": "profile_id",
    "open_ports": "open_ports",
    "ports": "open_ports",
}


def make_asset_id(engagement_id: str, ip: str, mac: str = "") -> str:
    seed = f"{engagement_id}|{ip.strip()}|{mac.strip().lower()}"
    return f"AST-{sha256_text(seed)[:10].upper()}"


def _parse_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in {"yes", "true", "1", "y", "excluded"}


def _parse_category(val: Any) -> tuple[DeviceCategory, bool]:
    raw = str(val or "").strip().lower().replace("-", "_").replace(" ", "_")
    mapping = {
        "router": DeviceCategory.ROUTER,
        "switch": DeviceCategory.SWITCH,
        "l2_switch": DeviceCategory.SWITCH,
        "l3_switch": DeviceCategory.SWITCH,
        "firewall": DeviceCategory.FIREWALL,
        "ap": DeviceCategory.WIRELESS_AP,
        "wireless_ap": DeviceCategory.WIRELESS_AP,
        "wifi": DeviceCategory.WIRELESS_AP,
        "printer": DeviceCategory.PRINTER,
        "mfp": DeviceCategory.PRINTER,
        "camera": DeviceCategory.IP_CAMERA,
        "ip_camera": DeviceCategory.IP_CAMERA,
        "cctv": DeviceCategory.IP_CAMERA,
        "nvr": DeviceCategory.NVR_DVR,
        "dvr": DeviceCategory.NVR_DVR,
        "nvr_dvr": DeviceCategory.NVR_DVR,
        "biometric": DeviceCategory.BIOMETRIC,
        "fingerprint": DeviceCategory.BIOMETRIC,
        "access_control": DeviceCategory.ACCESS_CONTROL,
        "iot": DeviceCategory.SMART_IOT,
        "smart_iot": DeviceCategory.SMART_IOT,
        "nas": DeviceCategory.NAS_STORAGE,
        "storage": DeviceCategory.NAS_STORAGE,
        "nas_storage": DeviceCategory.NAS_STORAGE,
        "ups": DeviceCategory.UPS_POWER,
        "ups_power": DeviceCategory.UPS_POWER,
        "video_conf": DeviceCategory.VIDEO_CONF,
        "bmc": DeviceCategory.BMC_OOB,
        "ipmi": DeviceCategory.BMC_OOB,
        "bmc_oob": DeviceCategory.BMC_OOB,
        "hypervisor": DeviceCategory.HYPERVISOR,
        "vpn": DeviceCategory.VPN_GATEWAY,
        "vpn_gateway": DeviceCategory.VPN_GATEWAY,
        "server": DeviceCategory.SERVER,
        "workstation": DeviceCategory.WORKSTATION,
        "ot": DeviceCategory.OT_ICS,
        "ics": DeviceCategory.OT_ICS,
        "ot_ics": DeviceCategory.OT_ICS,
    }
    if not raw:
        return DeviceCategory.UNKNOWN, False
    cat = mapping.get(raw)
    if cat:
        return cat, True
    try:
        return DeviceCategory(raw), True
    except ValueError:
        return DeviceCategory.UNKNOWN, False


def _parse_criticality(val: Any) -> Criticality:
    raw = str(val or "").strip().lower()
    try:
        return Criticality(raw)
    except ValueError:
        return Criticality.MEDIUM


def _parse_zone(val: Any) -> ZoneType:
    raw = str(val or "").strip().lower().replace("-", "_").replace(" ", "_")
    try:
        return ZoneType(raw)
    except ValueError:
        return ZoneType.UNKNOWN


def _parse_ports(raw: Any) -> list[ServiceRecord]:
    if not raw:
        return []
    services: list[ServiceRecord] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and "port" in item:
                services.append(ServiceRecord.model_validate(item))
            elif isinstance(item, (int, str)) and str(item).strip().isdigit():
                p = int(str(item).strip())
                if 1 <= p <= 65535:
                    services.append(ServiceRecord(port=p))
        return services
    for token in str(raw).replace(";", ",").split(","):
        t = token.strip()
        if not t:
            continue
        proto = "tcp"
        if "/" in t:
            t, proto = t.split("/", 1)
            proto = proto.strip().lower() or "tcp"
        if t.isdigit():
            p = int(t)
            if 1 <= p <= 65535:
                services.append(ServiceRecord(port=p, protocol=proto))
    return services


def _row_to_asset(engagement_id: str, row: dict[str, Any]) -> AssetRecord | None:
    normalized: dict[str, Any] = {}
    for k, v in row.items():
        if k is None:
            continue
        canon = _COLUMN_ALIASES.get(str(k).strip().lower())
        if canon:
            normalized[canon] = v
    ip = str(normalized.get("ip") or "").strip()
    if not ip:
        return None
    mac = str(normalized.get("mac") or "").strip().upper().replace("-", ":")
    category, manual = _parse_category(normalized.get("device_category"))
    asset_id = str(row.get("asset_id") or "").strip() or make_asset_id(engagement_id, ip, mac)
    services = _parse_ports(row.get("services") or normalized.get("open_ports"))
    raw_config_facts = row.get("config_facts")
    config_facts = raw_config_facts if isinstance(raw_config_facts, dict) else {}
    return AssetRecord(
        asset_id=asset_id,
        engagement_id=engagement_id,
        ip=ip,
        mac=mac,
        hostname=str(normalized.get("hostname") or "").strip(),
        vendor=str(normalized.get("vendor") or "").strip(),
        model=str(normalized.get("model") or "").strip(),
        device_category=category,
        classification_confidence=1.0 if manual else 0.0,
        classification_signals=["manual_inventory"] if manual else [],
        profile_id=str(normalized.get("profile_id") or "").strip(),
        manual_category_override=manual,
        firmware_version=str(normalized.get("firmware_version") or "").strip(),
        os_name=str(normalized.get("os_name") or "").strip(),
        vlan=str(normalized.get("vlan") or "").strip(),
        zone=_parse_zone(normalized.get("zone")),
        network_location=str(normalized.get("network_location") or "").strip(),
        physical_location=str(normalized.get("physical_location") or "").strip(),
        business_owner=str(normalized.get("business_owner") or "").strip(),
        criticality=_parse_criticality(normalized.get("criticality")),
        excluded=_parse_bool(normalized.get("excluded")),
        registered_in_baseline=True,
        services=services,
        config_facts=config_facts,
        tags=list(row.get("tags", [])) if isinstance(row.get("tags"), list) else [],
    )


def import_inventory(path: Path, engagement_id: str) -> list[AssetRecord]:
    """Import assets from CSV, XLSX, or JSON inventory file."""
    suffix = path.suffix.lower()
    rows: list[dict[str, Any]] = []
    if suffix == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
    elif suffix in {".xlsx", ".xlsm"}:
        wb = load_workbook(path, read_only=True, data_only=True)
        try:
            ws = wb.active
            header: list[str] | None = None
            for r in ws.iter_rows(values_only=True):
                if header is None:
                    header = [str(c).strip() if c is not None else "" for c in r]
                    continue
                if not any(c is not None and str(c).strip() for c in r):
                    continue
                rows.append(dict(zip(header, r, strict=False)))
        finally:
            wb.close()
    elif suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(payload, dict):
            rows = list(payload.get("assets", []))
        elif isinstance(payload, list):
            rows = payload
        else:
            raise ValueError("JSON inventory must be a list of asset objects or {'assets': [...]}.")
    else:
        raise ValueError(f"Unsupported inventory format: {suffix}. Use .csv, .xlsx, or .json.")

    assets: list[AssetRecord] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        asset = _row_to_asset(engagement_id, row)
        if asset:
            assets.append(asset)
    return assets


EXPORT_HEADERS = [
    "asset_id",
    "ip",
    "mac",
    "hostname",
    "vendor",
    "model",
    "device_category",
    "classification_confidence",
    "profile_id",
    "firmware_version",
    "os_name",
    "vlan",
    "zone",
    "physical_location",
    "business_owner",
    "criticality",
    "ot_protected",
    "open_ports",
    "risk_score",
    "risk_rating",
    "last_assessment_date",
]


def _asset_to_flat_row(asset: AssetRecord) -> list[Any]:
    ports = ",".join(f"{s.port}/{s.protocol}" for s in sorted(asset.services, key=lambda x: x.port))
    return [
        asset.asset_id,
        asset.ip,
        asset.mac,
        asset.hostname,
        asset.vendor,
        asset.model,
        asset.device_category.value,
        round(asset.classification_confidence, 2),
        asset.profile_id,
        asset.firmware_version,
        asset.os_name,
        asset.vlan,
        asset.zone.value,
        asset.physical_location,
        asset.business_owner,
        asset.criticality.value,
        "yes" if asset.ot_protected else "no",
        ports,
        round(asset.risk_score, 2),
        asset.risk_rating.value,
        asset.last_assessment_date,
    ]


def export_assets(assets: list[AssetRecord], destination: Path, fmt: str = "json") -> Path:
    """Export assets safely to JSON, CSV, or XLSX."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        payload = [a.model_dump(mode="json") for a in assets]
        destination.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif fmt_lower == "csv":
        with destination.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(EXPORT_HEADERS)
            for asset in assets:
                writer.writerow([sanitize_spreadsheet_cell(v) for v in _asset_to_flat_row(asset)])
    elif fmt_lower in {"xlsx", "excel"}:
        wb = Workbook()
        ws = wb.active
        ws.title = "Asset Inventory"
        ws.append(EXPORT_HEADERS)
        for asset in assets:
            ws.append([sanitize_spreadsheet_cell(v) for v in _asset_to_flat_row(asset)])
        ws.freeze_panes = "A2"
        wb.save(destination)
    else:
        raise ValueError(f"Unsupported export format: {fmt}")
    return destination
