"""M32: Wireless Asset Identification & Multi-Attribute Fingerprinting (randomized MAC safe)."""

from __future__ import annotations

import hashlib
import time
from typing import Any

from ..core.models import (
    AccessPointRecord,
    AssetFingerprintRecord,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    WirelessClientRecord,
)
from ..core.oui import is_locally_administered_mac
from .base import BaseWirelessModule


def fingerprint_assets(
    *,
    engagement_id: str,
    access_points: list[AccessPointRecord] | None = None,
    clients: list[WirelessClientRecord] | None = None,
    bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
    iot_devices: list[dict[str, Any]] | None = None,
) -> list[AssetFingerprintRecord]:
    """Identify devices across AP, Client, IoT & BT using multi-attribute signatures (never treating LAA MAC as identity)."""
    records: list[AssetFingerprintRecord] = []

    for ap in access_points or []:
        attrs = [
            f"OUI={ap.oui_vendor}",
            f"Std={ap.wifi_standard}",
            f"Sec={ap.security_mode}",
            f"802.11k={ap.neighbor_report_80211k}",
            f"802.11v={ap.bss_transition_80211v}",
            f"802.11r={ap.ft_80211r_enabled}",
            f"MLO={ap.mlo_80211be_enabled}",
        ]
        laa = is_locally_administered_mac(ap.bssid)
        # Do not rely solely on MAC when randomized
        sig_seed = f"ap|{'LAA:' + ap.ssid if laa else ap.bssid}|{ap.wifi_standard}|{ap.oui_vendor}"
        fp_id = f"FP-{hashlib.sha256(sig_seed.encode('utf-8')).hexdigest()[:10].upper()}"
        conf = 0.88 if ap.vendor_model else (0.72 if "Unknown" not in ap.oui_vendor else 0.45)
        if laa:
            conf = min(conf, 0.40)
            attrs.append("MAC_RANDOMIZED_EPHEMERAL")
        records.append(
            AssetFingerprintRecord(
                engagement_id=engagement_id,
                fingerprint_id=fp_id,
                observed_mac=ap.bssid,
                mac_randomized=laa,
                device_category="iot_device" if ap.network_role == "iot" else "access_point",
                manufacturer=ap.oui_vendor,
                model_hint=ap.vendor_model or ("Unknown (IE-only)" if "Unknown" in ap.oui_vendor else f"{ap.oui_vendor} {ap.wifi_standard}"),
                identity_confidence=round(conf, 2),
                attributes_observed=attrs,
            )
        )

    for cl in clients or []:
        laa = cl.mac_randomized or is_locally_administered_mac(cl.client_mac)
        # Behavioral signature over probed SSIDs & OS hints instead of randomized MAC alone
        pnl_sig = ",".join(sorted(cl.probed_ssids[:6]))
        sig_seed = f"client|{pnl_sig or cl.client_mac}|{cl.os_hint}|{cl.eap_method}" if laa else f"client|{cl.client_mac}"
        fp_id = f"FP-{hashlib.sha256(sig_seed.encode('utf-8')).hexdigest()[:10].upper()}"
        attrs = [f"RandomizedMAC={laa}", f"OUI={cl.oui_vendor}", f"OS={cl.os_hint}"]
        if cl.probed_ssids:
            attrs.append(f"PNL_Count={len(cl.probed_ssids)}")
        conf = 0.35 if laa else (0.75 if "Unknown" not in cl.oui_vendor else 0.50)
        if cl.os_hint and cl.os_hint != "Unknown":
            conf = min(0.90, conf + 0.15)
        records.append(
            AssetFingerprintRecord(
                engagement_id=engagement_id,
                fingerprint_id=fp_id,
                observed_mac=cl.client_mac,
                mac_randomized=laa,
                device_category="client_station",
                manufacturer="Ephemeral Randomized MAC" if laa else cl.oui_vendor,
                model_hint=cl.device_category if cl.device_category != "Unknown" else "Wireless Station",
                os_hint=cl.os_hint,
                identity_confidence=round(conf, 2),
                attributes_observed=attrs,
            )
        )

    for bt in bluetooth_devices or []:
        is_rand = bt.address_type in ("Random Static", "Resolvable Private", "Non-Resolvable Private") or is_locally_administered_mac(bt.address)
        gatt_uuids = sorted({str(g.get("uuid", "")) for g in bt.gatt_services if isinstance(g, dict)} | set(bt.advertised_uuids))
        sig_seed = f"bt|{bt.device_name or bt.manufacturer}|{'|'.join(gatt_uuids[:6])}" if is_rand else f"bt|{bt.address}"
        fp_id = f"FP-{hashlib.sha256(sig_seed.encode('utf-8')).hexdigest()[:10].upper()}"
        attrs = [f"Proto={bt.protocol_type}", f"AddrType={bt.address_type}", f"Version={bt.bluetooth_version or 'Unknown'}"]
        if gatt_uuids:
            attrs.append(f"UUIDs={','.join(gatt_uuids[:5])}")
        conf = 0.85 if (bt.chipset and bt.firmware_version) else (0.65 if bt.device_name else 0.40)
        if is_rand and not bt.device_name and not gatt_uuids:
            conf = min(conf, 0.30)
        records.append(
            AssetFingerprintRecord(
                engagement_id=engagement_id,
                fingerprint_id=fp_id,
                observed_mac=bt.address,
                mac_randomized=is_rand,
                device_category="bluetooth_peripheral",
                manufacturer=bt.manufacturer,
                model_hint=bt.device_name or bt.chipset or "BLE/BT Device",
                identity_confidence=round(conf, 2),
                attributes_observed=attrs,
            )
        )

    for iot in iot_devices or []:
        name = str(iot.get("name") or iot.get("ip") or "IoT-Node")
        mac = str(iot.get("mac", "") or "")
        cat = str(iot.get("category", "iot"))
        fp_id = f"FP-{hashlib.sha256(f'iot|{name}|{mac}|{cat}'.encode()).hexdigest()[:10].upper()}"
        records.append(
            AssetFingerprintRecord(
                engagement_id=engagement_id,
                fingerprint_id=fp_id,
                observed_mac=mac or str(iot.get("ip", "")),
                mac_randomized=bool(mac and is_locally_administered_mac(mac)),
                device_category="iot_device",
                manufacturer=str(iot.get("vendor", "Unknown")),
                model_hint=str(iot.get("product", iot.get("category", "IoT Device"))),
                identity_confidence=0.80 if iot.get("vendor") else 0.55,
                attributes_observed=[f"Category={iot.get('category', 'iot')}", f"VLAN={iot.get('vlan_segment', 'unknown')}"],
            )
        )

    return records


class AssetFingerprintingModule(BaseWirelessModule):
    """M32: Multi-attribute wireless device attribution & randomized-MAC-safe historical identity tracking."""

    module_id = "M32"
    module_name = "Wireless Asset Identification & Fingerprinting"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        access_points: list[AccessPointRecord] | None = None,
        clients: list[WirelessClientRecord] | None = None,
        bluetooth_devices: list[BluetoothDeviceRecord] | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        aps = list(access_points or (self.storage.list_access_points(engagement.engagement_id) if self.storage else []))
        cls = list(clients or (self.storage.list_wireless_clients(engagement.engagement_id) if self.storage else []))
        bts = list(bluetooth_devices or (self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else []))

        fps = fingerprint_assets(
            engagement_id=engagement.engagement_id,
            access_points=aps,
            clients=cls,
            bluetooth_devices=bts,
            iot_devices=iot_devices,
        )
        fp_dicts = [f.model_dump(mode="json") for f in fps]
        if self.storage and fp_dicts:
            self.storage.save_asset_fingerprints(engagement.engagement_id, fp_dicts)

        rand_count = sum(1 for f in fps if f.mac_randomized)
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="asset_fingerprinting",
            title="M32 Multi-Attribute Asset Identification & MAC Randomization Inventory",
            content={"total_fingerprinted": len(fps), "randomized_macs": rand_count, "fingerprints": fp_dicts[:60]},
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m32_asset_fingerprints.json",
        )
        fps_cnt = len(fps)
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.NOT_APPLICABLE if not fps else ModuleExecutionStatus.COMPLETED,
            assets_discovered=fps_cnt,
            assets_in_scope=fps_cnt,
            assets_eligible=fps_cnt,
            assets_tested=fps_cnt,
            assets_assessed_ok=fps_cnt,
            coverage_pct=100.0 if fps else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            evidence_items=[ev],
            artifacts={"fingerprints": fp_dicts, "randomized_mac_count": rand_count},
            summary=f"Fingerprinted {len(fps)} wireless asset(s) ({rand_count} randomized/ephemeral MACs separated from permanent identity).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "asset_fingerprint", details=res.summary)
        return res
