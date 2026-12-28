"""M07: Bluetooth & BLE Security Assessment (version alone insufficient; never flags discoverability alone)."""

from __future__ import annotations

import time
from pathlib import Path

from ..core.models import (
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
)
from ..core.oui import OUIEntrezRegistry
from ..hardware.bt_adapter import BluetoothCollector
from .base import BaseWirelessModule


class BluetoothSecurityModule(BaseWirelessModule):
    """M07: Discovers BT/BLE assets and raises only correlated, evidence-backed findings."""

    module_id = "M07"
    module_name = "Bluetooth & BLE Security Assessment"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        capture_path: Path | None = None,
        live_scan: bool = True,
        preloaded_devices: list[BluetoothDeviceRecord] | None = None,
        expected_bt_addresses: list[str] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        reg = OUIEntrezRegistry()
        collector = BluetoothCollector(reg)
        devices: list[BluetoothDeviceRecord] = []

        if preloaded_devices:
            devices.extend(preloaded_devices)
        elif capture_path is not None:
            devices.extend(collector.load_capture(capture_path))
        elif live_scan:
            devices.extend(collector.collect_live())

        findings: list[Finding] = []
        expected_set = {a.strip().upper() for a in (expected_bt_addresses or []) if a.strip()}

        for dev in devices:
            dev.engagement_id = engagement.engagement_id
            asset = f"{dev.device_name or 'Unnamed BT Device'} ({dev.address})"

            # 1. Legacy Pairing / Unauthenticated pairing mode
            p_low = dev.pairing_mode.lower()
            if "legacy" in p_low or p_low == "none":
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M07-LEGACY-PAIRING",
                        title=f"Weak / Legacy Bluetooth Pairing Mode on '{dev.device_name or dev.address}'",
                        affected_asset=asset,
                        vendor_model=dev.manufacturer,
                        mac_bssid=dev.address,
                        evidence=(
                            f"protocol={dev.protocol_type}, pairing_mode='{dev.pairing_mode}', "
                            f"version='{dev.bluetooth_version}', chipset='{dev.chipset or 'Unknown'}'."
                        ),
                        description="Legacy Bluetooth pairing (PIN-based <= v2.0 or unauthenticated pairing) exposes link-key negotiation to passive eavesdropping and impersonation.",
                        impact="Unauthorized pairing, key compromise, and unauthorized profile/data access over RF.",
                        poc=f"Inspect pairing capability & LMP metadata for {dev.address}.",
                        remediation="Upgrade firmware/hardware to Bluetooth 4.2+/5.x Secure Connections Only with Numeric Comparison or OOB pairing.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-326",
                        detection_method=dev.detection_method,
                        evidence_level=EvidenceLevel.E1,
                    )
                )

            # 2. TECHNICAL CORRECTION: Bluetooth Version <= 4.0 alone is INSUFFICIENT for a vulnerability!
            # Only note version for inventory/chipset correlation (Unable to Determine / Informational) unless chipset/firmware CVE or legacy pairing exists.
            if dev.bluetooth_version:
                try:
                    ver_num = float(".".join(dev.bluetooth_version.split(".")[:2]))
                except ValueError:
                    ver_num = 99.0
                if ver_num <= 4.0 and "legacy" not in p_low and p_low != "none":
                    if dev.chipset and dev.firmware_version:
                        findings.append(
                            self.build_finding(
                                engagement_id=engagement.engagement_id,
                                check_id="M07-LEGACY-BT-CHIPSET-REVIEW",
                                title=f"Older Bluetooth Core v{dev.bluetooth_version} Hardware Requires Firmware Patch Verification",
                                affected_asset=asset,
                                vendor_model=f"{dev.manufacturer} ({dev.chipset} fw {dev.firmware_version})",
                                mac_bssid=dev.address,
                                evidence=f"Bluetooth v{dev.bluetooth_version} observed with chipset '{dev.chipset}' fw '{dev.firmware_version}'.",
                                description="Bluetooth Core <= 4.0 lacks LE Secure Connections; requires correlating chipset firmware against vendor advisories rather than assuming compromise by version alone.",
                                impact="Potential exposure to legacy link-layer attacks if chipset firmware is unpatched.",
                                poc=f"Verify chipset '{dev.chipset}' firmware '{dev.firmware_version}' against vendor BT security bulletins.",
                                remediation="Verify chipset security patch level or phase out non-Secure-Connections peripherals in sensitive zones.",
                                severity_override=Severity.INFORMATIONAL,
                                cwe="CWE-327",
                                detection_method=dev.detection_method,
                                validation_status=ValidationStatus.UNABLE_TO_DETERMINE,
                                limitations="Bluetooth specification version alone cannot confirm exploitability without implementation/CVE evidence.",
                            )
                        )

            # 3. Exposed / Unauthenticated sensitive GATT services
            exposed_gatt = []
            for svc in dev.gatt_services:
                uuid_val = str(svc.get("uuid", ""))
                meta = reg.lookup_gatt_uuid(uuid_val)
                props = [str(p).lower() for p in svc.get("properties", [])]
                auth_req = svc.get("authentication_required")
                if auth_req is False and ("write" in props or "write_without_response" in props or meta["sensitivity"] in ("pii_health", "pii_sensitive", "high_input")):
                    exposed_gatt.append(f"{meta['name']} ({uuid_val}) props={props}")

            if exposed_gatt:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M07-EXPOSED-GATT",
                        title=f"Unauthenticated Sensitive BLE GATT Service Exposed on '{dev.device_name or dev.address}'",
                        affected_asset=asset,
                        vendor_model=dev.manufacturer,
                        mac_bssid=dev.address,
                        evidence=f"GATT characteristics without link encryption/auth: {'; '.join(exposed_gatt)}.",
                        description="Connectable BLE GATT services expose sensitive attributes or unauthenticated write characteristics.",
                        impact="Unauthorized adjacent BLE clients can read sensitive telemetry or modify device state.",
                        poc=f"Authorized GATT inspection of {dev.address} revealed unauthenticated access to {exposed_gatt[0]}.",
                        remediation="Enforce BLE Security Mode 1 Level 3/4 (Authenticated LE Secure Connections) on sensitive GATT characteristics.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                        cwe="CWE-306",
                        detection_method=dev.detection_method,
                        evidence_level=EvidenceLevel.E3,
                    )
                )

            # 4. Never flag discoverability/advertising alone; only check explicit unexpected BT allowlist in restricted zones
            if expected_set and dev.address.upper() not in expected_set and (dev.rssi_dbm is not None and dev.rssi_dbm >= -60):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M07-UNEXPECTED-BT",
                        title=f"Unexpected High-Proximity Bluetooth Device in Restricted Zone: {dev.address}",
                        affected_asset=asset,
                        vendor_model=dev.manufacturer,
                        mac_bssid=dev.address,
                        evidence=f"Unlisted BT/BLE device ({dev.protocol_type}) detected at RSSI {dev.rssi_dbm} dBm.",
                        description="An unexpected Bluetooth device was detected near a controlled facility against the approved BT inventory.",
                        impact="Potential unauthorized wireless peripheral or covert tethering adapter.",
                        poc=f"Compare {dev.address} against approved site BT inventory.",
                        remediation="Verify physical device ownership and enforce endpoint Bluetooth policy.",
                        severity_override=Severity.LOW,
                        cwe="CWE-284",
                        detection_method=dev.detection_method,
                        validation_status=ValidationStatus.SUSPECTED,
                    )
                )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="bluetooth_inventory",
            title="Bluetooth & BLE Assessment Inventory",
            content={"devices": [d.model_dump(mode="json") for d in devices], "findings_count": len(findings)},
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m07_bluetooth_ble.json",
        )

        bt_cnt = len(devices)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="COMPLETED" if bt_cnt > 0 else "NOT_APPLICABLE",
            assets_discovered=bt_cnt,
            assets_in_scope=bt_cnt,
            assets_eligible=bt_cnt,
            assets_tested=bt_cnt,
            assets_assessed_ok=bt_cnt,
            coverage_pct=100.0 if bt_cnt > 0 else 0.0,
            detection_tiers_used=[DetectionMethod.PASSIVE_OS_SCAN],
            bluetooth_devices=devices,
            findings=findings,
            evidence_items=[ev],
            summary=f"Inventoried {len(devices)} Bluetooth/BLE device(s); raised {len(findings)} correlated evidence-backed finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "bluetooth_assess", details=result.summary)
        return result
