"""M23: Advanced Bluetooth & IoT Protocol Security (contextual Just Works, GATT matrix, BLE RPA privacy)."""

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

SENSITIVE_BT_CONTEXTS = {"access_control", "medical", "corporate_endpoint", "pos_terminal", "smart_lock"}


class AdvancedBluetoothModule(BaseWirelessModule):
    """M23: Deep BT Classic & BLE pairing, contextual Just Works, GATT permissions & RPA privacy checks."""

    module_id = "M23"
    module_name = "Advanced Bluetooth & IoT Protocol Security"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        capture_path: Path | None = None,
        live_scan: bool = False,
        use_bleak: bool = False,
        inspect_gatt_addresses: list[str] | None = None,
        preloaded_devices: list[BluetoothDeviceRecord] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        reg = OUIEntrezRegistry()
        collector = BluetoothCollector(reg)
        if preloaded_devices:
            devices = list(preloaded_devices)
        elif capture_path:
            devices = collector.load_capture(capture_path)
        elif live_scan:
            devices = collector.collect_live(use_bleak=use_bleak, inspect_gatt_addresses=inspect_gatt_addresses)
        else:
            devices = self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else []
        findings: list[Finding] = []

        for dev in devices:
            dev.engagement_id = engagement.engagement_id
            asset = f"{dev.device_name or 'Unnamed BT/BLE'} ({dev.address})"
            ctx = dev.threat_model_context.strip().lower()
            p_low = dev.pairing_mode.lower()

            # 1. Contextual Just Works Evaluation (NOT flagged automatically on benign audio/beacon peripherals!)
            if "just works" in p_low:
                if ctx in SENSITIVE_BT_CONTEXTS:
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M23-JUST-WORKS-SENSITIVE",
                            title=f"Unauthenticated BLE 'Just Works' Pairing in Sensitive Context ({ctx}): {dev.device_name or dev.address}",
                            affected_asset=asset,
                            vendor_model=dev.manufacturer,
                            mac_bssid=dev.address,
                            evidence=f"pairing_mode='{dev.pairing_mode}', threat_model_context='{ctx}', le_secure_connections={dev.le_secure_connections}.",
                            description="Just Works pairing provides no MITM protection during key exchange. In sensitive contexts (access control, medical, POS, corporate endpoints), an active attacker can intercept or impersonate pairing.",
                            impact="MITM during pairing, unauthorized command injection, or sensitive telemetry interception.",
                            poc=f"Verify BLE pairing IO capabilities and threat model for '{dev.device_name or dev.address}' ({ctx}).",
                            remediation="Enforce Numeric Comparison, Passkey Entry, or Out-of-Band (OOB) LE Secure Connections.",
                            cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
                            cwe="CWE-287",
                            detection_method=dev.detection_method,
                            evidence_level=EvidenceLevel.E2,
                        )
                    )

            # 2. LE Secure Connections disabled on connectable BLE device (connectable True or unspecified)
            if dev.protocol_type == "BLE" and dev.connectable is not False and dev.le_secure_connections is False:
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M23-NO-LESC",
                        title=f"BLE Legacy Pairing Used Instead of LE Secure Connections on '{dev.device_name or dev.address}'",
                        affected_asset=asset,
                        vendor_model=dev.manufacturer,
                        mac_bssid=dev.address,
                        evidence=f"connectable={dev.connectable}, pairing_mode='{dev.pairing_mode}', le_secure_connections=False (BLE 4.0/4.1 legacy TK/STK key exchange).",
                        description="BLE Legacy Pairing uses temporary key (TK) exchange vulnerable to passive eavesdropping if TK is weak/guessable.",
                        impact="Passive decryption of BLE link traffic when pairing is captured.",
                        poc=f"Inspect BLE Pairing Request AuthReq flags (SC bit=0) for {dev.address}.",
                        remediation="Enable LE Secure Connections (ECDH P-256) in device BLE stack.",
                        cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                        cwe="CWE-326",
                        detection_method=dev.detection_method,
                    )
                )

            # 3. BLE Privacy / Address Rotation Assessment (non-rotating Public/Random Static on personal/corporate wearables)
            if dev.protocol_type == "BLE" and dev.rpa_rotation_observed is False and dev.address_type in ("Public", "Random Static"):
                if ctx in ("corporate_endpoint", "medical", "access_control"):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M23-BLE-NO-RPA-ROTATION",
                            title=f"BLE Device Lacks Resolvable Private Address (RPA) Rotation: '{dev.device_name or dev.address}'",
                            affected_asset=asset,
                            vendor_model=dev.manufacturer,
                            mac_bssid=dev.address,
                            evidence=f"address_type='{dev.address_type}', rpa_rotation_observed=False in context='{ctx}'.",
                            description="Static BLE advertising addresses enable persistent physical tracking of personnel or sensitive assets.",
                            impact="Passive location tracking across facilities.",
                            poc=f"Observe BLE advertising PDUs over time confirming static MAC {dev.address}.",
                            remediation="Enable BLE Privacy 1.2+ Resolvable Private Addresses (RPA) with periodic rotation.",
                            severity_override=Severity.LOW,
                            cwe="CWE-200",
                            detection_method=dev.detection_method,
                            validation_status=ValidationStatus.CONFIRMED,
                        )
                    )

            # 4. GATT Characteristic Permission Matrix (unauthenticated read/write/notify on non-public UUIDs)
            for svc in dev.gatt_services:
                uuid_val = str(svc.get("uuid", ""))
                meta = reg.lookup_gatt_uuid(uuid_val)
                props = [str(p).lower() for p in svc.get("properties", [])]
                if svc.get("authentication_required") is False and meta["sensitivity"] != "public" and ("read" in props or "notify" in props or "write" in props):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id="M23-GATT-PERM-OPEN",
                            title=f"Unauthenticated GATT Attribute Permission ({meta['name']} / {uuid_val}) on '{dev.device_name or dev.address}'",
                            affected_asset=asset,
                            vendor_model=dev.manufacturer,
                            mac_bssid=dev.address,
                            evidence=f"UUID={uuid_val} ({meta['name']}), properties={props}, authentication_required=False.",
                            description="GATT service permits unauthenticated access without encrypted/authenticated bonding.",
                            impact="Unauthorized reading or modification of sensitive IoT/BLE peripheral state.",
                            poc=f"Enumerate GATT permissions on {dev.address} for UUID {uuid_val}.",
                            remediation="Require encrypted and authenticated pairing permissions on GATT characteristics.",
                            cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
                            cwe="CWE-306",
                            detection_method=dev.detection_method,
                            evidence_level=EvidenceLevel.E3,
                        )
                    )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="advanced_bluetooth_iot",
            title="M23 Advanced Bluetooth & BLE Protocol Security",
            content={"devices_evaluated": len(devices), "findings": len(findings)},
            detection_method=DetectionMethod.PASSIVE_OS_SCAN,
            filename_hint="m23_advanced_bluetooth.json",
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
            findings=findings,
            evidence_items=[ev],
            summary=f"Evaluated {len(devices)} BT/BLE asset(s) for contextual pairing, LESC, RPA privacy & GATT permissions; raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "advanced_bt_assess", details=result.summary)
        return result
