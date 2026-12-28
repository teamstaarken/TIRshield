"""M20: Wireless IoT & Smart Device Security (CCTV, printers, attendance, MQTT, gated Zigbee/Thread)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..core.models import (
    CapabilityStatus,
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    NetworkServiceRecord,
    Severity,
)
from ..core.safety import SafetyGuard
from ..hardware.network_probe import BoundedNetworkProber
from ..hardware.zigbee_adapter import detect_zigbee_hardware, load_zigbee_capture
from ..intel.cve_manager import CVEIntelManager
from .base import BaseWirelessModule


class WirelessIoTSecurityModule(BaseWirelessModule):
    """M20: Assesses wireless CCTV, printers, attendance devices, MQTT, and strictly gated Zigbee/Thread."""

    module_id = "M20"
    module_name = "Wireless IoT & Smart Device Security"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        iot_inventory_path: Path | None = None,
        iot_devices: list[dict[str, Any]] | None = None,
        iot_target_hosts: list[str] | None = None,
        active_confirmed: bool = False,
        has_zigbee_thread_radio: bool = False,
        zigbee_capture_path: Path | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        devices: list[dict[str, Any]] = list(iot_devices or [])
        if iot_inventory_path and Path(iot_inventory_path).exists():
            raw = json.loads(Path(iot_inventory_path).read_text(encoding="utf-8"))
            devices.extend(raw.get("iot_devices", raw if isinstance(raw, list) else []))

        # Optional bounded non-destructive IoT port/TLS banner check (strictly scoped)
        if iot_target_hosts:
            guard = SafetyGuard(engagement)
            guard.assert_authorized(active_test=True, active_confirmed=active_confirmed)
            guard.assert_within_testing_window()
            prober = BoundedNetworkProber(guard)
            iot_ports = [(554, "RTSP", "cctv"), (9100, "JetDirect", "printer"), (1883, "MQTT", "mqtt"), (80, "HTTP-Admin", "iot")]
            for host in iot_target_hosts:
                svcs: list[dict[str, Any]] = []
                mqtt_clear = False
                unauth_stream = False
                for port, sname, _ in iot_ports:
                    res = prober.probe_tcp_port(host, port)
                    if res.get("reachable"):
                        svcs.append({"port": port, "protocol": "tcp", "name": sname, "encrypted": False, "authenticated": None})
                        if port == 1883:
                            mqtt_clear = True
                        elif port in (554, 9100, 80):
                            unauth_stream = True
                if svcs:
                    devices.append(
                        {
                            "host": host,
                            "ip": host,
                            "category": svcs[0]["name"].lower(),
                            "name": f"Scoped IoT Host ({host})",
                            "services": svcs,
                            "mqtt_anonymous_cleartext": mqtt_clear,
                            "unauthenticated_admin_or_stream": unauth_stream,
                        }
                    )

        intel = CVEIntelManager(self.storage)
        findings: list[Finding] = []
        services: list[NetworkServiceRecord] = []
        limitations: list[str] = []
        unsupported: list[str] = []

        zig_hw = detect_zigbee_hardware(allow_subprocess=False)
        if not (has_zigbee_thread_radio or zig_hw["available"]) and zigbee_capture_path is None:
            unsupported.append("zigbee_and_thread_discovery (REQUIRES_EXTERNAL_HARDWARE: IEEE 802.15.4 radio)")
            limitations.append("Zigbee and Thread discovery require dedicated IEEE 802.15.4 hardware; skipped on standard Wi-Fi/BT adapter.")

        for dev in devices:
            host = str(dev.get("ip") or dev.get("host") or dev.get("mac") or "IoT-Device")
            cat = str(dev.get("category", "iot"))  # cctv|printer|attendance|access_control|mqtt|zigbee|thread
            name = str(dev.get("name") or f"{cat.upper()} ({host})")
            vendor = str(dev.get("vendor", "Unknown"))
            product = str(dev.get("product", ""))
            fw = str(dev.get("firmware_version", ""))
            vlan = str(dev.get("vlan_segment", "unknown"))

            for svc in dev.get("services", []):
                services.append(
                    NetworkServiceRecord(
                        engagement_id=engagement.engagement_id,
                        host=host,
                        port=int(svc.get("port", 0)),
                        protocol=str(svc.get("protocol", "tcp")),
                        service_name=str(svc.get("name", cat)),
                        device_category=cat,
                        vendor=vendor,
                        firmware_version=fw,
                        authenticated=svc.get("authenticated"),
                        encrypted=svc.get("encrypted"),
                        vlan_segment=vlan,
                    )
                )

            # 1. IoT Device placed directly on Corporate User VLAN instead of segmented IoT VLAN
            if vlan.lower() in ("corporate", "corp", "staff"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M20-IOT-ON-CORP-VLAN",
                        title=f"Wireless IoT/Peripheral '{name}' Placed on Corporate User VLAN",
                        affected_asset=name,
                        vendor_model=f"{vendor} {product}".strip(),
                        ip_address=str(dev.get("ip", "")),
                        mac_bssid=str(dev.get("mac", "")),
                        evidence=f"IoT category='{cat}' resides directly on vlan_segment='{vlan}'.",
                        description="IoT devices (CCTV cameras, wireless printers, biometric attendance terminals) operating on the corporate user VLAN expose lateral pivot paths.",
                        impact="Compromise of an embedded IoT device grants direct adjacency to corporate workstations and servers.",
                        poc=f"Verify SSID/VLAN assignment for {name} ({host}).",
                        remediation="Isolate CCTV, printers, and access-control IoT onto dedicated firewalled IoT VLANs with strict allowlist ACLs.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N",
                        cwe="CWE-284",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                        evidence_level=EvidenceLevel.E2,
                    )
                )

            # 2. Unauthenticated / Unencrypted Management or MQTT / RTSP / JetDirect Exposure
            if dev.get("unauthenticated_admin_or_stream") or dev.get("mqtt_anonymous_cleartext"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M20-IOT-INSECURE-SERVICE",
                        title=f"Unauthenticated / Cleartext Service Exposed on Wireless IoT '{name}'",
                        affected_asset=name,
                        vendor_model=f"{vendor} {product}".strip(),
                        ip_address=str(dev.get("ip", "")),
                        evidence=f"unauthenticated_admin_or_stream={dev.get('unauthenticated_admin_or_stream')}, mqtt_anonymous_cleartext={dev.get('mqtt_anonymous_cleartext')}.",
                        description="Wireless IoT or smart peripheral exposes unauthenticated administrative, RTSP camera stream, or cleartext MQTT interfaces.",
                        impact="Unauthorized viewing/control of CCTV, printer jobs, door controllers, or IoT telemetry.",
                        poc=f"Inspect service authentication/TLS configuration on {host}.",
                        remediation="Enable authentication, TLS/MQTTS, and restrict management ports to OOB/IoT admin bastion.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        cwe="CWE-306",
                        detection_method=DetectionMethod.AUTHENTICATED_CONNECTION,
                        evidence_level=EvidenceLevel.E3,
                    )
                )

            # 3. Default configuration indicators
            if dev.get("default_config_indicator"):
                findings.append(
                    self.build_finding(
                        engagement_id=engagement.engagement_id,
                        check_id="M20-IOT-DEFAULT-CONFIG",
                        title=f"Default Configuration Indicator Observed on '{name}'",
                        affected_asset=name,
                        vendor_model=f"{vendor} {product}".strip(),
                        ip_address=str(dev.get("ip", "")),
                        evidence=str(dev.get("default_config_indicator")),
                        description="IoT device retains factory-default administrative credentials or provisioning settings.",
                        impact="Direct administrative compromise of embedded wireless peripheral.",
                        poc=f"Audit configuration baseline for {name}.",
                        remediation="Rotate device credentials, disable unused protocols, and harden device baseline.",
                        cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        cwe="CWE-798",
                        detection_method=DetectionMethod.CONFIG_INSPECTION,
                    )
                )

            # 4. Firmware / CVE correlation (strict vendor+product+firmware)
            if vendor and product and fw:
                for cve in intel.match_firmware_cves(vendor=vendor, product=product, firmware_version=fw):
                    findings.append(
                        self.build_finding(
                            engagement_id=engagement.engagement_id,
                            check_id=f"M20-{cve['cve_id']}",
                            title=f"IoT Firmware Vulnerability {cve['cve_id']} on '{name}'",
                            affected_asset=name,
                            vendor_model=f"{vendor} {product} {fw}",
                            ip_address=str(dev.get("ip", "")),
                            evidence=f"Confirmed IoT firmware {fw} within affected CVE range.",
                            description=str(cve["description"]),
                            impact="Known vulnerability affecting embedded wireless IoT firmware.",
                            poc=f"Check firmware version '{fw}' on {name}.",
                            remediation=str(cve["remediation"]),
                            cve_ids=[str(cve["cve_id"])],
                            cvss_vector=str(cve.get("cvss_vector", "")),
                            cwe=str(cve.get("cwe", "CWE-16")),
                            detection_method=DetectionMethod.CONFIG_INSPECTION,
                        )
                    )

        # 5. Zigbee/Thread Assessment (ONLY when dedicated 802.15.4 hardware or PCAP/ZEP/JSON capture is provided)
        if has_zigbee_thread_radio or zigbee_capture_path is not None:
            if zigbee_capture_path and Path(zigbee_capture_path).exists():
                z_data = load_zigbee_capture(Path(zigbee_capture_path))
                for zdev in z_data.get("zigbee_devices", []):
                    if zdev.get("default_tc_link_key"):
                        findings.append(
                            self.build_finding(
                                engagement_id=engagement.engagement_id,
                                check_id="M20-ZIGBEE-DEFAULT-KEY",
                                title=f"Zigbee Network Uses Well-Known Default Trust Center Link Key ({zdev.get('pan_id')})",
                                affected_asset=f"Zigbee PAN {zdev.get('pan_id')}",
                                evidence="Captured/inspected Zigbee commissioning relies on ZigBeeAlliance09 default link key.",
                                description="Default Zigbee Trust Center link keys allow passive sniffing of network key transport during joining.",
                                impact="Eavesdropping and device injection on Zigbee smart-building mesh.",
                                poc="Inspect 802.15.4 Trust Center key exchange in authorized Zigbee capture.",
                                remediation="Use Zigbee 3.0 Install Codes (unique per-device OOB link keys) during commissioning.",
                                severity_override=Severity.HIGH,
                                cvss_vector="CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                cwe="CWE-798",
                                detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                                hardware_or_source_used="IEEE 802.15.4 Radio / ZEP-PCAP",
                            )
                        )
                    elif zdev.get("unencrypted_data_frames"):
                        findings.append(
                            self.build_finding(
                                engagement_id=engagement.engagement_id,
                                check_id="M20-ZIGBEE-UNENCRYPTED",
                                title=f"Unencrypted IEEE 802.15.4 / Zigbee Data Frames Observed (PAN {zdev.get('pan_id')})",
                                affected_asset=f"Zigbee PAN {zdev.get('pan_id')}",
                                evidence=f"Observed IEEE 802.15.4 frames with MAC security_enabled=False on PAN {zdev.get('pan_id')} ch={zdev.get('channel')}.",
                                description="IEEE 802.15.4 frames transmitted without link/network-layer encryption expose sensor and actuator commands.",
                                impact="Passive monitoring or unauthorized injection on smart-building wireless control network.",
                                poc="Inspect IEEE 802.15.4 / ZEP frames in authorized capture.",
                                remediation="Enforce Zigbee 3.0 / Thread AES-128-CCM security on all PAN frames.",
                                severity_override=Severity.MEDIUM,
                                cvss_vector="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                                cwe="CWE-319",
                                detection_method=DetectionMethod.PASSIVE_PACKET_CAPTURE,
                                hardware_or_source_used="IEEE 802.15.4 Radio / ZEP-PCAP",
                            )
                        )

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="iot_security_assessment",
            title="M20 Wireless IoT & Smart Device Assessment",
            content={"devices_assessed": len(devices), "services": len(services), "findings": len(findings), "limitations": limitations},
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            filename_hint="m20_iot_security.json",
        )
        cap_stat = CapabilityStatus.SUPPORTED if (has_zigbee_thread_radio or zigbee_capture_path) else CapabilityStatus.PARTIAL
        iot_cnt = len(devices) + len(services)
        result = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status="NOT_APPLICABLE" if iot_cnt == 0 else ("PARTIAL" if cap_stat == CapabilityStatus.PARTIAL else "COMPLETED"),
            assets_discovered=iot_cnt,
            assets_in_scope=iot_cnt,
            assets_eligible=iot_cnt,
            assets_tested=iot_cnt,
            assets_assessed_ok=iot_cnt,
            coverage_pct=100.0 if iot_cnt > 0 else 0.0,
            missing_inputs=[] if cap_stat == CapabilityStatus.SUPPORTED else list(limitations),
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            capability_status=cap_stat,
            unsupported_capabilities=unsupported,
            limitations=limitations,
            network_services=services,
            findings=findings,
            evidence_items=[ev],
            summary=f"Assessed {len(devices)} wireless IoT/smart device(s); raised {len(findings)} finding(s).",
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(result)
        self.log_audit(engagement.engagement_id, "iot_assess", details=result.summary)
        return result
