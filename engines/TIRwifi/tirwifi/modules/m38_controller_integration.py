"""M38: Multi-Vendor Wireless Controller Integration Module (Cisco, Aruba, Fortinet, Mist, UniFi, Ruckus, Omada, Meraki)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..controllers.api_clients import VENDOR_API_PROFILES, LiveControllerAPIClient
from ..controllers.parsers import parse_vendor_text_config
from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    Severity,
    ValidationStatus,
)
from ..core.secrets import EncryptedSecretVault, SecretRedactor
from .base import BaseWirelessModule


class WirelessControllerIntegrationModule(BaseWirelessModule):
    """M38: Collects & normalizes AP inventory, firmware, SSIDs, VLANs, clients, rogues & controller events."""

    module_id = "M38"
    module_name = "Wireless Controller Integration (Multi-Vendor)"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        vendor: str = "",
        controller_url: str = "",
        api_token: str = "",
        controller_snapshot: dict[str, Any] | None = None,
        controller_file: Path | None = None,
        vault: EncryptedSecretVault | None = None,
        profile_id: str = "",
        transport: Any | None = None,
        verify_tls: bool = True,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        snapshot: dict[str, Any] = dict(controller_snapshot or {})
        source_used = "Supplied Snapshot"

        if not snapshot and controller_file and Path(controller_file).exists():
            txt = Path(controller_file).read_text(encoding="utf-8", errors="replace")
            if str(controller_file).lower().endswith(".json"):
                snapshot = json.loads(txt)
            else:
                snapshot = parse_vendor_text_config(txt, vendor_hint=vendor or "generic")
            source_used = f"Controller Export ({controller_file.name})"

        if not snapshot and controller_url:
            tok = api_token
            if not tok and profile_id:
                v_cli = vault or EncryptedSecretVault()
                for ref in ("controller_api_token", "api_token", f"{vendor.lower()}_api_token"):
                    found = v_cli.get_secret(f"profile_{profile_id}", ref)
                    if found and found[1]:
                        tok = found[1]
                        break
            client = LiveControllerAPIClient(
                vendor=vendor or "cisco",
                base_url=controller_url,
                api_token=tok,
                verify_tls=verify_tls,
                transport=transport,
            )
            snapshot = client.fetch_snapshot()
            source_used = f"Live API ({client.profile['product']})"

        if not snapshot:
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                engagement_id=engagement.engagement_id,
                status=ModuleExecutionStatus.NOT_TESTED,
                assets_discovered=0,
                assets_in_scope=1,
                assets_eligible=0,
                assets_tested=0,
                assets_skipped=1,
                coverage_pct=0.0,
                missing_inputs=["Controller REST API endpoint/token or offline controller configuration export"],
                execution_reason="No controller API credentials or offline controller export supplied.",
                summary=f"Controller integration not tested (supported vendors: {', '.join(sorted(VENDOR_API_PROFILES))}).",
                duration_ms=int((time.monotonic() - t0) * 1000),
            )

        managed_aps = list(snapshot.get("managed_aps", []))
        wlans = list(snapshot.get("wlan_profiles", []))
        rogues = list(snapshot.get("controller_rogue_detections", snapshot.get("rogues", [])))
        ctrl_clients = list(snapshot.get("clients", []))
        events = list(snapshot.get("controller_events", snapshot.get("events", [])))
        firmware = str(snapshot.get("firmware_version", "Unknown"))
        v_name = str(snapshot.get("controller_vendor", vendor or "Generic"))

        findings: list[Finding] = []
        if rogues:
            findings.append(
                self.build_finding(
                    engagement_id=engagement.engagement_id,
                    check_id="M38-CONTROLLER-ROGUE-ALERT",
                    title=f"Wireless Controller Reports {len(rogues)} Unresolved Rogue AP Alert(s)",
                    affected_asset=f"{v_name} Controller ({snapshot.get('controller_product', 'WLC')})",
                    vendor_model=v_name,
                    evidence=f"Controller WIPS/rogue telemetry reports {len(rogues)} rogue entry(ies): {rogues[:3]}.",
                    description="Managed wireless controller telemetry detected neighboring/unlisted BSSIDs flagged under rogue detection policies.",
                    impact="Uncontained rogue APs or misclassified infrastructure radios on corporate segments.",
                    poc="Inspect WLC rogue summary & switchport containment tables.",
                    remediation="Investigate controller rogue events, correlate wired switchports, and contain unauthorized radios.",
                    severity_override=Severity.MEDIUM,
                    category=FindingCategory.OPERATIONAL_WEAKNESS,
                    finding_classification=FindingClassification.SUSPECTED_UNAUTHORIZED_ASSET,
                    cwe="CWE-290",
                    detection_method=DetectionMethod.CONFIG_INSPECTION,
                    evidence_level=EvidenceLevel.E2,
                    validation_status=ValidationStatus.CONFIRMED,
                )
            )

        safe_snapshot = SecretRedactor.redact_mapping(snapshot)
        if "managed_aps" in safe_snapshot and isinstance(safe_snapshot["managed_aps"], list):
            safe_snapshot["managed_aps"] = [
                m.model_dump(mode="json") if hasattr(m, "model_dump") else m
                for m in safe_snapshot["managed_aps"]
            ]
        items_count = max(1, len(managed_aps) + len(wlans) + len(ctrl_clients))
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="controller_integration_telemetry",
            title=f"M38 {v_name} Wireless Controller Normalized Telemetry",
            content={
                "vendor": v_name,
                "source": source_used,
                "firmware_version": firmware,
                "managed_aps_count": len(managed_aps),
                "wlan_profiles_count": len(wlans),
                "clients_count": len(ctrl_clients),
                "rogues_count": len(rogues),
                "events_count": len(events),
                "supported_vendors": sorted(VENDOR_API_PROFILES.keys()),
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m38_controller_integration.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED,
            assets_discovered=items_count,
            assets_in_scope=items_count,
            assets_eligible=items_count,
            assets_tested=items_count,
            assets_assessed_ok=items_count,
            coverage_pct=100.0,
            hardware_or_source_used=source_used,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=findings,
            evidence_items=[ev],
            artifacts={
                "normalized_snapshot": safe_snapshot,
                "supported_vendors": sorted(VENDOR_API_PROFILES.keys()),
                "ap_count": len(managed_aps),
                "wlan_count": len(wlans),
                "client_count": len(ctrl_clients),
                "rogue_count": len(rogues),
                "event_count": len(events),
            },
            summary=(
                f"Integrated {v_name} controller ({source_used}, fw={firmware}): "
                f"{len(managed_aps)} AP(s), {len(wlans)} SSID profile(s), {len(ctrl_clients)} client(s), {len(rogues)} rogue(s)."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "controller_integration", details=res.summary)
        return res
