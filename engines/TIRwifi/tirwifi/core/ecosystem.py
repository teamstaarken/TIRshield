"""TIR Ecosystem JSON bundle import/export, finding deduplication, and cross-tool correlation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .lifecycle import FindingLifecycleEngine
from .models import (
    AccessPointRecord,
    BluetoothDeviceRecord,
    DetectionMethod,
    EngagementRecord,
    EvidenceItem,
    Finding,
    Severity,
    ValidationStatus,
    WirelessClientRecord,
    WirelessNetworkSummary,
    utc_now_iso,
)
from .secrets import SecretRedactor
from .version import APP_VERSION, BUNDLE_SCHEMA_VERSION


def deduplicate_and_assign_ids(
    findings: list[Finding],
    *,
    starting_number: int = 1,
) -> list[Finding]:
    """Delegate deduplication and 4-ID lifecycle assignment to FindingLifecycleEngine."""
    return FindingLifecycleEngine.deduplicate_and_assign_ids(findings, starting_number=starting_number)


class TIREcosystemBridge:
    """Standardized Staarken / TIR Ecosystem JSON exchange without hard runtime coupling."""

    SUPPORTED_SOURCES = ("tirtcp", "tirweb", "tirapi", "tircloud", "tirdb", "tirwifi", "sarif")

    @staticmethod
    def export_engagement_bundle(
        *,
        engagement: EngagementRecord,
        networks: list[WirelessNetworkSummary],
        access_points: list[AccessPointRecord],
        clients: list[WirelessClientRecord],
        bluetooth_devices: list[BluetoothDeviceRecord],
        findings: list[Finding],
        evidence: list[EvidenceItem],
        execution_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "tool": "TIRwifi",
            "tool_version": APP_VERSION,
            "exported_at": utc_now_iso(),
            "engagement": engagement.model_dump(mode="json"),
        }
        if execution_summary is not None:
            payload["execution_summary"] = execution_summary
        payload.update(
            {
                "wireless_networks": [n.model_dump(mode="json") for n in networks],
                "access_points": [a.model_dump(mode="json") for a in access_points],
                "wireless_clients": [c.model_dump(mode="json") for c in clients],
                "bluetooth_devices": [b.model_dump(mode="json") for b in bluetooth_devices],
                "findings": [f.model_dump(mode="json") for f in findings],
                "evidence_metadata": [e.model_dump(mode="json") for e in evidence],
            }
        )
        return SecretRedactor.redact_mapping(payload)

    @classmethod
    def import_external_bundle(
        cls,
        *,
        source_tool: str,
        file_path: Path,
        engagement_id: str,
        starting_finding_number: int = 1,
    ) -> list[Finding]:
        src = source_tool.strip().lower()
        if src not in cls.SUPPORTED_SOURCES:
            raise ValueError(f"Unsupported TIR source '{source_tool}'. Supported: {', '.join(cls.SUPPORTED_SOURCES)}")

        payload = json.loads(Path(file_path).read_text(encoding="utf-8"))
        imported: list[Finding] = []
        seq = starting_finding_number

        if src == "tirwifi":
            for rf in payload.get("findings", []):
                item = Finding.model_validate(rf)
                item.engagement_id = engagement_id
                imported.append(item)
            return imported

        raw_findings: list[dict[str, Any]] = []
        if isinstance(payload.get("findings"), list):
            raw_findings.extend(payload["findings"])
        for res in payload.get("results", []):
            if isinstance(res, dict) and isinstance(res.get("findings"), list):
                raw_findings.extend(res["findings"])
        if src == "sarif" or "runs" in payload:
            for run in payload.get("runs", []):
                rules = {
                    r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) if isinstance(r, dict)
                }
                for r in run.get("results", []):
                    rule = rules.get(r.get("ruleId"), {})
                    raw_findings.append(
                        {
                            "title": rule.get("name") or r.get("ruleId") or "Imported SARIF Finding",
                            "severity": "High" if r.get("level") == "error" else "Medium",
                            "affected_asset": str(
                                (r.get("locations") or [{}])[0]
                                .get("physicalLocation", {})
                                .get("artifactLocation", {})
                                .get("uri", "Imported Asset")
                            ),
                            "description": r.get("message", {}).get("text", "Imported from SARIF."),
                            "evidence": r.get("message", {}).get("text", ""),
                            "remediation": rule.get("help", {}).get("text", "Review finding and remediate."),
                        }
                    )

        for rf in raw_findings:
            title = str(rf.get("title") or rf.get("name") or f"Imported {src.upper()} Finding")
            sev_raw = str(rf.get("severity", "Medium"))
            asset = str(
                rf.get("affected_asset")
                or rf.get("host")
                or rf.get("endpoint")
                or rf.get("target")
                or "Wireless Infrastructure"
            )
            imported.append(
                Finding(
                    finding_id=f"TIRWIFI-{seq:03d}",
                    title=f"[{src.upper()}] {title}",
                    severity=Severity(sev_raw) if sev_raw in {s.value for s in Severity} else Severity.MEDIUM,
                    affected_asset=asset,
                    vendor_model=str(rf.get("vendor_model", "Unknown")),
                    ip_address=str(rf.get("ip_address") or rf.get("host") or ""),
                    mac_bssid=str(rf.get("mac_bssid") or ""),
                    evidence=SecretRedactor.redact_text(str(rf.get("evidence", "Correlated from TIR bundle."))),
                    description=SecretRedactor.redact_text(str(rf.get("description", title))),
                    impact=str(rf.get("impact", "Cross-layer wireless/network exposure correlated from TIR suite.")),
                    poc=SecretRedactor.redact_text(str(rf.get("poc", f"Correlated from {src} export."))),
                    cwe=str(rf.get("cwe", "CWE-16")),
                    cvss=str(rf.get("cvss", "N/A")),
                    cvss_score=float(rf.get("cvss_score", 0.0) or 0.0),
                    remediation=str(rf.get("remediation", "Remediate across correlated wireless/network plane.")),
                    references=list(rf.get("references", [])),
                    engagement_id=engagement_id,
                    module_id="M14",
                    check_id=str(rf.get("check_id", f"IMP-{src.upper()}")),
                    detection_method=DetectionMethod.ECOSYSTEM_IMPORT,
                    validation_status=ValidationStatus.CONFIRMED,
                    source_tool=src.upper(),
                )
            )
            seq += 1
        return imported
