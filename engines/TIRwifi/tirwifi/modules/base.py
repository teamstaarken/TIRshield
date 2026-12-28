"""Base contract, E1-E5 evidence engine, confidence/risk scoring, and hash-chained audit helpers."""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from ..core.compliance import ComplianceMapper
from ..core.cvss import format_cvss
from ..core.lifecycle import FindingLifecycleEngine
from ..core.models import (
    AuditLogEntry,
    DetectionMethod,
    EngagementRecord,
    EvidenceItem,
    EvidenceLevel,
    Finding,
    FindingCategory,
    FindingClassification,
    ModuleExecutionResult,
    Severity,
    ValidationStatus,
    utc_now_iso,
)
from ..core.risk import (
    compute_evidence_completeness,
    compute_finding_confidence,
    compute_finding_risk_score,
    compute_validation_strength,
)
from ..core.secrets import SecretRedactor
from ..core.storage import TIRwifiStorage

_METHOD_TO_E_LEVEL = {
    DetectionMethod.PASSIVE_OS_SCAN: EvidenceLevel.E1,
    DetectionMethod.PASSIVE_PACKET_CAPTURE: EvidenceLevel.E1,
    DetectionMethod.CONFIG_INSPECTION: EvidenceLevel.E2,
    DetectionMethod.AUTHENTICATED_CONNECTION: EvidenceLevel.E3,
    DetectionMethod.CONTROLLED_SIMULATION: EvidenceLevel.E4,
    DetectionMethod.ECOSYSTEM_IMPORT: EvidenceLevel.E2,
    DetectionMethod.HARDWARE_DEPENDENT_UNTESTED: EvidenceLevel.E1,
}


class BaseWirelessModule:
    """Base class providing E1-E5 evidence, confidence/risk scoring, redaction, and audit logging."""

    module_id: str = "M00"
    module_name: str = "Base Module"

    def __init__(
        self,
        storage: TIRwifiStorage | None = None,
        compliance: ComplianceMapper | None = None,
    ) -> None:
        self.storage = storage
        self.compliance = compliance or ComplianceMapper()

    def build_finding(
        self,
        *,
        engagement_id: str,
        check_id: str,
        title: str,
        affected_asset: str,
        evidence: str,
        description: str,
        impact: str,
        poc: str,
        remediation: str,
        cvss_vector: str = "",
        severity_override: Severity | None = None,
        cwe: str = "CWE-16",
        cve_ids: list[str] | None = None,
        vendor_model: str = "Unknown",
        ip_address: str = "",
        mac_bssid: str = "",
        detection_method: DetectionMethod = DetectionMethod.PASSIVE_OS_SCAN,
        validation_status: ValidationStatus = ValidationStatus.CONFIRMED,
        evidence_level: EvidenceLevel | None = None,
        finding_classification: FindingClassification | None = None,
        category: FindingCategory | None = None,
        affected_component: str = "",
        patch_status: str = "",
        evil_twin_classification: str = "",
        confidence: str | None = None,
        test_method: str = "",
        test_input: str = "",
        actual_observed_output: str = "",
        evidence_source: str = "",
        hardware_or_source_used: str = "",
        limitations: str = "",
        kev_listed: bool = False,
        epss_score: float | None = None,
        mitre_attack: list[str] | None = None,
        references: list[str] | None = None,
        evidence_ids: list[str] | None = None,
        consolidated_children: list[dict[str, Any]] | None = None,
    ) -> Finding:
        if cvss_vector:
            score, calc_sev, cvss_str = format_cvss(cvss_vector)
            severity = severity_override or calc_sev
        else:
            score, severity, cvss_str = 0.0, (severity_override or Severity.INFORMATIONAL), "N/A"

        e_level = evidence_level or _METHOD_TO_E_LEVEL.get(detection_method, EvidenceLevel.E1)
        if category is not None:
            resolved_cat = category
        elif severity == Severity.INFORMATIONAL or validation_status in (
            ValidationStatus.UNVERIFIED,
            ValidationStatus.UNABLE_TO_DETERMINE,
        ):
            resolved_cat = FindingCategory.INFORMATIONAL
        elif cwe in ("CWE-16", "CWE-326", "CWE-327", "CWE-1188") or "BENCHMARK" in check_id.upper():
            resolved_cat = FindingCategory.SECURITY_MISCONFIGURATION
        elif "DRIFT" in check_id.upper() or "INCONSISTENT" in check_id.upper() or "RESILIENCE" in check_id.upper():
            resolved_cat = FindingCategory.OPERATIONAL_WEAKNESS
        else:
            resolved_cat = FindingCategory.SECURITY_VULNERABILITY

        if finding_classification is None:
            if validation_status in (ValidationStatus.UNVERIFIED, ValidationStatus.UNABLE_TO_DETERMINE, ValidationStatus.INCONCLUSIVE):
                f_cls = FindingClassification.OBSERVED_CONDITION
            elif validation_status in (ValidationStatus.CONFIRMED, ValidationStatus.CONFIRMED_AFFECTED):
                if resolved_cat in (FindingCategory.PERFORMANCE_AVAILABILITY, FindingCategory.INFORMATIONAL) or severity == Severity.INFORMATIONAL:
                    f_cls = FindingClassification.INFORMATIONAL if severity == Severity.INFORMATIONAL else FindingClassification.OBSERVED_CONDITION
                elif resolved_cat == FindingCategory.SECURITY_MISCONFIGURATION:
                    f_cls = FindingClassification.CONFIGURATION_GAP
                else:
                    f_cls = FindingClassification.VALIDATED_VULNERABILITY
            elif validation_status in (ValidationStatus.SUSPECTED, ValidationStatus.POTENTIALLY_AFFECTED):
                f_cls = FindingClassification.SUSPECTED_WEAKNESS
            else:
                f_cls = FindingClassification.OBSERVED_CONDITION
        else:
            f_cls = finding_classification

        clean_ev = SecretRedactor.redact_text(evidence)
        clean_poc = SecretRedactor.redact_text(poc)

        finding = Finding(
            finding_id=f"TEMP-{uuid.uuid4().hex[:8].upper()}",
            title=title,
            severity=severity,
            affected_asset=affected_asset,
            vendor_model=vendor_model,
            ip_address=ip_address,
            mac_bssid=mac_bssid,
            evidence=clean_ev,
            description=SecretRedactor.redact_text(description),
            impact=impact,
            poc=clean_poc,
            cve_ids=list(cve_ids or []),
            cwe=cwe,
            cvss=cvss_str,
            cvss_score=score,
            cvss_vector=cvss_vector,
            remediation=remediation,
            references=list(references or []),
            engagement_id=engagement_id,
            module_id=self.module_id,
            check_id=check_id,
            category=resolved_cat,
            affected_component=affected_component or check_id,
            patch_status=patch_status,
            evil_twin_classification=evil_twin_classification,
            detection_method=detection_method,
            validation_status=validation_status,
            finding_classification=f_cls,
            evidence_level=e_level,
            kev_listed=kev_listed,
            epss_score=epss_score,
            mitre_attack=list(mitre_attack or []),
            test_method=test_method or detection_method.value,
            test_input=SecretRedactor.redact_text(test_input),
            actual_observed_output=SecretRedactor.redact_text(actual_observed_output or clean_ev[:400]),
            evidence_source=evidence_source or self.module_name,
            hardware_or_source_used=hardware_or_source_used or detection_method.value,
            limitations=limitations,
            reproduction_steps=[clean_poc] if clean_poc else [],
            evidence_ids=list(evidence_ids or []),
            consolidated_children=list(consolidated_children or []),
        )
        f_strength_val, f_strength_lbl = compute_validation_strength(finding)
        finding.validation_strength_score = f_strength_val
        finding.validation_strength_label = f_strength_lbl
        finding.completeness_score = compute_evidence_completeness(finding)
        c_score, c_label = compute_finding_confidence(finding)
        finding.confidence_score = c_score
        finding.confidence = (confidence or c_label)  # type: ignore[assignment]
        finding.risk_score = compute_finding_risk_score(finding)
        FindingLifecycleEngine.normalize_finding_ids(finding)
        return self.compliance.enrich_finding(finding, self.module_id)

    def create_evidence(
        self,
        *,
        engagement: EngagementRecord,
        evidence_type: str,
        title: str,
        content: Any,
        detection_method: DetectionMethod,
        evidence_level: EvidenceLevel | None = None,
        evidence_source: str = "",
        test_method: str = "",
        test_input: str = "",
        finding_id: str = "",
        filename_hint: str = "evidence.json",
    ) -> EvidenceItem:
        ev_id = f"EV-{self.module_id}-{uuid.uuid4().hex[:8].upper()}"
        if isinstance(content, (dict, list)):
            clean = SecretRedactor.redact_mapping(content) if isinstance(content, dict) else content
            raw_text = json.dumps(clean, indent=2, default=str)
        else:
            raw_text = SecretRedactor.redact_text(str(content))
        digest = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

        file_path_str = ""
        if engagement.evidence_directory:
            ev_dir = Path(engagement.evidence_directory)
            ev_dir.mkdir(parents=True, exist_ok=True)
            out_file = ev_dir / f"{ev_id}_{filename_hint}"
            out_file.write_bytes(raw_text.encode("utf-8"))
            file_path_str = str(out_file)

        e_level = evidence_level or _METHOD_TO_E_LEVEL.get(detection_method, EvidenceLevel.E1)
        return EvidenceItem(
            evidence_id=ev_id,
            engagement_id=engagement.engagement_id,
            finding_id=finding_id,
            module_id=self.module_id,
            evidence_type=evidence_type,
            title=title,
            file_path=file_path_str,
            sha256_hash=digest,
            summary=raw_text[:280],
            evidence_level=e_level,
            evidence_source=evidence_source or self.module_name,
            test_method=test_method or detection_method.value,
            test_input=SecretRedactor.redact_text(test_input),
            actual_observed_output=raw_text[:300],
            detection_method=detection_method,
            assessor_name=engagement.assessor_name,
            chain_of_custody=[
                {
                    "action": "captured",
                    "actor": engagement.assessor_name,
                    "timestamp": utc_now_iso(),
                    "sha256": digest,
                }
            ],
        )

    def log_audit(
        self,
        engagement_id: str,
        action: str,
        target: str = "",
        status: str = "OK",
        details: str = "",
        operator_role: str = "assessor",
    ) -> None:
        if self.storage is not None:
            self.storage.append_audit_log(
                AuditLogEntry(
                    engagement_id=engagement_id,
                    operator_role=operator_role,
                    action=action,
                    module_id=self.module_id,
                    target=target,
                    status=status,
                    details=details,
                )
            )

    def persist_result(self, result: ModuleExecutionResult) -> None:
        if self.storage is None or not result.engagement_id:
            return
        if result.wireless_networks:
            self.storage.save_wireless_networks(result.engagement_id, result.wireless_networks)
        if result.access_points:
            self.storage.save_access_points(result.engagement_id, result.access_points)
        if result.wireless_clients:
            self.storage.save_wireless_clients(result.engagement_id, result.wireless_clients)
        if result.bluetooth_devices:
            self.storage.save_bluetooth_devices(result.engagement_id, result.bluetooth_devices)
        if result.rf_observations:
            self.storage.save_rf_observations(result.engagement_id, result.rf_observations)
        if result.network_services:
            self.storage.save_network_services(result.engagement_id, result.network_services)
        if result.evidence_items:
            ev_ids = [ev.evidence_id for ev in result.evidence_items]
            for f in result.findings:
                for eid in ev_ids:
                    if eid not in f.evidence_ids:
                        f.evidence_ids.append(eid)
            self.storage.save_evidence(result.engagement_id, result.evidence_items)
        if result.alerts:
            self.storage.save_alerts(result.engagement_id, result.alerts)
        if result.findings:
            self.storage.save_findings(result.engagement_id, result.findings)
        self.storage.save_assessment_result(f"RUN-{self.module_id}-{uuid.uuid4().hex[:8].upper()}", result)
