"""Base security module interface, assessment context, and evidence/finding helpers."""

from __future__ import annotations

import hashlib
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..connectors.base import DatabaseConnector, DatabaseSnapshot
from ..core.compliance import ComplianceMapper
from ..core.cvss import calculate_cvss31_score, calculate_cvss40_score
from ..core.models import (
    DiscoveryAsset,
    EngagementRecord,
    EvidenceItem,
    Finding,
    ModuleExecutionResult,
    RetestStatus,
    SafetyOptions,
    Severity,
    TargetAsset,
    ValidationStatus,
)
from ..core.safety import SafetyGuard
from ..core.secrets import SecretRedactor
from ..intel.cve_manager import CVEIntelManager


@dataclass
class AssessmentContext:
    engagement: EngagementRecord
    target: TargetAsset
    connector: DatabaseConnector
    snapshot: DatabaseSnapshot
    safety_guard: SafetyGuard
    evidence_dir: Path
    intel_manager: CVEIntelManager
    compliance_mapper: ComplianceMapper
    credentials: dict[str, Any] = field(default_factory=dict)
    all_targets: list[TargetAsset] = field(default_factory=list)
    all_snapshots: dict[str, DatabaseSnapshot] = field(default_factory=dict)
    discovered_assets: list[DiscoveryAsset] = field(default_factory=list)
    known_secrets: list[str] = field(default_factory=list)
    previous_findings: list[Finding] = field(default_factory=list)

    @property
    def safety_options(self) -> SafetyOptions:
        return self.safety_guard.options


class BaseSecurityModule(ABC):
    """Abstract base class for all independently maintainable TIRdb testing modules (M1-M13)."""

    module_id: str = "M00"
    module_key: str = "base"
    module_name: str = "Base Module"
    test_description: str = ""

    @abstractmethod
    def execute(self, ctx: AssessmentContext) -> ModuleExecutionResult:
        """Run module checks safely and return structured ModuleExecutionResult."""

    def _target_label(self, ctx: AssessmentContext) -> str:
        if ctx.target.sqlite_path:
            return ctx.target.sqlite_path
        if ctx.target.port:
            return f"{ctx.target.host}:{ctx.target.port}"
        return ctx.target.host

    def _write_evidence_file(
        self,
        ctx: AssessmentContext,
        *,
        evidence_id: str,
        finding_id: str,
        evidence_type: str,
        title: str,
        content: Any,
        metadata: dict[str, Any] | None = None,
    ) -> EvidenceItem:
        ctx.evidence_dir.mkdir(parents=True, exist_ok=True)
        safe_id = evidence_id.replace("/", "_").replace(":", "_")
        ext = "json" if isinstance(content, (dict, list)) else "txt"
        out_path = ctx.evidence_dir / f"{safe_id}.{ext}"

        if isinstance(content, (dict, list)):
            redacted_obj = SecretRedactor.redact_mapping(
                content if isinstance(content, dict) else {"items": content},
                ctx.known_secrets,
            )
            serialized = json.dumps(redacted_obj, indent=2, default=str)
        else:
            serialized = SecretRedactor.redact_text(str(content), ctx.known_secrets)

        out_path.write_text(serialized, encoding="utf-8")
        digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
        return EvidenceItem(
            evidence_id=evidence_id,
            engagement_id=ctx.engagement.engagement_id,
            finding_id=finding_id,
            module_id=self.module_id,
            evidence_type=evidence_type,
            title=title,
            file_path=str(out_path),
            sha256_hash=digest,
            summary=serialized[:280],
            tester_name=ctx.engagement.tester_name,
            metadata=SecretRedactor.redact_mapping(metadata or {}, ctx.known_secrets),
        )

    def _create_finding(
        self,
        ctx: AssessmentContext,
        *,
        seq_index: int,
        check_id: str,
        title: str,
        cvss_vector: str | None = None,
        severity: Severity | None = None,
        cvss_score: float | None = None,
        cwe: str,
        affected_component: str,
        description: str,
        impact: str,
        evidence_text: str,
        reproduction_steps: list[str],
        poc: str,
        root_cause: str,
        remediation: str,
        references: list[str] | None = None,
        validation_status: ValidationStatus = ValidationStatus.CONFIRMED,
        confidence: str = "High",
        confidence_score: float | None = None,
        cve_ids: list[str] | None = None,
        cvss4_vector: str = "",
        cvss4_score: float | None = None,
        injection_layer: str = "",
        kev_listed: bool = False,
        epss_score: float | None = None,
        minimum_permission_changes: list[str] | None = None,
        evidence_payload: Any = None,
    ) -> tuple[Finding, EvidenceItem]:
        computed_score = cvss_score if cvss_score is not None else 0.0
        computed_sev = severity or Severity.MEDIUM
        cvss_str = "N/A"
        vector_str = cvss_vector or ""
        if cvss_vector:
            computed_score, calc_sev = calculate_cvss31_score(cvss_vector)
            computed_sev = severity or calc_sev
            cvss_str = f"{computed_score:.1f} ({cvss_vector})"
        elif computed_score > 0:
            cvss_str = f"{computed_score:.1f}"

        computed_cvss4_score = cvss4_score
        if cvss4_vector and computed_cvss4_score is None:
            computed_cvss4_score, _ = calculate_cvss40_score(cvss4_vector)

        norm_confidence = confidence if confidence in ("High", "Medium", "Low") else "High"
        if confidence_score is None:
            conf_score_val = {"High": 0.9, "Medium": 0.6, "Low": 0.3}[norm_confidence]
        else:
            conf_score_val = max(0.0, min(1.0, float(confidence_score)))

        temp_fid = f"TEMP-{self.module_id}-{check_id}-{seq_index}"
        ev_id = f"EV-{ctx.engagement.engagement_id}-{self.module_id}-{seq_index:03d}"

        clean_evidence = SecretRedactor.redact_text(evidence_text, ctx.known_secrets)
        clean_poc = SecretRedactor.redact_text(poc, ctx.known_secrets)
        clean_desc = SecretRedactor.redact_text(description, ctx.known_secrets)

        ev_item = self._write_evidence_file(
            ctx,
            evidence_id=ev_id,
            finding_id=temp_fid,
            evidence_type=self.module_key,
            title=f"{self.module_id} Evidence: {title}",
            content=evidence_payload if evidence_payload is not None else clean_evidence,
            metadata={"check_id": check_id, "host": ctx.target.host, "port": ctx.target.port or 0},
        )

        finding = Finding(
            finding_id=temp_fid,
            title=title,
            severity=computed_sev,
            cvss=cvss_str,
            cvss_score=computed_score,
            cvss_vector=vector_str,
            cwe=cwe,
            database_type=ctx.snapshot.engine or ctx.target.database_type,
            database_version=ctx.snapshot.version or "Unknown",
            host=ctx.target.host,
            port=int(ctx.target.port or ctx.snapshot.port or 0),
            database_name=ctx.target.database_name or ctx.snapshot.database_name or "",
            affected_component=affected_component,
            description=clean_desc,
            impact=impact,
            evidence=clean_evidence,
            reproduction_steps=reproduction_steps,
            poc=clean_poc,
            root_cause=root_cause,
            remediation=remediation,
            references=list(references or []),
            retest_status=RetestStatus.OPEN,
            engagement_id=ctx.engagement.engagement_id,
            module_id=self.module_id,
            check_id=check_id,
            validation_status=validation_status,
            confidence=norm_confidence,
            confidence_score=conf_score_val,
            cvss4_score=computed_cvss4_score,
            cvss4_vector=cvss4_vector,
            injection_layer=injection_layer,
            kev_listed=kev_listed,
            epss_score=epss_score,
            minimum_permission_changes=list(minimum_permission_changes or []),
            cve_ids=list(cve_ids or []),
            evidence_ids=[ev_id],
            tester_name=ctx.engagement.tester_name,
        )
        ctx.compliance_mapper.enrich_finding(finding, self.module_key)
        return finding, ev_item

    def _run_timed(self, ctx: AssessmentContext, fn: Any) -> ModuleExecutionResult:
        t0 = time.monotonic()
        try:
            res = fn(ctx)
        except Exception as exc:
            elapsed = int((time.monotonic() - t0) * 1000)
            ctx.safety_guard.record_critical_error(f"{self.module_id}: {exc}")
            return ModuleExecutionResult(
                module_id=self.module_id,
                module_name=self.module_name,
                target=self._target_label(ctx),
                test_description=self.test_description,
                status="Error",
                progress_pct=100.0,
                errors_count=1,
                error_messages=[str(exc)],
                evidence_location=str(ctx.evidence_dir),
                duration_ms=elapsed,
                summary=f"{self.module_name} encountered an error: {exc}",
            )
        res.duration_ms = int((time.monotonic() - t0) * 1000)
        res.findings_count = len(res.findings)
        res.evidence_location = str(ctx.evidence_dir)
        return res
