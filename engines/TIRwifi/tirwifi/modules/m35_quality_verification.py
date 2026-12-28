"""M35: Finding Quality & Independent Verification Engine Module."""

from __future__ import annotations

import time
from typing import Any

from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceItem,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    ModuleExecutionStatus,
)
from ..core.verification import FindingQualityVerifier
from .base import BaseWirelessModule


class FindingQualityVerificationModule(BaseWirelessModule):
    """M35: Independently audits findings for deduplication, attribution, unsupported CVEs & E1 overclaims."""

    module_id = "M35"
    module_name = "Finding Quality & Independent Verification Engine"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        findings: list[Finding] | None = None,
        evidence_items: list[EvidenceItem] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        f_list = list(findings if findings is not None else (self.storage.list_findings(engagement.engagement_id) if self.storage else []))
        ev_list = list(evidence_items if evidence_items is not None else (self.storage.list_evidence(engagement.engagement_id) if self.storage else []))

        qa: dict[str, Any] = FindingQualityVerifier.verify_findings(f_list, ev_list)
        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="independent_finding_qa",
            title="M35 Independent Finding Verification & Quality Scorecard",
            content={
                "total_verified": qa["total_verified"],
                "quality_score_pct": qa["quality_score_pct"],
                "e1_overclaim_downgrades": qa["e1_overclaim_downgrades"],
                "rf_reclassified": qa["rf_reclassified"],
                "unsupported_cve_downgrades": qa["unsupported_cve_downgrades"],
                "attribution_gaps": qa["attribution_gaps"],
                "reviewer_approved_count": qa["reviewer_approved_count"],
                "remediation_tracked_count": qa["remediation_tracked_count"],
                "adjustments": qa["adjustments"],
                "engagement_risk_index": qa["risk_summary"]["engagement_risk_index"],
            },
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E5,
            filename_hint="m35_quality_verification.json",
        )
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED if qa["total_verified"] > 0 else ModuleExecutionStatus.NOT_APPLICABLE,
            assets_in_scope=qa["total_verified"],
            assets_tested=qa["total_verified"],
            coverage_pct=100.0 if qa["total_verified"] else 0.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=qa["findings"],
            evidence_items=[ev],
            artifacts={k: v for k, v in qa.items() if k != "findings"},
            summary=(
                f"Independently verified {qa['total_verified']} finding(s) (QA Score={qa['quality_score_pct']}%, "
                f"E1 downgrades={qa['e1_overclaim_downgrades']}, RF reclassifications={qa['rf_reclassified']})."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "finding_quality_verify", details=res.summary)
        return res
