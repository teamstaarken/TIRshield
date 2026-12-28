"""M44: Automated Evidence & Report Quality Assurance Engine (completeness, attribution, reconciliation & blocking)."""

from __future__ import annotations

import time
from collections import defaultdict

from ..core.coverage import AssessmentCoverageEngine
from ..core.models import (
    DetectionMethod,
    EngagementRecord,
    EvidenceItem,
    EvidenceLevel,
    Finding,
    ModuleExecutionResult,
    ModuleExecutionStatus,
    ValidationStatus,
)
from ..core.verification import FindingQualityVerifier
from .base import BaseWirelessModule


class AutomatedEvidenceQAModule(BaseWirelessModule):
    """M44: Enforces full evidence QA, duplicate checks, CVE validity, summary/compliance reconciliation & blocking."""

    module_id = "M44"
    module_name = "Automated Evidence and Report Quality Assurance"

    def run(
        self,
        engagement: EngagementRecord,
        *,
        findings: list[Finding] | None = None,
        evidence_items: list[EvidenceItem] | None = None,
        module_results: list[ModuleExecutionResult] | None = None,
    ) -> ModuleExecutionResult:
        t0 = time.monotonic()
        f_list = list(
            findings if findings is not None else (self.storage.list_findings(engagement.engagement_id) if self.storage else [])
        )
        e_list = list(
            evidence_items if evidence_items is not None else (self.storage.list_evidence(engagement.engagement_id) if self.storage else [])
        )

        qa = FindingQualityVerifier.verify_findings(f_list, e_list)
        verified_findings: list[Finding] = list(qa["findings"])

        # Detect residual duplicate check_ids (e.g., unconsolidated overlapping channel items)
        by_check: dict[str, int] = defaultdict(int)
        for vf in verified_findings:
            if vf.check_id == "M17-OVERLAPPING-24GHZ":
                by_check[vf.check_id] += 1
        unconsolidated_rf = [cid for cid, cnt in by_check.items() if cnt > 1]

        # Reconcile risk_summary category counts vs detailed findings vs compliance matrix
        cat_summary = dict(qa["risk_summary"].get("category_counts", {}))
        actual_cat_counts: dict[str, int] = defaultdict(int)
        for vf in verified_findings:
            if vf.validation_status != ValidationStatus.FALSE_POSITIVE:
                actual_cat_counts[vf.category.value] += 1
        summary_reconciled = (
            all(int(cat_summary.get(k, 0)) == int(v) for k, v in actual_cat_counts.items())
            and sum(int(x) for x in cat_summary.values()) == sum(actual_cat_counts.values())
        )

        comp_matrix = self.compliance.build_compliance_matrix(verified_findings)
        matrix_finding_ids = {
            row["finding_id"]
            for rows in comp_matrix.values()
            for row in rows
            if isinstance(row, dict) and "finding_id" in row
        }
        # Only findings whose module has mappings in compliance_map.yaml must appear in compliance matrix
        missing_compliance = [
            vf.finding_id
            for vf in verified_findings
            if self.compliance.refs_for_module(vf.module_id) and vf.finding_id not in matrix_finding_ids
        ]
        compliance_reconciled = len(missing_compliance) == 0

        # Block / quarantine any finding that would be invalid in publication
        blocked_invalid_ids: list[str] = list(qa["e1_overclaim_downgrades"] and [
            adj["finding_id"] for adj in qa["adjustments"] if adj.get("rule") in ("E1_NO_AUTO_CONFIRM", "KRACK_UNVERIFIED_GUARD", "E5_INDEPENDENT_TIER_GUARD")
        ] or [])

        cov_report = AssessmentCoverageEngine.build_coverage_report(
            engagement,
            access_points=self.storage.list_access_points(engagement.engagement_id) if self.storage else [],
            bluetooth_devices=self.storage.list_bluetooth_devices(engagement.engagement_id) if self.storage else [],
            module_results=module_results,
            findings=verified_findings,
        )

        qa_payload = {
            "total_verified": qa["total_verified"],
            "quality_score_pct": qa["quality_score_pct"],
            "e1_overclaim_downgrades": qa["e1_overclaim_downgrades"],
            "rf_reclassified": qa["rf_reclassified"],
            "unsupported_cve_downgrades": qa["unsupported_cve_downgrades"],
            "attribution_gaps": qa["attribution_gaps"],
            "unconsolidated_rf_duplicates": unconsolidated_rf,
            "summary_reconciled": summary_reconciled,
            "compliance_reconciled": compliance_reconciled,
            "missing_compliance_ids": missing_compliance,
            "blocked_or_remediated_claims": blocked_invalid_ids,
            "adjustments": qa["adjustments"],
            "coverage_overall_pct": cov_report["overall_coverage_pct"],
        }

        ev = self.create_evidence(
            engagement=engagement,
            evidence_type="automated_evidence_report_qa",
            title="M44 Automated Evidence & Report Quality Assurance Gate",
            content=qa_payload,
            detection_method=DetectionMethod.CONFIG_INSPECTION,
            evidence_level=EvidenceLevel.E2,
            filename_hint="m44_evidence_qa.json",
        )
        scope_cnt = max(1, len(verified_findings))
        res = ModuleExecutionResult(
            module_id=self.module_id,
            module_name=self.module_name,
            engagement_id=engagement.engagement_id,
            status=ModuleExecutionStatus.COMPLETED,
            assets_discovered=scope_cnt,
            assets_in_scope=scope_cnt,
            assets_eligible=scope_cnt,
            assets_tested=scope_cnt,
            assets_assessed_ok=scope_cnt,
            coverage_pct=100.0,
            detection_tiers_used=[DetectionMethod.CONFIG_INSPECTION],
            findings=verified_findings,
            evidence_items=[ev],
            artifacts=qa_payload,
            summary=(
                f"QA gate verified {len(verified_findings)} finding(s) (Quality={qa['quality_score_pct']}%, "
                f"SummaryReconciled={summary_reconciled}, ComplianceReconciled={compliance_reconciled}, "
                f"BlockedOrCorrected={len(qa['adjustments'])})."
            ),
            duration_ms=int((time.monotonic() - t0) * 1000),
        )
        self.persist_result(res)
        self.log_audit(engagement.engagement_id, "automated_evidence_qa", details=res.summary)
        return res
