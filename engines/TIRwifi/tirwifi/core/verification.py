"""Centralized Finding Quality & Independent Verification Engine (M35 / Issues 2-8)."""

from __future__ import annotations

from typing import Any

from .lifecycle import FindingLifecycleEngine
from .models import EvidenceItem, EvidenceLevel, Finding, FindingCategory, Severity, ValidationStatus
from .risk import RiskScoringEngine


class FindingQualityVerifier:
    """Independently audits findings for FP risks, unsupported CVEs, E1 overclaims & score consistency."""

    @staticmethod
    def verify_findings(
        findings: list[Finding],
        evidence_items: list[EvidenceItem] | None = None,
    ) -> dict[str, Any]:
        """Run independent QA & anti-FP gates over finalized findings before manifest signing/reporting."""
        deduped = FindingLifecycleEngine.deduplicate_and_assign_ids(findings)
        adjustments: list[dict[str, str]] = []
        unsupported_cves: list[str] = []
        attribution_gaps: list[str] = []
        e1_downgrades = 0
        rf_reclassified = 0

        for f in deduped:
            # 1. Prevent converting E1 passive observation into confirmed security vulnerability
            # (Allow factual E1 Informational observations such as M16-80211K-INFO-EXPOSURE)
            if (
                f.evidence_level == EvidenceLevel.E1
                and f.validation_status in (ValidationStatus.CONFIRMED, ValidationStatus.CONFIRMED_AFFECTED)
                and f.category == FindingCategory.SECURITY_VULNERABILITY
                and f.severity != Severity.INFORMATIONAL
                and not f.corroborated_by_modules[1:]
                and not (f.module_id == "M03" and any(k in f.check_id for k in ("M03-WEP", "M03-OPEN-CORP", "M03-6GHZ")))
            ):
                f.validation_status = ValidationStatus.SUSPECTED
                e1_downgrades += 1
                adjustments.append(
                    {
                        "finding_id": f.finding_id,
                        "rule": "E1_NO_AUTO_CONFIRM",
                        "action": "Downgraded E1 passive observation from Confirmed to Suspected pending corroboration.",
                    }
                )

            # 2. Protocol-only KRACK / unverified firmware CVE enforcement
            if "CVE-2017-13077" in f.cve_ids and (
                not f.vendor_model
                or "unknown" in f.vendor_model.lower()
                or f.patch_status.lower() == "unverified"
            ):
                if f.validation_status != ValidationStatus.UNVERIFIED or f.severity != Severity.INFORMATIONAL:
                    f.validation_status = ValidationStatus.UNVERIFIED
                    f.severity = Severity.INFORMATIONAL
                    f.category = FindingCategory.INFORMATIONAL
                    f.patch_status = f.patch_status or "Unverified"
                    adjustments.append(
                        {
                            "finding_id": f.finding_id,
                            "rule": "KRACK_UNVERIFIED_GUARD",
                            "action": "Marked KRACK advisory without confirmed manufacturer/model/firmware patch level as UNVERIFIED.",
                        }
                    )

            # 3. Ensure non-exploited RF overlap / coverage findings stay Performance/Availability category
            if f.check_id in ("M17-OVERLAPPING-24GHZ", "M17-WEAK-COVERAGE-DEADZONE"):
                if f.category != FindingCategory.PERFORMANCE_AVAILABILITY:
                    f.category = FindingCategory.PERFORMANCE_AVAILABILITY
                    rf_reclassified += 1
                    adjustments.append(
                        {
                            "finding_id": f.finding_id,
                            "rule": "RF_PERFORMANCE_TAXONOMY",
                            "action": "Reclassified RF coexistence/coverage observation out of security vulnerability category.",
                        }
                    )

            # 4. Unsupported CVE attribution check (requires vendor/model + firmware context for firmware CVEs)
            if f.cve_ids and (not f.vendor_model or f.vendor_model == "Unknown") and f.validation_status == ValidationStatus.CONFIRMED_AFFECTED:
                unsupported_cves.append(f.finding_id)
                f.validation_status = ValidationStatus.UNVERIFIED
                adjustments.append(
                    {
                        "finding_id": f.finding_id,
                        "rule": "UNSUPPORTED_CVE_ATTRIBUTION",
                        "action": "Downgraded CVE claim lacking verified vendor/model attribution to UNVERIFIED.",
                    }
                )

            # 5. Asset attribution & 4-ID completeness validation
            if not f.affected_asset or not f.retest_id or not f.detection_event_id:
                attribution_gaps.append(f.finding_id)

            # 6. Prevent E5 multi-source overclaim without non-E1 corroborating tiers
            if f.evidence_level == EvidenceLevel.E5 and (
                len(f.corroborated_by_modules) < 2
                or str(f.test_method).lower() in ("passive_os_scan", "passive_packet_capture")
                and len({s.split("(")[-1].rstrip(")") for s in (f.corroboration_sources or []) if "(" in s} - {"passive_os_scan", "passive_packet_capture"}) == 0
            ):
                f.evidence_level = EvidenceLevel.E1 if str(f.test_method).lower() in ("passive_os_scan", "passive_packet_capture") else EvidenceLevel.E2
                adjustments.append(
                    {
                        "finding_id": f.finding_id,
                        "rule": "E5_INDEPENDENT_TIER_GUARD",
                        "action": f"Reconciled E5 claim lacking independent non-passive corroboration to {f.evidence_level.value}.",
                    }
                )

            # 7. Remediation presence check
            if not f.remediation or not f.remediation.strip():
                attribution_gaps.append(f.finding_id)

        scored, risk_summary = RiskScoringEngine.score_engagement(deduped, evidence_items)
        reviewed_count = sum(1 for f in scored if bool(f.reviewer_override_by))
        remediated_count = sum(1 for f in scored if f.retest_status.value != "Open")

        total = len(scored)
        passed_checks = max(0, total - len(unsupported_cves) - len(attribution_gaps))
        quality_score = round((passed_checks / total) * 100.0, 1) if total else 100.0

        return {
            "findings": scored,
            "risk_summary": risk_summary,
            "total_verified": total,
            "e1_overclaim_downgrades": e1_downgrades,
            "rf_reclassified": rf_reclassified,
            "unsupported_cve_downgrades": unsupported_cves,
            "attribution_gaps": attribution_gaps,
            "reviewer_approved_count": reviewed_count,
            "remediation_tracked_count": remediated_count,
            "quality_score_pct": quality_score,
            "adjustments": adjustments,
        }
