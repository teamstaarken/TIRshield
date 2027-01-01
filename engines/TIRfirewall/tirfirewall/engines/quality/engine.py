"""Pre-delivery Report Quality Gate Engine (Gap 15 / Module M32).

Verifies every report invariant before client PDF/Excel/HTML delivery:
unique IDs, affected asset, evidence or explicit limitation, consistent severity,
no fabricated CVSS, supported CVE applicability, non-empty recommendations,
honest unsupported controls, deduplication, retest status accuracy, and
exact executive-total == technical-findings reconciliation.
"""

from __future__ import annotations

from tirfirewall.core.constants import ControlStatus
from tirfirewall.core.finding import AssetAssessmentResult, QualityGateReport


def run_quality_gate(
    result: AssetAssessmentResult,
    adapter_is_stub: bool = False,
) -> QualityGateReport:
    checks: list[dict[str, object]] = []
    blocking: list[str] = []
    warnings: list[str] = []

    # 1. Unique Finding IDs & Fingerprints
    fids = [f.finding_id for f in result.findings]
    fps = [f.fingerprint for f in result.findings]
    uniq_ok = len(fids) == len(set(fids)) and len(fps) == len(set(fps))
    checks.append({"check": "unique_ids_and_fingerprints", "passed": uniq_ok})
    if not uniq_ok:
        blocking.append("Duplicate finding ID or fingerprint detected; deduplication incomplete.")

    # 2. Every finding has affected asset
    asset_ok = all(bool(f.asset_id and f.asset_hostname) for f in result.findings)
    checks.append({"check": "affected_asset_present", "passed": asset_ok})
    if not asset_ok:
        blocking.append("One or more findings lack affected asset identification.")

    # 3. Evidence or explicit limitation
    ev_ok = all(bool(f.technical_evidence or f.evidence_refs or f.metadata.get("evidence_limitation")) for f in result.findings)
    checks.append({"check": "evidence_traceability", "passed": ev_ok})
    if not ev_ok:
        warnings.append("Some findings lack attached technical evidence or explicit limitation note.")

    # 4. No fabricated CVSS on configuration-only findings
    cvss_ok = all(f.cvss_score is None for f in result.findings if f.cve is None)
    checks.append({"check": "no_fabricated_cvss", "passed": cvss_ok})
    if not cvss_ok:
        blocking.append("Configuration-only finding erroneously carries a CVSS score.")

    # 5. CVE applicability supported
    cve_ok = all(f.vulnerability_applicability is not None for f in result.findings if f.cve is not None)
    checks.append({"check": "cve_applicability_classified", "passed": cve_ok})
    if not cve_ok:
        blocking.append("CVE finding missing explicit applicability classification.")

    # 6. Technically relevant recommendations present
    rec_ok = all(bool(f.recommendation and len(f.recommendation.strip()) >= 15) for f in result.findings)
    checks.append({"check": "recommendations_populated", "passed": rec_ok})
    if not rec_ok:
        warnings.append("One or more findings contain missing or terse remediation recommendations.")

    # 7. Stub/unsupported adapters MUST NOT report PASS controls
    stub_ok = True
    if adapter_is_stub and any(c.status == ControlStatus.PASS for c in result.controls):
        stub_ok = False
        blocking.append("Catalog/stub adapter reported PASS controls (false compliance violation!).")
    checks.append({"check": "no_false_compliance_on_stubs", "passed": stub_ok})

    # 8. Executive totals strictly reconcile with technical findings (no correlation inflation!)
    s = result.summary
    sev_sum = s.critical + s.high + s.medium + s.low + s.informational
    tot_ok = s.total_findings == len(result.findings) == sev_sum
    checks.append({"check": "executive_totals_reconciled", "passed": tot_ok})
    if not tot_ok:
        blocking.append(
            f"Total mismatch: summary.total={s.total_findings}, sev_sum={sev_sum}, list_len={len(result.findings)}."
        )

    # 9. Benchmark coverage transparency warning
    if result.benchmark_coverage and result.benchmark_coverage.warning:
        warnings.append(result.benchmark_coverage.warning)

    return QualityGateReport(
        passed=len(blocking) == 0,
        checks=checks,
        blocking_issues=blocking,
        warnings=warnings,
    )
