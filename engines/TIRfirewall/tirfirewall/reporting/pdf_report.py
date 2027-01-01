"""Client-ready 20-section ReportLab PDF assessment report (Staarken Infosec branding)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from tirfirewall.core.config import BrandingConfig
from tirfirewall.core.finding import AssetAssessmentResult
from tirfirewall.security.sanitize import escape_pdf_text

_SEV_HEX = {
    "Critical": "#B91C1C",
    "High": "#C2410C",
    "Medium": "#A16207",
    "Low": "#1D4ED8",
    "Informational": "#475569",
}


def export_pdf(
    results: list[AssetAssessmentResult],
    output_path: Path,
    branding: BrandingConfig | None = None,
    engagement_meta: dict[str, Any] | None = None,
    retest_records: list[dict[str, Any]] | None = None,
    failed_assets: list[dict[str, Any]] | None = None,
    intel_info: dict[str, Any] | None = None,
) -> Path:
    """Generate a professional 20-section PDF report strictly escaping all untrusted content."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    brand = branding or BrandingConfig()
    primary = colors.HexColor(brand.primary_color_hex)
    accent = colors.HexColor(brand.accent_color_hex)
    styles = getSampleStyleSheet()

    h_cover = ParagraphStyle("CoverTitle", parent=styles["Title"], fontSize=24, textColor=primary, spaceAfter=10)
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=14, textColor=primary, spaceBefore=12, spaceAfter=6)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11, textColor=accent, spaceBefore=8, spaceAfter=4)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=8.5, leading=11.5)
    mono = ParagraphStyle("Mono", parent=styles["Code"], fontSize=7, leading=9, backColor=colors.HexColor("#F1F5F9"), leftIndent=6, rightIndent=6, spaceBefore=3, spaceAfter=4)

    def _p(text: Any, st: ParagraphStyle = body) -> Paragraph:
        return Paragraph(escape_pdf_text(text), st)

    def _tbl(data: list[list[Any]], widths: list[float] | None = None) -> Table:
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), primary),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return t

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=16 * mm,
        title=f"{brand.product_name} Security Assessment - {brand.client_name}",
        author=brand.provider_name,
    )
    story: list[Any] = []
    meta = engagement_meta or {}
    now_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    # 1. Cover Page
    story.append(Spacer(1, 45 * mm))
    story.append(_p(f"{brand.provider_name.upper()}  |  {brand.ecosystem_name.upper()}", h2))
    story.append(_p(f"{brand.product_name} v{brand.product_version}", h_cover))
    story.append(_p("Multi-Vendor Firewall Security Assessment & Configuration Audit Report", h1))
    story.append(Spacer(1, 12 * mm))
    story.append(_tbl([
        [_p("Field", body), _p("Details", body)],
        [_p("Client Organization"), _p(brand.client_name)],
        [_p("Engagement ID"), _p(meta.get("engagement_id", results[0].engagement_id if results else "N/A"))],
        [_p("Authorization Ref"), _p(meta.get("authorization_ref", "Offline Configuration Upload"))],
        [_p("Lead Analyst"), _p(meta.get("lead_analyst", "Staarken Infosec Security Team"))],
        [_p("Report Generated"), _p(now_str)],
        [_p("Classification"), _p(brand.classification)],
        [_p("Failed / Partial Assets"), _p(len(failed_assets or []))],
        [_p("CVE Intel Data Date"), _p((intel_info or {}).get("data_date", "Offline reference catalog"))],
    ], widths=[55 * mm, 120 * mm]))
    if failed_assets:
        story.append(Spacer(1, 4 * mm))
        story.append(_p("WARNING — Failed/Skipped Assets (S-06 Transparency):", h2))
        for fa_item in failed_assets:
            story.append(_p(f"- {fa_item.get('file')}: {fa_item.get('error')}"))
    if (intel_info or {}).get("stale"):
        story.append(_p("WARNING: Vulnerability intelligence data is older than 30 days. Refresh signed intel bundle before client delivery.", h2))
    story.append(PageBreak())

    # 2. Client & Engagement Details / 3. Scope / 4. Methodology
    story.append(_p("1. Client and Engagement Details", h1))
    story.append(_p(f"This assessment was performed for {brand.client_name} using {brand.product_name} v{brand.product_version} under the {brand.ecosystem_name}."))
    story.append(_p("2. Assessment Scope", h1))
    story.append(_p(f"Total firewall/WAF/cloud-firewall assets evaluated: {len(results)}. Scope targets: {', '.join(meta.get('scope_targets', ['Uploaded offline configurations']))}."))
    story.append(_p("3. Assessment Methodology", h1))
    story.append(_p(
        "Read-only, offline-first, evidence-driven assessment pipeline: (a) Safe ingestion with immediate secret redaction and SHA-256 chain-of-custody hashing; "
        "(b) Vendor-independent normalization; (c) Deep rulebase (RB-001..RB-028), Admin, VPN, Segmentation, Logging/SIEM, HA/Backup, WAF/Cloud, Firmware & CVE engines; "
        "(d) CIS-aligned control evaluation with strict 'NOT ASSESSED' honesty (no false compliance); (e) Separated CVSS vs internal 0-100 risk scoring and deduplicated correlation."
    ))

    # 5. Firewall Inventory
    story.append(_p("4. Firewall Inventory", h1))
    inv_rows: list[list[Any]] = [[_p(h) for h in ("Hostname", "Vendor / Platform", "Firmware", "Profile", "Risk", "CIS %", "Rules")]]
    for r in results:
        inv_rows.append([
            _p(r.hostname), _p(f"{r.vendor} / {r.platform}"), _p(r.firmware_version or "Unknown"),
            _p(r.assessment_profile), _p(f"{r.summary.overall_risk_rating.value} ({r.summary.overall_risk_score})"),
            _p(str(r.summary.cis_compliance_percent) if r.summary.cis_compliance_percent is not None else "N/A"),
            _p(str(r.summary.rules_analyzed)),
        ])
    story.append(_tbl(inv_rows, widths=[30 * mm, 42 * mm, 24 * mm, 24 * mm, 25 * mm, 16 * mm, 14 * mm]))

    # 6. Executive Summary / 7. Overall Risk / 8. Findings by Severity
    tot = sum(r.summary.total_findings for r in results)
    crit = sum(r.summary.critical for r in results)
    high = sum(r.summary.high for r in results)
    med = sum(r.summary.medium for r in results)
    low = sum(r.summary.low for r in results)
    info = sum(r.summary.informational for r in results)
    corr = sum(r.summary.correlated_exposure_count for r in results)

    story.append(_p("5. Executive Summary & Overall Risk Assessment", h1))
    story.append(_p(
        f"Across {len(results)} assessed asset(s), TIRfirewall identified {tot} unique deduplicated finding(s) "
        f"({crit} Critical, {high} High, {med} Medium, {low} Low, {info} Informational) and {corr} correlated attack-exposure chain(s). "
        "Correlated exposure chains do NOT inflate finding totals."
    ))
    story.append(_p("6. Findings by Severity", h1))
    story.append(_tbl([
        [_p("Severity"), _p("Count")],
        [_p("Critical"), _p(crit)],
        [_p("High"), _p(high)],
        [_p("Medium"), _p(med)],
        [_p("Low"), _p(low)],
        [_p("Informational"), _p(info)],
        [_p("Total Unique Findings"), _p(tot)],
    ], widths=[60 * mm, 40 * mm]))

    # 9-20. Detailed per-asset sections
    for r in results:
        story.append(PageBreak())
        story.append(_p(f"7. Detailed Technical Findings — {r.hostname} ({r.vendor} {r.platform})", h1))
        for f in r.findings:
            sev_color = _SEV_HEX.get(f.severity.value, "#334155")
            story.append(Paragraph(
                f"<b>{escape_pdf_text(f.finding_id)} ({escape_pdf_text(f.check_id)}): {escape_pdf_text(f.title)}</b> "
                f"<font color='{sev_color}'>[{escape_pdf_text(f.severity.value)}]</font>",
                h2,
            ))
            cvss_txt = f"{f.cvss_score} ({f.cvss_vector})" if f.cvss_score is not None else f"N/A (Internal Risk: {f.internal_risk.score if f.internal_risk else 'N/A'}/100)"
            ev_ids = ", ".join(e.evidence_id for e in f.evidence_refs) or "None"
            story.append(_tbl([
                [_p("CVSS"), _p(cvss_txt), _p("EPSS"), _p(f.epss_score if f.epss_score is not None else "Unavailable")],
                [_p("CWE"), _p(f.cwe or "N/A"), _p("CVE"), _p(f.cve or "N/A")],
                [_p("CIS Ref"), _p(", ".join(f.cis_references) or "N/A"), _p("CERT-In"), _p(", ".join(f.cert_in_references) or "N/A")],
                [_p("Status"), _p(f.status.value), _p("Evidence ID"), _p(ev_ids)],
            ], widths=[24 * mm, 64 * mm, 24 * mm, 63 * mm]))
            story.append(_p(f"Observation: {f.observation}"))
            if f.technical_evidence:
                story.append(_p(f.technical_evidence[:800], mono))
            story.append(_p(f"Security Impact: {f.security_impact}"))
            story.append(_p(f"Business Impact: {f.business_impact}"))
            story.append(_p(f"Recommendation: {f.recommendation} (Priority: {f.remediation_priority}) | Retest: {f.retest_status.value}"))

        # Domain sections 10-17
        story.append(_p("8. CIS Benchmark Compliance & Coverage Matrix", h1))
        if r.benchmark_coverage:
            bc = r.benchmark_coverage
            story.append(_p(
                f"Applicable: {bc.applicable_controls} | Evaluated: {bc.evaluated_controls} "
                f"({bc.evaluation_coverage_percent}% coverage) | Compliance of evaluated: {bc.compliance_percent_of_evaluated}%"
                + (f" | WARNING: {bc.warning}" if bc.warning else "")
            ))
        if r.controls:
            crows = [[_p(x) for x in ("Control", "Title", "Status", "Severity")]]
            for c in r.controls:
                crows.append([_p(c.control_id), _p(c.title), _p(c.status.value), _p(c.severity.value)])
            story.append(_tbl(crows, widths=[28 * mm, 88 * mm, 35 * mm, 24 * mm]))
        else:
            story.append(_p("No applicable benchmark controls loaded."))

        story.append(_p("8b. Parser Coverage, Readiness, Quality Gate & Recovery Readiness", h1))
        if r.readiness_report:
            rr_info = r.readiness_report
            story.append(_p(
                f"Readiness: {rr_info.readiness_status} ({rr_info.completeness_percent}% complete) | "
                f"Parser confidence: {r.parser_coverage.get('parser_confidence_percent', 'N/A')}% | "
                f"Unresolved refs: {len(rr_info.unresolved_references)}"
            ))
        if r.quality_gate:
            qg = r.quality_gate
            story.append(_p(f"Report Quality Gate: {'PASSED' if qg.passed else 'BLOCKED'} | Blocking: {len(qg.blocking_issues)} | Warnings: {len(qg.warnings)}"))
        if r.recovery_readiness:
            story.append(_p(f"Recovery Readiness: {r.recovery_readiness.readiness_rating} ({r.recovery_readiness.score}/100) — {r.recovery_readiness.verification_disclaimer}"))
        if r.segmentation_score and r.segmentation_score.score is not None:
            story.append(_p(f"Segmentation Effectiveness: {r.segmentation_score.score}/100 (evidence completeness {r.segmentation_score.evidence_completeness_percent}%)"))
        if r.vpn_exposure_matrix:
            vrows_m = [[_p(x) for x in ("Tunnel", "Groups", "Reachable Networks", "MFA", "Risk")]]
            for vm in r.vpn_exposure_matrix:
                vrows_m.append([_p(vm.tunnel_name), _p(", ".join(vm.user_groups)), _p(", ".join(vm.reachable_networks)), _p(str(vm.mfa_enabled)), _p(vm.risk_level.value)])
            story.append(_tbl(vrows_m, widths=[32 * mm, 42 * mm, 58 * mm, 18 * mm, 25 * mm]))

        story.append(_p("9. Rulebase, Attack-Path & Optimization Summary", h1))
        story.append(_p(f"Rules analyzed: {r.summary.rules_analyzed} | NAT rules: {r.summary.nat_rules_analyzed} | Optimization items: {len(r.optimizations)} | Attack paths: {len(r.attack_paths)}."))
        if r.attack_paths:
            prows = [[_p(x) for x in ("Path ID", "Severity", "Hops", "Confidence")]]
            for ap in r.attack_paths[:15]:
                prows.append([_p(ap.path_id), _p(ap.severity.value), _p(" -> ".join(ap.hops)), _p(ap.confidence.value)])
            story.append(_tbl(prows, widths=[20 * mm, 22 * mm, 88 * mm, 45 * mm]))

        story.append(_p("10. Firmware & Vulnerability Assessment", h1))
        if r.firmware_assessment:
            fa = r.firmware_assessment
            story.append(_p(f"Installed: {fa.installed_version or 'Unknown'} (branch: {fa.parsed_branch or 'N/A'}) | Lifecycle: {fa.lifecycle_status} | Recommended: {fa.recommended_release or 'Verify vendor portal'}."))
        if r.vulnerabilities:
            vrows = [[_p(x) for x in ("CVE", "Applicability", "CVSS", "KEV", "Fixed")]]
            for v in r.vulnerabilities:
                vrows.append([_p(v.cve_id), _p(v.applicability.value), _p(v.cvss_score or "N/A"), _p("Yes" if v.cisa_kev else "No"), _p(v.fixed_version or "TBD")])
            story.append(_tbl(vrows, widths=[32 * mm, 45 * mm, 18 * mm, 18 * mm, 62 * mm]))
        else:
            story.append(_p("No CVE matches in local intelligence store for the identified firmware version."))

        story.append(_p("11. Administrative, VPN, Segmentation, Logging & HA/Backup Summary", h1))
        story.append(_p(r.siem_delivery_note))
        for dom_label, prefixes in (
            ("Administrative Security", ("ADM-",)),
            ("VPN Security", ("VPN-",)),
            ("Segmentation", ("SEG-",)),
            ("Logging & Monitoring", ("LOG-",)),
            ("HA & Backup", ("HA-", "BAK-")),
        ):
            cnt = sum(1 for f in r.findings if f.check_id.startswith(prefixes))
            story.append(_p(f"- {dom_label}: {cnt} finding(s) recorded."))

    # 18. Remediation Roadmap
    story.append(PageBreak())
    story.append(_p("12. Remediation Roadmap", h1))
    road_rows = [[_p(x) for x in ("Priority", "Asset", "ID", "Title")]]
    all_f = [f for r in results for f in r.findings]
    all_f.sort(key=lambda f: (-f.severity.rank, f.remediation_priority))
    for f in all_f[:40]:
        road_rows.append([_p(f.remediation_priority), _p(f.asset_hostname), _p(f.finding_id), _p(f.title)])
    story.append(_tbl(road_rows, widths=[32 * mm, 32 * mm, 18 * mm, 93 * mm]))

    # 19. Retest Results
    story.append(_p("13. Retest Results", h1))
    if retest_records:
        rt_rows = [[_p(x) for x in ("Retest ID", "Asset", "Resolved", "Partial", "Still Open", "New")]]
        for rr in retest_records:
            rt_rows.append([
                _p(rr["retest_id"]), _p(rr.get("asset_id", "")),
                _p(rr["resolved_count"]), _p(rr["partially_resolved_count"]),
                _p(rr["still_open_count"]), _p(rr["new_findings_count"]),
            ])
        story.append(_tbl(rt_rows, widths=[30 * mm, 45 * mm, 24 * mm, 24 * mm, 26 * mm, 26 * mm]))
    else:
        story.append(_p("No retest comparison recorded yet for this engagement."))

    # 20. Appendices & Evidence References
    story.append(_p("14. Appendices & Evidence Chain-of-Custody", h1))
    ev_rows = [[_p(x) for x in ("Asset", "Raw Config SHA-256", "Secrets Redacted", "Completeness %")]]
    for r in results:
        ev_rows.append([_p(r.hostname), _p(r.raw_sha256[:32] + "..."), _p(r.summary.secrets_redacted), _p(r.completeness_score)])
    story.append(_tbl(ev_rows, widths=[38 * mm, 76 * mm, 32 * mm, 29 * mm]))

    doc.build(story)
    return output_path
