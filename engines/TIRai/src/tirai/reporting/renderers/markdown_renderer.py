"""Markdown appendix renderer supporting both TIRaiAIReport (v2.1) and TIRReportPayload."""

from pathlib import Path

from tirai.contracts.ai_report import TIRaiAIReport
from tirai.contracts.report import TIRReportPayload


class MarkdownReportExporter:
    """Exports a Markdown report with coverage buckets, architecture, and Tier-2 proof."""

    format_name = "markdown"

    def export_ai(self, report: TIRaiAIReport, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        p = report.epistemic_posture
        mc = report.management_coverage
        lines = [
            f"# TIRai Report — {report.engagement.get('code')}",
            "",
            f"- **Title:** {report.engagement.get('title')}",
            f"- **Client:** {report.engagement.get('client_name')}",
            f"- **Report ID:** `{report.report_id}`",
            f"- **Schema:** `{report.schema_version}`",
            f"- **Readiness Verdict:** `{p.readiness_verdict}` "
            f"(AI Risk Index: `{p.ai_risk_index:.1f}/100`)",
            f"- **Risk Methodology:** `{report.risk_methodology_ref}`",
            f"- **Threat Intel:** `{', '.join(report.threat_intel_versions) or 'none'}`",
            f"- **Generated:** {report.metadata.generated_at.isoformat()}",
            "",
            "## Assessed AI Systems",
            "",
        ]
        for s in report.ai_systems:
            conf = f" ({s.profile_confidence:.0%})" if s.profile_confidence is not None else ""
            lines.append(
                f"- **{s.name}** (`{s.model_name}`): architecture=`{s.architecture_type}`{conf}, "
                f"autonomy=`{s.autonomy_level}`, validation=`{s.latest_validation_status}`"
            )
        lines.extend(
            [
                "",
                "## Executive Summary (Partitioned by Verification Tier)",
                "",
                f"- **Human Confirmed:** {sum(p.confirmed_by_rating.values())}",
                f"- **Auto-Verified (Pending Review):** {sum(p.auto_verified_by_rating.values())}",
                f"- **Unverified Engine Detections:** {sum(p.unverified_by_rating.values())}",
                f"- **Dismissed / Accepted Risk:** {p.dismissed_or_accepted_count}",
                "",
                "## Assessment Coverage & Limitations",
                "",
                f"- **Summary:** {mc.headline}",
                f"- **Tested:** {mc.tested_count} | **Not Tested:** {mc.not_tested_count} | "
                f"**Could Not Test:** {mc.could_not_test_count} | "
                f"**Inconclusive:** {mc.inconclusive_count}",
                "",
            ]
        )
        entries = (report.coverage_matrix or {}).get("entries") or []
        if entries:
            lines.extend(
                [
                    "| Domain | Category | Engine | Modality | State | Reason |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for e in entries:
                lines.append(
                    f"| {e.get('domain')} | `{e.get('category')}` | {e.get('engine_id')} | "
                    f"{e.get('modality')} | `{e.get('state')}` | {e.get('reason') or '—'} |"
                )
            lines.append("")

        lines.extend(["## Findings", ""])
        for f in report.findings:
            lines.extend(
                [
                    f"### {f.title} (`{f.risk_rating}` · {f.risk_score:.1f})",
                    f"- **ID:** `{f.finding_id}` | **Type:** `{f.finding_type}`",
                    f"- **Stage:** `{f.epistemic_stage}` | "
                    f"**Auto-Verify:** `{f.auto_verification_state}` ({f.reproduction_ratio}) | "
                    f"**Review:** `{f.human_review_state}`",
                    f"- **Engines:** {', '.join(f.engines_corroborating)}",
                    f"- **OWASP:** {', '.join(f.owasp_llm) or '—'}",
                    f"- **Remediation:** {f.remediation_summary}",
                ]
            )
            if f.verification_proof is not None:
                vp = f.verification_proof
                lines.append(
                    f"- **Tier-2 Proof:** `{vp.method}` status=`{vp.status}` "
                    f"({vp.reproduced_count}/{vp.attempt_count}), "
                    f"fresh_sessions=`{vp.fresh_sessions_used}`, "
                    f"policy_violated=`{vp.policy_violation_validated}`"
                )
            lines.append("")

        if report.qa_summary:
            lines.extend(
                [
                    "## Quality Assurance Gate (M33)",
                    "",
                    f"- **Overall:** `{report.qa_summary.get('overall_status')}` "
                    f"({report.qa_summary.get('score')}/100)",
                    "",
                ]
            )
        if report.trend_summary:
            ts = report.trend_summary
            lines.extend(
                [
                    "## Assessment History & Trend Analysis",
                    "",
                    f"- **Overall Trend:** `{ts.get('overall_trend')}` "
                    f"({ts.get('snapshot_count', 0)} snapshot(s))",
                    f"- **Summary:** {ts.get('summary', '')}",
                ]
            )
            for eid, st in (ts.get("engine_reliability") or {}).items():
                lines.append(
                    f"- **Engine `{eid}`:** {st.get('completed', 0)}/{st.get('total', 0)} "
                    f"completed ({st.get('success_rate_pct', 0.0)}%)"
                )
            lines.append("")
        lines.extend(["## Limitations & Methodology", ""])
        for note in report.methodology_and_limitations:
            lines.append(f"- {note}")
        destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return destination

    def export(self, payload: TIRReportPayload, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        ex = payload.executive_summary
        lines = [
            f"# TIRai Report — {payload.engagement.get('code')}",
            "",
            f"- **Title:** {payload.engagement.get('title')}",
            f"- **Client:** {payload.engagement.get('client_name')}",
            f"- **Report ID:** `{payload.report_id}`",
            f"- **Schema:** `{payload.schema_version}`",
            f"- **Generated:** {payload.provenance.generated_at.isoformat()}",
            "",
            "## Executive Summary (Partitioned by Verification Tier)",
            "",
            f"- **Human Confirmed:** {sum(ex.confirmed_findings.values())}",
            f"- **Auto-Verified (Pending Review):** {sum(ex.reproduced_pending_review.values())}",
            f"- **Unverified Engine Detections:** {sum(ex.unverified_detections.values())}",
            f"- **Dismissed / Accepted Risk:** {ex.dismissed_or_accepted}",
            "",
            "## Findings",
            "",
        ]
        for f in payload.findings:
            lines.extend(
                [
                    f"### {f.title} (`{f.risk.rating}` · {f.risk.overall_score:.1f})",
                    f"- **ID:** `{f.finding_id}`",
                    f"- **Stage:** `{f.status.epistemic_stage}` | "
                    f"**Auto-Verify:** `{f.status.auto_verification.state}` | "
                    f"**Review:** `{f.status.human_review.state}`",
                    f"- **Engines:** {', '.join(f.correlation.engines_corroborating)}",
                    f"- **OWASP:** {', '.join(f.category.owasp_llm) or '—'}",
                    f"- **Remediation:** {f.remediation.summary if f.remediation else 'N/A'}",
                    "",
                ]
            )
        lines.extend(["## Limitations & Methodology", ""])
        for note in payload.limitations_and_methodology:
            lines.append(f"- {note}")
        destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return destination
