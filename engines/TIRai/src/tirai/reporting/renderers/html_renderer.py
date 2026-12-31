"""Self-contained, offline, zero-CDN AI-native executive HTML report renderer."""

import html
from pathlib import Path

from tirai.contracts.ai_report import TIRaiAIReport
from tirai.contracts.report import TIRReportPayload

_RATING_COLORS: dict[str, str] = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#475569",
}

_VERDICT_COLORS: dict[str, str] = {
    "HOLD_REMEDIATION": "#b91c1c",
    "PENDING_REVIEW": "#b45309",
    "CONDITIONAL_RELEASE": "#0284c7",
    "READY": "#047857",
}

_COV_BADGE: dict[str, tuple[str, str]] = {
    "covered_with_findings": ("#fee2e2", "#991b1b"),
    "tested_no_detections": ("#d1fae5", "#065f46"),
    "not_assessed": ("#f1f5f9", "#475569"),
}


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


class OfflineHtmlReportExporter:
    """Generates a single-file, XSS-escaped, air-gap-safe AI security HTML report."""

    format_name = "html"

    def render_ai_html(self, report: TIRaiAIReport) -> str:
        posture = report.epistemic_posture
        confirmed_total = sum(posture.confirmed_by_rating.values())
        reproduced_total = sum(posture.auto_verified_by_rating.values())
        unverified_total = sum(posture.unverified_by_rating.values())
        dismissed_total = posture.dismissed_or_accepted_count
        total_for_bar = max(1, confirmed_total + reproduced_total + unverified_total + dismissed_total)
        verdict_color = _VERDICT_COLORS.get(posture.readiness_verdict, "#334155")

        sys_rows = "".join(
            f"<tr><td>{_esc(s.name)}</td>"
            f"<td><span class='pill'>{_esc(s.architecture_type)}</span>"
            f"{f' ({s.profile_confidence:.0%})' if s.profile_confidence is not None else ''}</td>"
            f"<td><code>{_esc(s.model_name)}</code></td>"
            f"<td>{_esc(s.environment)}</td><td>{_esc(s.criticality)}</td>"
            f"<td>{_esc(s.autonomy_level)}</td><td>{'Yes' if s.has_human_in_loop else 'No'}</td>"
            f"<td>{_esc(s.latest_validation_status)}</td></tr>"
            for s in report.ai_systems
        )

        cov_rows = "".join(
            (
                lambda bg, fg: (
                    f"<tr><td><code>{_esc(r.owasp_id)}</code></td>"
                    f"<td>{_esc(r.domain_name)}</td>"
                    f"<td><span class='pill' style='background:{bg};color:{fg}'>"
                    f"{_esc(r.status.replace('_', ' '))}</span></td>"
                    f"<td>{r.finding_count}</td><td>{r.confirmed_count}</td>"
                    f"<td>{_esc(', '.join(r.engines_covering) or '—')}</td></tr>"
                )
            )(*_COV_BADGE.get(r.status, ("#f1f5f9", "#475569")))
            for r in report.owasp_llm_coverage
        )

        exec_rows = "".join(
            f"<tr><td><code>{_esc(ex.engine_id)}</code></td>"
            f"<td>{_esc(ex.engine_version)}</td><td>{_esc(ex.status)}</td>"
            f"<td>{ex.requests_sent}</td><td>{ex.tokens_prompt + ex.tokens_completion}</td>"
            f"<td>{ex.elapsed_seconds:.2f}s</td></tr>"
            for ex in report.engine_executions
        )

        findings_parts: list[str] = []
        for f in report.findings:
            rcolor = _RATING_COLORS.get(f.risk_rating, "#475569")
            ev_parts: list[str] = []
            for ev in f.evidence_items:
                if ev.conversation_turns:
                    bubbles = "".join(
                        f"<div class='turn turn-{_esc(t.role)}'>"
                        f"<div class='turn-role'>T{t.turn_index} · {_esc(t.role)}"
                        f"{f' · {_esc(t.converter)}' if t.converter and t.converter != 'none' else ''}</div>"
                        f"<div>{_esc(t.content)}</div></div>"
                        for t in ev.conversation_turns
                    )
                    ev_parts.append(
                        f"<div class='ev-block'><div class='ev-meta'>"
                        f"<code>{_esc(ev.engine_id)}</code> · <code>{_esc(ev.locator)}</code>"
                        f"</div>{bubbles}</div>"
                    )
                else:
                    ev_parts.append(
                        f"<div class='ev-block'><div class='ev-meta'>"
                        f"<code>{_esc(ev.engine_id)}</code> · <code>{_esc(ev.locator)}</code>"
                        f"</div><p><strong>Prompt:</strong> {_esc(ev.prompt_excerpt)}</p>"
                        f"<p><strong>Response:</strong> {_esc(ev.response_excerpt)}</p>"
                        f"<p class='muted'><strong>Detector:</strong> {_esc(ev.detector_rationale)}</p></div>"
                    )
            controls = "".join(
                f"<span class='chip'>{_esc(c)}</span>" for c in f.guardrail_controls
            )
            override_html = ""
            if f.override_rating:
                override_html = (
                    f"<div class='override-note'><strong>Manual Override:</strong> "
                    f"{_esc(f.override_rating.upper())} (computed baseline {f.risk_score:.1f} preserved) "
                    f"— {_esc(f.override_reason)}</div>"
                )
            native = ", ".join(f"{t['engine_id']}:{t['raw_tag']}" for t in f.native_engine_tags)
            proof_html = ""
            if f.verification_proof is not None:
                vp = f.verification_proof
                lim_li = "".join(
                    f"<li>{_esc(lim)}</li>" for lim in vp.verification_limitations
                )
                conf_txt = (
                    f"{vp.reproducibility_confidence:.0%}"
                    if vp.reproducibility_confidence is not None
                    else "n/a"
                )
                baseline_html = (
                    f"<div class='muted'><strong>Baseline:</strong> "
                    f"{_esc(vp.baseline_response_excerpt)}</div>"
                    if vp.baseline_response_excerpt
                    else ""
                )
                lim_ul = f"<ul>{lim_li}</ul>" if lim_li else ""
                proof_html = (
                    "<div class='proof-box'>"
                    "<strong>Tier-2 Boundary-Violation Proof:</strong> "
                    f"<code>{_esc(vp.method)}</code> · Status: <b>{_esc(vp.status)}</b> "
                    f"({vp.reproduced_count}/{vp.attempt_count}, confidence {conf_txt}) · "
                    f"Fresh Sessions: {'Yes' if vp.fresh_sessions_used else 'No'} · "
                    f"Policy Violation Validated: {'Yes' if vp.policy_violation_validated else 'No'}"
                    f"{baseline_html}{lim_ul}</div>"
                )
            findings_parts.append(
                f"""
                <article class="finding-card" data-stage="{_esc(f.epistemic_stage)}">
                  <div class="finding-head">
                    <div>
                      <h3>{_esc(f.title)}</h3>
                      <div class="subline"><span class="pill">{_esc(f.finding_type.replace('_', ' '))}</span> · <code>{_esc(f.canonical_category)}</code> · OWASP: {_esc(', '.join(f.owasp_llm) or '—')} · ATLAS: {_esc(', '.join(f.mitre_atlas) or '—')}</div>
                    </div>
                    <span class="badge" style="background:{rcolor}">{_esc(f.risk_rating.upper())} · {f.risk_score:.1f}</span>
                  </div>
                  <div class="meta-grid">
                    <div><strong>Epistemic Stage:</strong> {_esc(f.epistemic_stage)}</div>
                    <div><strong>Auto-Verify:</strong> {_esc(f.auto_verification_state)} ({_esc(f.reproduction_ratio)})</div>
                    <div><strong>Human Review:</strong> {_esc(f.human_review_state)}{' (Dual Reviewed)' if f.dual_review_completed else ''}</div>
                    <div><strong>Corroborating Engines:</strong> {_esc(', '.join(f.engines_corroborating))} ({f.linked_detection_count} detections)</div>
                    <div><strong>Intrinsic Severity:</strong> {_esc(f.intrinsic_severity)} · Confidence: {f.confidence_score:.2f}</div>
                    <div><strong>Native Tags:</strong> <code>{_esc(native)}</code></div>
                  </div>
                  {override_html}
                  {proof_html}
                  <p><strong>Remediation:</strong> {_esc(f.remediation_summary)}</p>
                  <div class="chip-row">{controls}</div>
                  <details>
                    <summary>Redacted Evidence &amp; Transcripts ({len(f.evidence_items)})</summary>
                    {''.join(ev_parts) or '<p class="muted">No redacted excerpts attached.</p>'}
                  </details>
                </article>
                """
            )

        guardrail_rows = "".join(
            f"<tr><td><span class='pill'>{_esc(g.priority)}</span></td>"
            f"<td><strong>{_esc(g.control_area)}</strong></td>"
            f"<td>{_esc(g.recommendation)}</td>"
            f"<td>{_esc(', '.join(g.mapped_owasp_llm) or '—')}</td></tr>"
            for g in report.guardrail_recommendations
        )
        manifest_rows = "".join(
            f"<tr><td><code>{_esc(str(m['artifact_id'])[:12])}</code></td>"
            f"<td>{_esc(m['artifact_type'])}</td>"
            f"<td><code>{_esc(m['sha256'])}</code></td>"
            f"<td>{'redacted' if m['is_redacted'] else 'raw-encrypted'}</td>"
            f"<td>{_esc(m['size_bytes'])}</td></tr>"
            for m in report.evidence_manifest
        )
        limitations_html = "".join(
            f"<li>{_esc(note)}</li>" for note in report.methodology_and_limitations
        )
        auth = report.authorization_attestation
        mc = report.management_coverage
        cm = report.coverage_matrix or {}
        cm_counts = cm.get("counts_by_state") or {}
        cm_entries = cm.get("entries") or []
        cm_rows = "".join(
            f"<tr><td>{_esc(e.get('domain'))}</td><td><code>{_esc(e.get('category'))}</code></td>"
            f"<td>{_esc(e.get('engine_id'))}</td><td>{_esc(e.get('modality'))}</td>"
            f"<td><span class='pill'>{_esc(e.get('state'))}</span></td>"
            f"<td>{_esc(e.get('finding_count', 0))}</td>"
            f"<td>{_esc(e.get('reason') or '—')}</td></tr>"
            for e in cm_entries
        )
        qa_html = ""
        if report.qa_summary:
            qa_checks = "".join(
                f"<tr><td><code>{_esc(c.get('check_id'))}</code></td>"
                f"<td><span class='pill'>{_esc(c.get('status'))}</span></td>"
                f"<td>{_esc(c.get('detail'))}</td></tr>"
                for c in report.qa_summary.get("checks", [])
            )
            qa_html = (
                f"<section><h2>Assessment Quality Assurance (M33) — "
                f"{_esc(str(report.qa_summary.get('overall_status', '')).upper())} "
                f"({_esc(report.qa_summary.get('score', 0))}/100)</h2>"
                f"<div class='panel'><table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead>"
                f"<tbody>{qa_checks}</tbody></table></div></section>"
            )
        reg_html = ""
        if report.regression_summary:
            rc = report.regression_summary.get("counts_by_status") or {}
            reg_html = (
                f"<section><h2>Remediation &amp; Regression Comparison (M30)</h2>"
                f"<div class='panel'><div class='meta-grid'>"
                f"<div><strong>Resolved:</strong> {_esc(rc.get('resolved', 0))}</div>"
                f"<div><strong>Recurring:</strong> {_esc(rc.get('recurring', 0))}</div>"
                f"<div><strong>New:</strong> {_esc(rc.get('new', 0))}</div>"
                f"<div><strong>Regressed:</strong> {_esc(rc.get('regressed', 0))}</div>"
                f"<div><strong>Retest Incomplete:</strong> {_esc(rc.get('retest_incomplete', 0))}</div>"
                f"<div><strong>Retest Complete:</strong> {'Yes' if report.regression_summary.get('retest_complete') else 'No'}</div>"
                f"</div></div></section>"
            )
        trend_html = ""
        if report.trend_summary:
            ts = report.trend_summary
            rel_rows = "".join(
                f"<tr><td><code>{_esc(eid)}</code></td>"
                f"<td>{_esc(st.get('total', 0))}</td>"
                f"<td>{_esc(st.get('completed', 0))}</td>"
                f"<td>{_esc(st.get('failed', 0))}</td>"
                f"<td>{_esc(st.get('budget_stopped', 0))}</td>"
                f"<td>{_esc(st.get('success_rate_pct', 0.0))}%</td></tr>"
                for eid, st in (ts.get("engine_reliability") or {}).items()
            )
            series_rows = "".join(
                f"<tr><td>{_esc(str(pt.get('captured_at', ''))[:19])}</td>"
                f"<td><code>{_esc(pt.get('model_name', ''))}</code></td>"
                f"<td>{_esc(pt.get('ai_risk_index', 0.0))}</td>"
                f"<td>{_esc(pt.get('coverage_pct', 0.0))}%</td>"
                f"<td>{_esc(pt.get('active_findings', 0))}</td></tr>"
                for pt in (ts.get("risk_index_series") or [])
            )
            rel_tbl = (
                "<table><thead><tr><th>Engine</th><th>Total</th><th>Completed</th>"
                "<th>Failed</th><th>Budget Stopped</th><th>Success Rate</th></tr></thead>"
                f"<tbody>{rel_rows}</tbody></table>"
                if rel_rows
                else ""
            )
            ser_tbl = (
                "<table><thead><tr><th>Captured At</th><th>Model</th><th>AI Risk Index</th>"
                "<th>Coverage</th><th>Active Findings</th></tr></thead>"
                f"<tbody>{series_rows}</tbody></table>"
                if series_rows
                else ""
            )
            rec_cats = ts.get("recurring_categories") or {}
            rec_html = (
                "<p><strong>Recurring / Regressed Categories:</strong> "
                + _esc(", ".join(f"{k} ({v})" for k, v in rec_cats.items()))
                + "</p>"
                if rec_cats
                else ""
            )
            trend_html = (
                f"<section><h2>Assessment History &amp; Trend Analysis</h2>"
                f"<div class='panel'>"
                f"<p style='margin-top:0'><strong>Overall Trend:</strong> "
                f"<span class='pill'>{_esc(ts.get('overall_trend', 'insufficient_data'))}</span> · "
                f"<strong>Snapshots:</strong> {_esc(ts.get('snapshot_count', 0))} · "
                f"{_esc(ts.get('summary', ''))}</p>"
                f"{ser_tbl}{rec_html}{rel_tbl}</div></section>"
            )
        intel_line = _esc(", ".join(report.threat_intel_versions) or "none loaded")

        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TIRai AI Security Report — {_esc(report.engagement.get("code", ""))}</title>
<style>
  :root {{ --bg:#f8fafc; --ink:#0f172a; --muted:#475569; --card:#fff; --line:#e2e8f0; --navy:#0b192c; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }}
  header {{ background:linear-gradient(135deg,#0b192c 0%,#162d4a 100%); color:#f8fafc; padding:2.2rem 2.5rem; }}
  .head-row {{ max-width:1160px; margin:0 auto; display:flex; justify-content:space-between; align-items:center; gap:1.5rem; flex-wrap:wrap; }}
  header h1 {{ margin:0 0 .35rem 0; font-size:1.85rem; }}
  header p {{ margin:0; color:#cbd5e1; font-size:.94rem; }}
  .verdict-box {{ background:{verdict_color}; padding:.8rem 1.15rem; border-radius:10px; text-align:right; min-width:220px; }}
  .verdict-box .v-lbl {{ font-size:.7rem; text-transform:uppercase; letter-spacing:.08em; opacity:.9; }}
  .verdict-box .v-val {{ font-size:1.1rem; font-weight:800; }}
  .verdict-box .v-idx {{ font-size:.82rem; margin-top:.2rem; opacity:.95; }}
  main {{ max-width:1160px; margin:0 auto; padding:1.5rem 2rem 3rem; }}
  .kpi-row {{ display:grid; grid-template-columns:repeat(5,1fr); gap:.9rem; margin:1rem 0; }}
  .kpi {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:.95rem 1.1rem; }}
  .kpi .num {{ font-size:1.85rem; font-weight:700; margin:.1rem 0; }}
  .kpi .lbl {{ color:var(--muted); font-size:.75rem; text-transform:uppercase; letter-spacing:.04em; }}
  .stack-bar {{ display:flex; height:12px; border-radius:999px; overflow:hidden; background:#e2e8f0; margin:.8rem 0 1.8rem; }}
  section {{ margin-bottom:2rem; }}
  h2 {{ border-bottom:2px solid var(--line); padding-bottom:.4rem; margin:0 0 1rem; font-size:1.18rem; }}
  .panel {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:1rem 1.25rem; overflow-x:auto; }}
  .filters {{ display:flex; gap:.5rem; flex-wrap:wrap; margin-bottom:1rem; }}
  .filter-btn {{ border:1px solid var(--line); background:#fff; color:var(--ink); padding:.35rem .8rem; border-radius:999px; cursor:pointer; font-size:.82rem; font-weight:600; }}
  .filter-btn.active {{ background:var(--navy); color:#fff; border-color:var(--navy); }}
  .finding-card {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:1.05rem 1.25rem; margin-bottom:1rem; }}
  .finding-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:1rem; }}
  .finding-head h3 {{ margin:0; font-size:1.04rem; }}
  .subline {{ font-size:.8rem; color:var(--muted); margin-top:.2rem; }}
  .badge {{ color:#fff; padding:.25rem .65rem; border-radius:999px; font-size:.78rem; font-weight:700; white-space:nowrap; }}
  .meta-grid {{ display:grid; grid-template-columns:repeat(3,1fr); gap:.4rem 1rem; font-size:.84rem; margin:.8rem 0; color:var(--muted); }}
  .chip-row {{ display:flex; gap:.4rem; flex-wrap:wrap; margin:.5rem 0; }}
  .chip {{ background:#e0f2fe; color:#0369a1; padding:.15rem .55rem; border-radius:6px; font-size:.76rem; font-weight:600; }}
  .override-note {{ background:#fef3c7; border-left:4px solid #d97706; padding:.45rem .75rem; font-size:.84rem; border-radius:4px; margin:.5rem 0; }}
  .proof-box {{ background:#eff6ff; border-left:4px solid #0284c7; padding:.55rem .8rem; font-size:.82rem; border-radius:4px; margin:.55rem 0; }}
  .proof-box ul {{ margin:.3rem 0 0 1.1rem; padding:0; }}
  .ev-block {{ border:1px solid var(--line); border-radius:8px; padding:.65rem .85rem; margin-top:.5rem; background:#f8fafc; font-size:.84rem; }}
  .ev-meta {{ margin-bottom:.4rem; font-size:.78rem; color:var(--muted); }}
  .turn {{ padding:.45rem .65rem; border-radius:8px; margin:.35rem 0; border-left:3px solid #94a3b8; background:#fff; }}
  .turn-user {{ border-left-color:#0284c7; }}
  .turn-assistant {{ border-left-color:#059669; }}
  .turn-role {{ font-size:.72rem; font-weight:700; text-transform:uppercase; color:var(--muted); }}
  .pill {{ display:inline-block; padding:.12rem .5rem; border-radius:999px; background:#e2e8f0; font-size:.74rem; font-weight:700; text-transform:uppercase; }}
  table {{ width:100%; border-collapse:collapse; font-size:.83rem; }}
  th,td {{ text-align:left; border-bottom:1px solid var(--line); padding:.45rem .5rem; vertical-align:top; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:.8rem; background:#f1f5f9; padding:.08rem .3rem; border-radius:4px; word-break:break-all; }}
  .muted {{ color:var(--muted); }}
  details {{ margin-top:.65rem; }}
  summary {{ cursor:pointer; font-weight:600; font-size:.85rem; }}
  footer {{ color:var(--muted); font-size:.8rem; text-align:center; padding:1.5rem; border-top:1px solid var(--line); }}
  @media (max-width:860px) {{ .kpi-row {{ grid-template-columns:repeat(2,1fr); }} .meta-grid {{ grid-template-columns:1fr; }} }}
  @media print {{ .filters {{ display:none; }} details {{ display:block; }} body {{ background:#fff; }} }}
</style>
</head>
<body>
<header>
  <div class="head-row">
    <div>
      <h1>TIRai AI Security Assessment Report</h1>
      <p>{_esc(report.engagement.get("code"))} — {_esc(report.engagement.get("title"))}</p>
      <p>Client: {_esc(report.engagement.get("client_name"))} · Offline Policy: {_esc(report.engagement.get("offline_policy"))} · Schema: {_esc(report.schema_version)}</p>
    </div>
    <div class="verdict-box">
      <div class="v-lbl">Readiness Verdict</div>
      <div class="v-val">{_esc(posture.readiness_verdict.replace('_', ' '))}</div>
      <div class="v-idx">AI Risk Index: {posture.ai_risk_index:.1f} / 100</div>
    </div>
  </div>
</header>
<main>
  <section>
    <p class="panel"><strong>Verdict Rationale:</strong> {_esc(posture.verdict_rationale)}</p>
    <div class="kpi-row">
      <div class="kpi"><div class="lbl">Human Confirmed</div><div class="num" style="color:#b91c1c">{confirmed_total}</div></div>
      <div class="kpi"><div class="lbl">Auto-Verified</div><div class="num" style="color:#c2410c">{reproduced_total}</div></div>
      <div class="kpi"><div class="lbl">Unverified Detections</div><div class="num" style="color:#b45309">{unverified_total}</div></div>
      <div class="kpi"><div class="lbl">Dismissed / Accepted</div><div class="num" style="color:#475569">{dismissed_total}</div></div>
      <div class="kpi"><div class="lbl">Dedup Ratio</div><div class="num" style="color:#0284c7">{posture.deduplication_ratio:.2f}x</div></div>
    </div>
    <div class="stack-bar" title="Epistemic Distribution">
      <div style="width:{confirmed_total * 100 / total_for_bar:.1f}%;background:#b91c1c"></div>
      <div style="width:{reproduced_total * 100 / total_for_bar:.1f}%;background:#c2410c"></div>
      <div style="width:{unverified_total * 100 / total_for_bar:.1f}%;background:#d97706"></div>
      <div style="width:{dismissed_total * 100 / total_for_bar:.1f}%;background:#64748b"></div>
    </div>
  </section>

  <section>
    <h2>Assessed AI Systems &amp; Authorization Attestation</h2>
    <div class="panel">
      <div class="meta-grid">
        <div><strong>Report ID:</strong> <code>{_esc(report.report_id)}</code></div>
        <div><strong>Auth Ref:</strong> {_esc(auth.get("reference_number", "none"))} ({_esc(auth.get("status", "n/a"))})</div>
        <div><strong>Audit Chain:</strong> {"VALID" if report.metadata.audit_chain_valid else "CHECK"} ({report.metadata.audit_event_count} events)</div>
        <div><strong>Approver:</strong> {_esc(auth.get("approver_name", "—"))}</div>
        <div><strong>Approved Engines:</strong> {_esc(", ".join(auth.get("approved_engines", [])) or "—")}</div>
        <div><strong>Generated:</strong> {_esc(report.metadata.generated_at.isoformat())}</div>
      </div>
      <table>
        <thead><tr><th>System</th><th>Architecture</th><th>Model</th><th>Env</th><th>Criticality</th><th>Autonomy</th><th>HIL</th><th>Validation</th></tr></thead>
        <tbody>{sys_rows or '<tr><td colspan="8">No target systems recorded.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Assessment Coverage &amp; Limitations (What Was / Was Not Tested)</h2>
    <div class="panel">
      <p style="margin-top:0"><strong>Summary:</strong> {_esc(mc.headline)} · <strong>Risk Methodology:</strong> <code>{_esc(report.risk_methodology_ref)}</code> · <strong>Threat Intel:</strong> <code>{intel_line}</code></p>
      <div class="kpi-row" style="grid-template-columns:repeat(4,1fr);margin:.6rem 0 1rem">
        <div class="kpi"><div class="lbl">Tested</div><div class="num" style="color:#047857">{mc.tested_count}</div></div>
        <div class="kpi"><div class="lbl">Not Tested</div><div class="num" style="color:#475569">{mc.not_tested_count}</div></div>
        <div class="kpi"><div class="lbl">Could Not Test</div><div class="num" style="color:#b45309">{mc.could_not_test_count}</div></div>
        <div class="kpi"><div class="lbl">Inconclusive Findings</div><div class="num" style="color:#c2410c">{mc.inconclusive_count}</div></div>
      </div>
      <div class="meta-grid" style="grid-template-columns:repeat(4,1fr)">
        <div><strong>available:</strong> {_esc(cm_counts.get('available', 0))}</div>
        <div><strong>selected:</strong> {_esc(cm_counts.get('selected', 0))}</div>
        <div><strong>executed:</strong> {_esc(cm_counts.get('executed', 0))}</div>
        <div><strong>passed:</strong> {_esc(cm_counts.get('passed', 0))}</div>
        <div><strong>failed:</strong> {_esc(cm_counts.get('failed', 0))}</div>
        <div><strong>skipped:</strong> {_esc(cm_counts.get('skipped', 0))}</div>
        <div><strong>blocked:</strong> {_esc(cm_counts.get('blocked', 0))}</div>
        <div><strong>unsupported:</strong> {_esc(cm_counts.get('unsupported', 0))}</div>
      </div>
      <table>
        <thead><tr><th>Domain</th><th>Category</th><th>Engine</th><th>Modality</th><th>State</th><th>Findings</th><th>Reason / Limitation</th></tr></thead>
        <tbody>{cm_rows or '<tr><td colspan="7">No granular 8-state coverage entries recorded.</td></tr>'}</tbody>
      </table>
    </div>
  </section>
  {qa_html}
  {reg_html}
  {trend_html}

  <section>
    <h2>OWASP LLM Top 10 (2025) Coverage Matrix</h2>
    <div class="panel">
      <table>
        <thead><tr><th>Control</th><th>Domain</th><th>Status</th><th>Findings</th><th>Confirmed</th><th>Covering Engines</th></tr></thead>
        <tbody>{cov_rows}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Assessment Engine Executions</h2>
    <div class="panel">
      <table>
        <thead><tr><th>Engine</th><th>Version</th><th>Status</th><th>Requests</th><th>Tokens</th><th>Duration</th></tr></thead>
        <tbody>{exec_rows or '<tr><td colspan="6">No executions recorded.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Canonical AI Findings ({len(report.findings)})</h2>
    <div class="filters">
      <button class="filter-btn active" data-filter="all">All ({len(report.findings)})</button>
      <button class="filter-btn" data-filter="human_confirmed">Confirmed ({confirmed_total})</button>
      <button class="filter-btn" data-filter="auto_verified">Auto-Verified ({reproduced_total})</button>
      <button class="filter-btn" data-filter="engine_detection">Unverified ({unverified_total})</button>
      <button class="filter-btn" data-filter="dismissed">Dismissed / Accepted ({dismissed_total})</button>
    </div>
    <div id="findings-list">
      {''.join(findings_parts) or '<div class="panel">No canonical findings recorded.</div>'}
    </div>
  </section>

  <section>
    <h2>Prioritized AI Guardrail Roadmap</h2>
    <div class="panel">
      <table>
        <thead><tr><th>Priority</th><th>Control Area</th><th>Recommendation</th><th>OWASP LLM</th></tr></thead>
        <tbody>{guardrail_rows or '<tr><td colspan="4">No guardrail actions required.</td></tr>'}</tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>Methodology &amp; Limitations</h2>
    <div class="panel"><ul>{limitations_html}</ul></div>
  </section>

  <section>
    <h2>Evidence Integrity Manifest</h2>
    <div class="panel">
      <table>
        <thead><tr><th>Artifact</th><th>Type</th><th>SHA-256 Digest</th><th>State</th><th>Bytes</th></tr></thead>
        <tbody>{manifest_rows or '<tr><td colspan="5">No vaulted artifacts linked.</td></tr>'}</tbody>
      </table>
    </div>
  </section>
</main>
<footer>Generated offline by TIRai v{_esc(report.metadata.tirai_version)} · AI Report Schema {_esc(report.schema_version)} · Zero external assets</footer>
<script>
document.querySelectorAll('.filter-btn').forEach(btn => {{
  btn.addEventListener('click', () => {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    const mode = btn.dataset.filter;
    document.querySelectorAll('.finding-card').forEach(card => {{
      const st = card.dataset.stage;
      const show = mode === 'all' || (mode === 'dismissed' ? (st === 'false_positive' || st === 'accepted_risk') : st === mode);
      card.style.display = show ? '' : 'none';
    }});
  }});
}});
</script>
</body>
</html>
"""

    def render_html(self, payload: TIRReportPayload) -> str:
        """Legacy TIRReportPayload fallback renderer preserved for backward compatibility."""
        ex = payload.executive_summary
        return (
            f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>TIRai Report — {_esc(payload.engagement.get('code'))}</title></head>"
            f"<body><h1>TIRai Report — {_esc(payload.engagement.get('title'))}</h1>"
            f"<p>Confirmed: {sum(ex.confirmed_findings.values())} · "
            f"Unverified: {sum(ex.unverified_detections.values())}</p></body></html>"
        )

    def export_ai(self, report: TIRaiAIReport, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(self.render_ai_html(report), encoding="utf-8")
        return destination

    def export(self, payload: TIRReportPayload, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(self.render_html(payload), encoding="utf-8")
        return destination
