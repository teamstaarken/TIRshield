"""Offline-first unified reporting platform (HTML, PDF, JSON, SARIF, CSV, MD) with IST timestamps."""

from __future__ import annotations

import base64
import csv
import functools
import html
import io
import json
import re
from pathlib import Path
from typing import Any

BRAND_NAME = "Staarken InfoSec"
BRAND_TAGLINE = "Powered by Staarken InfoSec"


@functools.lru_cache(maxsize=1)
def _brand_logo_data_uri() -> str:
    """Return offline base64 data URI for Logo_Staarken.webp so HTML/PDF reports are self-contained."""
    here = Path(__file__).resolve().parent
    for candidate in (
        here / "web" / "static" / "Logo_Staarken.webp",
        here.parent / "Logo_Staarken.webp",
    ):
        if candidate.is_file():
            encoded = base64.b64encode(candidate.read_bytes()).decode("ascii")
            return f"data:image/webp;base64,{encoded}"
    return ""

from tirshield import APP_NAME, APP_VERSION
from tirshield.models import (
    EngagementRecord,
    JobRecord,
    RunRecord,
    SEVERITY_RANK,
    UnifiedFinding,
    format_ist,
    ist_now_iso,
)
from tirshield.security import sha256_text

_SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
_SEV_COLORS = {
    "Critical": "#dc2626",
    "High": "#ea580c",
    "Medium": "#ca8a04",
    "Low": "#2563eb",
    "Info": "#64748b",
}


def _safe_markdown_to_html(text: str) -> str:
    """Convert a tiny safe Markdown subset (headings, bullets, bold, code) into XSS-escaped HTML."""
    lines = text.splitlines()
    out: list[str] = []
    in_list = False

    def _inline(raw: str) -> str:
        s = html.escape(raw)
        s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
        s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
        s = re.sub(r"_([^_]+)_", r"<em>\1</em>", s)
        return s

    for raw in lines:
        line = raw.strip()
        if not line:
            if in_list:
                out.append("</ul>")
                in_list = False
            continue
        if line.startswith("### "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h4>{_inline(line[4:])}</h4>")
        elif line.startswith("## "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h3>{_inline(line[3:])}</h3>")
        elif line.startswith("# "):
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<h3>{_inline(line[2:])}</h3>")
        elif re.match(r"^[-*]\s+", line) or re.match(r"^\d+\.\s+", line):
            if not in_list:
                out.append("<ul>")
                in_list = True
            body = re.sub(r"^(?:[-*]|\d+\.)\s+", "", line)
            out.append(f"<li>{_inline(body)}</li>")
        else:
            if in_list:
                out.append("</ul>")
                in_list = False
            out.append(f"<p>{_inline(line)}</p>")

    if in_list:
        out.append("</ul>")
    return "\n".join(out)


def _validate_bundle_qa(findings: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Run automated report QA checks (CVSS/severity, duplicates, blank URL, placeholders, mismatch)."""
    from urllib.parse import urlparse

    warnings: list[dict[str, str]] = []
    seen_ids: dict[str, int] = {}
    owasp_editions: set[str] = set()
    url_counts: dict[str, int] = {}
    for f in findings:
        aff_n = str(f.get("asset") or "").strip().lower()
        if aff_n:
            url_counts[aff_n] = url_counts.get(aff_n, 0) + 1
        comp_blob = " ".join(str(x) for x in (f.get("compliance_refs") or [])) + " " + str(f.get("category") or "")
        if ":2021" in comp_blob:
            owasp_editions.add("2021")
        if ":2025" in comp_blob:
            owasp_editions.add("2025")
    if len(owasp_editions) > 1:
        warnings.append({"finding_id": "REPORT-WIDE", "message": "Report mixes OWASP Top 10:2021 and Top 10:2025 tags; standardize to one edition."})
    if len(findings) >= 5:
        for u, cnt in url_counts.items():
            if cnt == len(findings) and u.startswith(("http://", "https://")):
                warnings.append({"finding_id": "REPORT-WIDE", "message": f"All {cnt} findings share identical affected URL '{u}'; verify per-finding endpoint/port accuracy."})
    url_host_re = re.compile(r"https?://([a-zA-Z0-9.\-]+)")
    prose_cvss_re = re.compile(r"cvss\s*(?:v?[34]\.[01])?\s*[:=]\s*(\d+(?:\.\d+)?)", re.IGNORECASE)
    placeholder_re = re.compile(
        r"(\[critical\s*/\s*high|\[score\]|\[cwe-xxx\]|\[step\s+1\]|2\s+to\s+4\s+sentences)",
        re.IGNORECASE,
    )
    for f in findings:
        fid = str(f.get("engine_finding_id") or f.get("uid") or "UNKNOWN")
        seen_ids[fid] = seen_ids.get(fid, 0) + 1
        if seen_ids[fid] > 1:
            warnings.append({"finding_id": fid, "message": f"Duplicate finding ID '{fid}' appears {seen_ids[fid]} time(s)."})
        sev = str(f.get("severity") or "Info").capitalize()
        title = str(f.get("title") or "")
        desc_raw = str(f.get("description") or "")
        raw_cvss = f.get("cvss_score")
        if raw_cvss is None:
            m_cvss = prose_cvss_re.search(f"{sev} {title} {desc_raw}")
            if m_cvss:
                raw_cvss = m_cvss.group(1)
        if raw_cvss is not None:
            try:
                score = float(raw_cvss)
                expected = "Info" if score <= 0.0 else ("Low" if score < 4.0 else ("Medium" if score < 7.0 else ("High" if score < 9.0 else "Critical")))
                if expected.lower() != sev.lower():
                    warnings.append({"finding_id": fid, "message": f"Severity '{sev}' mismatches CVSS {score:.1f} (expected '{expected}')."})
            except (TypeError, ValueError):
                pass
        if placeholder_re.search(f"{sev} {title} {desc_raw} {f.get('evidence', '')} {f.get('remediation', '')}"):
            warnings.append({"finding_id": fid, "message": "Contains unfilled template placeholder text."})
        aff = str(f.get("asset") or "").strip()
        if not aff:
            warnings.append({"finding_id": fid, "message": "Affected URL / asset is blank."})
        if desc_raw and "panic" in title.lower() and "panic" not in desc_raw.lower() and "exception" not in desc_raw.lower():
            warnings.append({"finding_id": fid, "message": "Title mentions panic, but description does not describe a panic/exception (possible copy-paste mismatch)."})
        status = str(f.get("status") or "").lower()
        desc_ev = f"{desc_raw} {f.get('evidence', '')}".lower()
        if status == "open" and ("not confirmed" in desc_ev or "pending re-validation" in desc_ev):
            warnings.append({"finding_id": fid, "message": "Marked 'Open' despite unconfirmed / pending re-validation notes."})
        ev_text = str(f.get("evidence") or "")
        if aff.startswith(("http://", "https://")) and ev_text:
            aff_host = (urlparse(aff).hostname or "").lower()
            ev_hosts = {h.lower() for h in url_host_re.findall(ev_text)}
            if aff_host and ev_hosts and aff_host not in ev_hosts:
                warnings.append({"finding_id": fid, "message": f"Affected host '{aff_host}' differs from evidence host(s) ({', '.join(sorted(ev_hosts))})."})
    return warnings


def build_report_bundle(
    engagement: EngagementRecord,
    runs: list[RunRecord],
    jobs: list[JobRecord],
    findings: list[UnifiedFinding],
) -> dict[str, Any]:
    """Build canonical report dictionary sealed with a SHA-256 provenance digest."""
    from tirshield.normalizer import consolidate_findings_by_rule

    raw_count = len(findings)
    consolidated = consolidate_findings_by_rule(findings)
    ordered_findings = sorted(
        consolidated, key=lambda f: (-SEVERITY_RANK.get(f.severity.value, 0), f.engine_id, f.title)
    )
    sev_counts = {s: 0 for s in _SEV_ORDER}
    engine_counts: dict[str, int] = {}
    for f in ordered_findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        engine_counts[f.engine_id] = engine_counts.get(f.engine_id, 0) + 1

    latest_summary = next((r.ai_summary for r in runs if r.ai_summary), "")
    latest_provider = next((r.ai_provider for r in runs if r.ai_provider), "")
    latest_workflow = next((r.workflow_plan for r in runs if r.workflow_plan), {})
    qa_warnings = _validate_bundle_qa([f.model_dump(mode="json") for f in ordered_findings])

    payload: dict[str, Any] = {
        "generator": f"{APP_NAME} v{APP_VERSION}",
        "timezone": "IST (UTC+05:30)",
        "generated_at": ist_now_iso(),
        "engagement": engagement.model_dump(mode="json"),
        "summary": {
            "total_findings": len(ordered_findings),
            "raw_finding_count": raw_count,
            "merged_duplicates": max(0, raw_count - len(ordered_findings)),
            "severity_counts": sev_counts,
            "engine_counts": engine_counts,
            "run_count": len(runs),
            "job_count": len(jobs),
            "executive_ai_summary": latest_summary,
            "executive_ai_provider": latest_provider,
            "workflow_plan": latest_workflow,
            "qa_warnings": qa_warnings,
        },
        "runs": [r.model_dump(mode="json") for r in runs],
        "jobs": [j.model_dump(mode="json") for j in jobs],
        "findings": [f.model_dump(mode="json") for f in ordered_findings],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    payload["provenance_sha256"] = sha256_text(canonical)
    return payload


def _render_severity_svg(sev_counts: dict[str, int]) -> str:
    total = max(1, sum(sev_counts.values()))
    bar_height = 22
    gap = 10
    width = 480
    height = len(_SEV_ORDER) * (bar_height + gap) + 16
    rows: list[str] = []
    for idx, sev in enumerate(_SEV_ORDER):
        cnt = sev_counts.get(sev, 0)
        y = 8 + idx * (bar_height + gap)
        bar_w = int((cnt / total) * 300) if cnt > 0 else 0
        color = _SEV_COLORS[sev]
        rows.append(
            f'<text x="0" y="{y + 16}" fill="#334155" font-size="12" font-family="Segoe UI,system-ui,sans-serif" font-weight="600">{sev}</text>'
            f'<rect x="82" y="{y}" width="300" height="{bar_height}" rx="4" fill="#f1f5f9"/>'
            f'<rect x="82" y="{y}" width="{bar_w}" height="{bar_height}" rx="4" fill="{color}"/>'
            f'<text x="394" y="{y + 16}" fill="#0f172a" font-size="12" font-family="Segoe UI,system-ui,sans-serif" font-weight="700">{cnt}</text>'
        )
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="100%" style="max-width:480px;height:auto">{"".join(rows)}</svg>'


def render_html_report(bundle: dict[str, Any]) -> str:
    """Render a standalone offline-safe HTML & print-ready PDF report with zero external CDNs."""
    eng = bundle["engagement"]
    summary = bundle["summary"]
    sev_counts = summary["severity_counts"]
    jobs = bundle["jobs"]
    findings = bundle["findings"]
    workflow = summary.get("workflow_plan") or {}
    esc = html.escape

    kpi_html = "".join(
        f'<div class="kpi"><span class="kpi-label">{esc(s)}</span>'
        f'<span class="kpi-val" style="color:{_SEV_COLORS[s]}">{sev_counts.get(s, 0)}</span></div>'
        for s in _SEV_ORDER
    )

    workflow_html = ""
    if workflow.get("phases"):
        step_cards_list: list[str] = []
        for ph in workflow["phases"]:
            badges = "".join(
                f'<span class="engine-badge">{esc(str(e.get("name", "")))}</span>'
                for e in ph.get("engines", [])
            )
            step_cards_list.append(
                f'<div class="wf-phase"><div class="wf-label">{esc(str(ph.get("label", "")))}</div>'
                f'<div class="wf-tools">{badges}</div></div>'
            )
        step_cards = "".join(step_cards_list)
        handoffs = workflow.get("handoffs") or []
        ho_html = (
            "<ul class='ho-list'>" + "".join(
                f"<li><strong>{esc(str(h.get('from', '')))} &rarr; {esc(str(h.get('to', '')))}:</strong> {esc(str(h.get('description', '')))}</li>"
                for h in handoffs
            ) + "</ul>"
            if handoffs else ""
        )
        workflow_html = f'<section class="card"><h2>Synchronized Workflow Execution</h2><div class="wf-grid">{step_cards}</div>{ho_html}</section>'

    jobs_rows = "".join(
        f"<tr><td>{esc(str(j.get('phase_label') or f'Phase {j.get('phase', 3)}'))}</td>"
        f"<td><strong>{esc(str(j['display_name']))}</strong><br><span class='muted'>{esc(str(j['engine_id']))}</span></td>"
        f"<td><span class='pill pill-{esc(str(j['status']).lower())}'>{esc(str(j['status']))}</span></td>"
        f"<td>{esc(str(j['worker_node']))}</td>"
        f"<td>{int(j.get('duration_ms', 0))} ms</td>"
        f"<td>{int(j.get('finding_count', 0))}</td>"
        f"<td class='muted'>{esc(str(j.get('error_message') or '—'))[:180]}</td></tr>"
        for j in sorted(jobs, key=lambda x: (int(x.get("phase", 3)), str(x.get("engine_id", ""))))
    ) or "<tr><td colspan='7' class='muted'>No engine jobs executed yet.</td></tr>"

    findings_html = ""
    for idx, f in enumerate(findings, start=1):
        sev = str(f.get("severity", "Info"))
        color = _SEV_COLORS.get(sev, "#64748b")
        cwes = ", ".join(f.get("cwe_ids") or []) or "—"
        refs = ", ".join(f.get("compliance_refs") or []) or "—"
        corr = ", ".join(f.get("correlated_engines") or [f.get("engine_id", "")])
        occ = int(f.get("occurrence_count") or 1)
        aff_locs = f.get("affected_locations") or []
        locs_html = ""
        if len(aff_locs) > 1:
            items_li = "".join(f"<li><code>{esc(str(x))}</code></li>" for x in aff_locs[:40])
            more_li = f"<li class='muted'>… and {len(aff_locs) - 40} more</li>" if len(aff_locs) > 40 else ""
            locs_html = f"<div style='margin:6px 0'><strong>Affected URLs / Endpoints / Locations ({len(aff_locs)}):</strong><ul class='ho-list'>{items_li}{more_li}</ul></div>"
        poc_html = ""
        if f.get("poc_command") or f.get("reproduction_sequence"):
            seq = f.get("reproduction_sequence") or []
            seq_html = (
                "<pre style='background:#0f172a;color:#e2e8f0;margin:4px 0'>"
                + esc("\n".join(str(s) for s in seq))
                + "</pre>"
                if seq else ""
            )
            poc_html = (
                "<div style='background:#0f172a;color:#e2e8f0;border-radius:6px;padding:10px 12px;margin:8px 0;font-size:11.5px'>"
                "<div style='color:#38bdf8;font-weight:700;margin-bottom:4px'>Safe Proof of Concept (PoC) / Verification</div>"
                + (f"<div style='color:#94a3b8;margin-bottom:4px'><em>Preconditions:</em> {esc(str(f['poc_preconditions']))}</div>" if f.get("poc_preconditions") else "")
                + (f"<div style='margin-bottom:4px'><code style='background:#1e293b;color:#f8fafc'>$ {esc(str(f['poc_command']))}</code></div>" if f.get("poc_command") else "")
                + seq_html
                + (f"<div style='color:#86efac;margin-top:4px'><strong>Expected Secure Behavior:</strong> {esc(str(f['poc_expected']))}</div>" if f.get("poc_expected") else "")
                + (f"<div style='color:#cbd5e1;margin-top:2px'><strong>Observed / Impact:</strong> {esc(str(f['poc_observed']))}</div>" if f.get("poc_observed") else "")
                + "</div>"
            )
        rem_extra = (
            (f"<pre>{esc(str(f['remediation_example']))}</pre>" if f.get("remediation_example") else "")
            + (f"<p class='small'><strong>Retest Procedure:</strong> {esc(str(f['retest_procedure']))}</p>" if f.get("retest_procedure") else "")
        )
        occ_badge = f"<span class='status-badge'>Merged: {occ}x</span>" if occ > 1 else ""
        findings_html += f"""
        <article class="finding-card" style="border-left:4px solid {color}">
          <div class="finding-head">
            <div>
              <span class="sev-badge" style="background:{color}">{esc(sev)}</span>
              <span class="engine-badge">{esc(str(f.get('engine_id', '')))}</span>
              <span class="status-badge">{esc(str(f.get('status', '')))}</span>
              {occ_badge}
            </div>
            <span class="muted">#{idx} · {esc(str(f.get('engine_finding_id') or f.get('uid', '')))}</span>
          </div>
          <h3>{esc(str(f.get('title', '')))}</h3>
          <div class="meta-grid">
            <div><strong>Asset:</strong> {esc(str(f.get('asset') or '—'))}</div>
            <div><strong>Location:</strong> <code>{esc(str(f.get('location') or '—'))}</code></div>
            <div><strong>CWE:</strong> {esc(cwes)}</div>
            <div><strong>Correlated:</strong> {esc(corr)}</div>
          </div>
          {locs_html}
          {f"<p><strong>Description:</strong> {esc(str(f.get('description')))}</p>" if f.get('description') else ""}
          {poc_html}
          {f"<pre>{esc(str(f.get('evidence'))[:2400])}</pre>" if f.get('evidence') else ""}
          {f"<p><strong>Remediation:</strong> {esc(str(f.get('remediation')))}</p>" if f.get('remediation') else ""}
          {rem_extra}
          <p class="muted small"><strong>Standards:</strong> {esc(refs)} &nbsp;|&nbsp; <strong>Evidence SHA-256:</strong> <code>{esc(str(f.get('evidence_hash', ''))[:24])}…</code></p>
        </article>
        """
    if not findings_html:
        findings_html = "<p class='muted'>No findings recorded for this engagement.</p>"

    qa_block = ""
    qa_items = summary.get("qa_warnings") or []
    if qa_items:
        qa_rows = "".join(
            f"<li><strong>{esc(str(w.get('finding_id', '')))}:</strong> {esc(str(w.get('message', '')))}</li>"
            for w in qa_items
        )
        qa_block = f'<section class="card" style="border-left:4px solid #f59e0b"><h2>Automated Report QA Warnings ({len(qa_items)})</h2><ul class="ho-list">{qa_rows}</ul></section>'

    ai_block = ""
    if summary.get("executive_ai_summary"):
        ai_html = _safe_markdown_to_html(str(summary["executive_ai_summary"]))
        ai_block = f"""
        <section class="card ai-section">
          <h2>LLM Executive Narrative &amp; Report Synthesis <span class="muted small">({esc(str(summary.get('executive_ai_provider') or 'local'))})</span></h2>
          <div class="ai-prose">{ai_html}</div>
        </section>
        """

    logo_uri = _brand_logo_data_uri()
    logo_header_html = (
        f'<div class="brand-plate"><img src="{logo_uri}" alt="{esc(BRAND_NAME)}" class="report-logo"></div>'
        if logo_uri else ""
    )
    logo_footer_html = (
        f'<img src="{logo_uri}" alt="{esc(BRAND_NAME)}" style="height:22px;vertical-align:middle;margin-right:8px">'
        if logo_uri else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{esc(APP_NAME)} Report — {esc(eng['name'])}</title>
<style>
  @page {{
    size: A4;
    margin: 16mm 14mm 18mm 14mm;
    @top-right {{ content: "{esc(APP_NAME)} · {esc(eng['id'])}"; font-size: 8pt; color: #64748b; font-family: 'Segoe UI', system-ui, sans-serif; }}
    @bottom-left {{ content: "Confidential — {esc(eng['client'])} · {esc(BRAND_TAGLINE)}"; font-size: 8pt; color: #64748b; font-family: 'Segoe UI', system-ui, sans-serif; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #64748b; font-family: 'Segoe UI', system-ui, sans-serif; }}
  }}
  body{{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:28px;line-height:1.5}}
  .wrap{{max-width:1080px;margin:0 auto}}
  header{{background:#0f172a;color:#f8fafc;padding:24px 28px;border-radius:12px;margin-bottom:20px}}
  .header-top{{display:flex;justify-content:space-between;align-items:center;gap:18px;flex-wrap:wrap}}
  .brand-plate{{background:#ffffff;border-radius:8px;padding:7px 12px;display:inline-flex;align-items:center;flex-shrink:0}}
  .report-logo{{display:block;height:38px;width:auto}}
  .tagline{{color:#38bdf8;font-size:11.5px;font-weight:600;letter-spacing:.03em;margin-top:4px}}
  .report-footer{{text-align:center;font-size:11.5px;color:#64748b;padding:12px 0 4px;border-top:1px solid #e2e8f0;margin-top:10px}}
  header h1{{margin:0 0 6px;font-size:22px;letter-spacing:-0.01em}}
  header .sub{{color:#cbd5e1;font-size:12.5px}}
  .seal{{font-family:Consolas,monospace;font-size:10.5px;color:#94a3b8;margin-top:10px}}
  .card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 22px;margin-bottom:18px}}
  .kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-bottom:18px}}
  .kpi{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px;text-align:center}}
  .kpi-label{{display:block;font-size:11px;color:#64748b;font-weight:600;text-transform:uppercase}}
  .kpi-val{{display:block;font-size:26px;font-weight:700;margin-top:3px}}
  h2{{margin:0 0 12px;font-size:16px;border-bottom:1px solid #e2e8f0;padding-bottom:7px;color:#0f172a}}
  .wf-grid{{display:flex;flex-wrap:wrap;gap:10px}}
  .wf-phase{{flex:1;min-width:180px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px 12px}}
  .wf-label{{font-size:11px;font-weight:700;color:#334155;margin-bottom:6px;text-transform:uppercase;letter-spacing:.03em}}
  .wf-tools{{display:flex;flex-wrap:wrap;gap:4px}}
  .ho-list{{margin:10px 0 0;padding-left:18px;font-size:12px;color:#334155}}
  .ai-section{{border-left:4px solid #4f46e5}}
  .ai-prose h3,.ai-prose h4{{margin:12px 0 6px;font-size:14px;color:#1e293b}}
  .ai-prose p{{margin:6px 0;font-size:12.8px}}
  .ai-prose ul{{margin:4px 0 8px;padding-left:20px;font-size:12.8px}}
  .ai-prose li{{margin-bottom:3px}}
  table{{width:100%;border-collapse:collapse;font-size:12px}}
  th,td{{text-align:left;padding:8px 9px;border-bottom:1px solid #e2e8f0;vertical-align:top}}
  th{{color:#475569;font-size:10.5px;text-transform:uppercase;letter-spacing:.04em}}
  .finding-card{{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:14px 18px;margin-bottom:12px;break-inside:avoid}}
  .finding-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px}}
  .finding-card h3{{margin:0 0 7px;font-size:14px}}
  .meta-grid{{display:grid;grid-template-columns:1fr 1fr;gap:4px 14px;font-size:12px;color:#334155;margin-bottom:6px}}
  .sev-badge,.engine-badge,.status-badge,.pill{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:600;margin-right:4px}}
  .sev-badge{{color:#fff}}
  .engine-badge{{background:#e0f2fe;color:#0369a1}}
  .status-badge{{background:#f1f5f9;color:#334155}}
  .pill-completed{{background:#dcfce7;color:#166534}}
  .pill-failed{{background:#fee2e2;color:#991b1b}}
  .pill-unavailable,.pill-skipped{{background:#fef3c7;color:#92400e}}
  pre{{background:#f1f5f9;padding:9px 11px;border-radius:6px;overflow-x:auto;font-size:11px;white-space:pre-wrap;word-break:break-word}}
  code{{font-family:Consolas,monospace;font-size:11.5px;background:#f1f5f9;padding:1px 4px;border-radius:3px}}
  .muted{{color:#64748b}} .small{{font-size:11px}}
  @media print{{body{{background:#fff;padding:0}} header{{border-radius:8px}} .card{{break-inside:avoid}}}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="header-top">
      <div>
        <h1>{esc(APP_NAME)} Unified Security Assessment Report</h1>
        <div class="tagline">{esc(BRAND_TAGLINE)}</div>
      </div>
      {logo_header_html}
    </div>
    <div class="sub" style="margin-top:10px">
      <strong>Engagement:</strong> {esc(eng['name'])} ({esc(eng['id'])}) &nbsp;·&nbsp;
      <strong>Client:</strong> {esc(eng['client'])} &nbsp;·&nbsp;
      <strong>Mode:</strong> {'Offline / Air-Gapped' if eng.get('offline_mode') else 'Online'} &nbsp;·&nbsp;
      <strong>Generated:</strong> {esc(format_ist(bundle['generated_at']))}
    </div>
    <div class="seal">SHA-256 Provenance Seal: {esc(bundle['provenance_sha256'])}</div>
  </header>

  <div class="kpis">{kpi_html}</div>

  {qa_block}

  {ai_block}

  {workflow_html}

  <section class="card">
    <h2>Severity Distribution</h2>
    {_render_severity_svg(sev_counts)}
  </section>

  <section class="card">
    <h2>Engine Orchestration Coverage</h2>
    <table>
      <thead><tr><th>Phase</th><th>Engine</th><th>Status</th><th>Worker</th><th>Duration</th><th>Findings</th><th>Notes</th></tr></thead>
      <tbody>{jobs_rows}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Consolidated Findings ({len(findings)})</h2>
    {findings_html}
  </section>

  <footer class="report-footer">
    {logo_footer_html}<strong>{esc(BRAND_TAGLINE)}</strong> &nbsp;·&nbsp; {esc(APP_NAME)} v{esc(APP_VERSION)}
  </footer>
</div>
</body>
</html>"""


def render_sarif_report(bundle: dict[str, Any]) -> dict[str, Any]:
    """Export findings as SARIF 2.1.0 for CI/CD and DefectDojo interoperability."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    for f in bundle["findings"]:
        rule_id = f"{f['engine_id']}:{f.get('engine_finding_id') or f['uid']}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f["title"][:120],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f.get("remediation") or "Remediate according to organizational security policy."},
                "properties": {"tags": f.get("cwe_ids") or [], "engine": f["engine_id"]},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": sev_to_level.get(str(f.get("severity", "Info")), "note"),
                "message": {"text": f"{f['title']} — {f.get('description') or f.get('evidence') or ''}"[:1000]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(f.get("location") or f.get("asset") or "engagement")}}}],
                "fingerprints": {"tirshieldUid/v1": f["uid"]},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": APP_NAME, "version": APP_VERSION, "rules": list(rules_map.values())}}, "results": results}],
    }


def render_csv_report(bundle: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "uid", "severity", "cvss_score", "status", "engine_id", "engine_finding_id",
        "occurrence_count", "title", "category", "asset", "location", "affected_locations",
        "cwe_ids", "compliance_refs", "correlated_engines", "poc_command",
        "remediation", "retest_procedure", "evidence_hash",
    ])
    for f in bundle["findings"]:
        writer.writerow([
            f["uid"], f["severity"], f.get("cvss_score") if f.get("cvss_score") is not None else "",
            f["status"], f["engine_id"], f.get("engine_finding_id", ""),
            f.get("occurrence_count", 1),
            f["title"], f.get("category", ""), f.get("asset", ""), f.get("location", ""),
            ";".join(f.get("affected_locations") or []),
            ";".join(f.get("cwe_ids") or []),
            ";".join(f.get("compliance_refs") or []),
            ";".join(f.get("correlated_engines") or []),
            f.get("poc_command", ""),
            f.get("remediation", ""), f.get("retest_procedure", ""), f.get("evidence_hash", ""),
        ])
    return buf.getvalue()


def render_markdown_report(bundle: dict[str, Any]) -> str:
    eng = bundle["engagement"]
    summary = bundle["summary"]
    sev = summary["severity_counts"]
    lines = [
        f"# {APP_NAME} Unified Security Assessment Report",
        f"*{BRAND_TAGLINE}*",
        "",
        f"- **Engagement:** {eng['name']} (`{eng['id']}`)",
        f"- **Client:** {eng['client']}",
        f"- **Mode:** {'Offline / Air-Gapped' if eng.get('offline_mode') else 'Online'}",
        f"- **Generated:** {format_ist(bundle['generated_at'])}",
        f"- **SHA-256 Seal:** `{bundle['provenance_sha256']}`",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| {sev['Critical']} | {sev['High']} | {sev['Medium']} | {sev['Low']} | {sev['Info']} | {summary['total_findings']} |",
        "",
    ]
    if summary.get("executive_ai_summary"):
        lines.extend(["## Executive Triage Brief", "", str(summary["executive_ai_summary"]), ""])
    lines.extend(["## Findings", ""])
    for idx, f in enumerate(bundle["findings"], start=1):
        occ = int(f.get("occurrence_count") or 1)
        lines.append(f"### {idx}. [{f['severity']}] {f['title']} (`{f['engine_id']}`)" + (f" · Merged {occ}x" if occ > 1 else ""))
        if f.get("location") or f.get("asset"):
            lines.append(f"- **Target / Location:** `{f.get('location') or f.get('asset')}`")
        if len(f.get("affected_locations") or []) > 1:
            lines.append("- **Affected Locations:** " + ", ".join(f"`{x}`" for x in f["affected_locations"][:20]))
        if f.get("cwe_ids"):
            lines.append(f"- **CWE:** {', '.join(f['cwe_ids'])}")
        if f.get("description"):
            lines.append(f"- **Description:** {f['description']}")
        if f.get("poc_command"):
            lines.append(f"- **Safe Verification PoC:** `{f['poc_command']}`")
        if f.get("poc_expected"):
            lines.append(f"- **Expected Secure Behavior:** {f['poc_expected']}")
        if f.get("remediation"):
            lines.append(f"- **Remediation:** {f['remediation']}")
        if f.get("retest_procedure"):
            lines.append(f"- **Retest:** {f['retest_procedure']}")
        lines.append("")
    lines.extend(["---", f"*{BRAND_TAGLINE} · {APP_NAME} v{APP_VERSION}*"])
    return "\n".join(lines)


def write_pdf_report(html_content: str, output_path: Path) -> Path:
    """Render HTML report to PDF via WeasyPrint."""
    try:
        from weasyprint import HTML  # type: ignore[import-untyped]
    except Exception as exc:
        raise RuntimeError(f"WeasyPrint PDF export unavailable: {exc}") from exc
    output_path.parent.mkdir(parents=True, exist_ok=True)
    HTML(string=html_content).write_pdf(str(output_path))
    return output_path
