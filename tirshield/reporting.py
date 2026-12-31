"""Offline-first unified reporting platform (HTML, PDF, JSON, SARIF, CSV, MD) with IST timestamps."""

from __future__ import annotations

import base64
import csv
import functools
import hashlib
import html
import io
import json
import re
from datetime import datetime, timedelta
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
from tirshield.signing import sign_digest

_SLA_DAYS = {"Critical": 7, "High": 30, "Medium": 60, "Low": 90, "Info": 180}

_FILTER_SCRIPT = (
    "(function(){"
    "var sf=document.getElementById('fltSev'),st=document.getElementById('fltStatus'),q=document.getElementById('fltSearch'),cnt=document.getElementById('fltCount');"
    "if(!sf||!st||!q)return;"
    "function apply(){"
    "var sv=sf.value,tv=st.value,qv=(q.value||'').toLowerCase(),shown=0,cards=document.querySelectorAll('.finding-card');"
    "cards.forEach(function(c){"
    "var ok=(sv==='ALL'||c.getAttribute('data-severity')===sv)&&(tv==='ALL'||c.getAttribute('data-status')===tv)&&(!qv||(c.textContent||'').toLowerCase().indexOf(qv)>=0);"
    "c.style.display=ok?'':'none';if(ok)shown++;"
    "});"
    "if(cnt)cnt.textContent=shown+' / '+cards.length+' shown';"
    "}"
    "sf.addEventListener('change',apply);st.addEventListener('change',apply);q.addEventListener('input',apply);apply();"
    "})();"
)
_FILTER_SCRIPT_CSP_HASH = base64.b64encode(hashlib.sha256(_FILTER_SCRIPT.encode("utf-8")).digest()).decode("ascii")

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
    seen_uids: dict[str, int] = {}
    seen_ids: dict[str, int] = {}
    seen_cards: dict[tuple[str, str, str, str], int] = {}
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
        eng_id = str(f.get("engine_id") or "").lower()
        uid_val = str(f.get("uid") or fid)
        seen_uids[uid_val] = seen_uids.get(uid_val, 0) + 1
        if seen_uids[uid_val] > 1:
            warnings.append({"finding_id": fid, "message": f"Duplicate finding UID '{uid_val}' appears {seen_uids[uid_val]} time(s)."})
        if eng_id == "tirscr" or fid.startswith("tirscr."):
            card_key = (
                eng_id,
                fid.lower(),
                str(f.get("title") or "").strip().lower(),
                str(f.get("status") or "").strip().lower(),
            )
            seen_cards[card_key] = seen_cards.get(card_key, 0) + 1
            if seen_cards[card_key] > 1:
                warnings.append({"finding_id": fid, "message": f"Duplicate finding card '{fid}' ({f.get('status')}) appears {seen_cards[card_key]} time(s)."})
        else:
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
    status_counts_unique: dict[str, int] = {}
    status_counts_consolidated: dict[str, int] = {}
    for f in findings:
        st_val = str(f.status.value)
        status_counts_unique[st_val] = status_counts_unique.get(st_val, 0) + 1
    for f in ordered_findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        engine_counts[f.engine_id] = engine_counts.get(f.engine_id, 0) + 1
        st_val = str(f.status.value)
        status_counts_consolidated[st_val] = status_counts_consolidated.get(st_val, 0) + 1

    # Derive per-job reconciliation from the exact same job/finding set so raw >= unique >= consolidated always holds
    job_unique_counts: dict[str, int] = {}
    for f in findings:
        job_unique_counts[f.job_id] = job_unique_counts.get(f.job_id, 0) + 1

    engine_raw_events = 0
    engine_merged = 0
    engine_suppressed = 0
    engine_excluded_count = 0
    seen_recon_paths: set[str] = set()
    counted_job_ids: set[str] = set()
    scope_langs: set[str] = set()
    scope_files_total = 0
    scope_excluded_solutions: list[str] = []
    scope_git_commits: list[str] = []
    scope_git_history = False
    scope_dyn_confirm = False
    scope_osv_dates: list[str] = []
    sbom_cyclonedx_total = 0
    sbom_spdx_total = 0
    for j in jobs:
        job_recon: dict[str, Any] | None = None
        for rp in j.report_paths or []:
            if not str(rp).lower().endswith(".json") or str(rp) in seen_recon_paths:
                continue
            p = Path(rp)
            if not p.is_file():
                continue
            try:
                doc = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
            if isinstance(doc, dict):
                sm = doc.get("scope_metadata")
                if isinstance(sm, dict):
                    scope_langs.update(str(x) for x in (sm.get("languages") or []))
                    scope_files_total += int(sm.get("files_count") or 0)
                    for ex in sm.get("excluded_solution_files") or []:
                        if str(ex) not in scope_excluded_solutions:
                            scope_excluded_solutions.append(str(ex))
                    if sm.get("git_commit_sha") and str(sm["git_commit_sha"]) not in scope_git_commits:
                        scope_git_commits.append(str(sm["git_commit_sha"]))
                    scope_git_history = scope_git_history or bool(sm.get("git_history_scanned"))
                    scope_dyn_confirm = scope_dyn_confirm or bool(sm.get("dynamic_confirm_enabled"))
                    if sm.get("osv_db_updated_at") and str(sm["osv_db_updated_at"]) not in scope_osv_dates:
                        scope_osv_dates.append(str(sm["osv_db_updated_at"]))
                sb = doc.get("sbom_summary")
                if isinstance(sb, dict):
                    sbom_cyclonedx_total += int(sb.get("cyclonedx_components") or 0)
                    sbom_spdx_total += int(sb.get("spdx_packages") or 0)
            recon = doc.get("reconciliation") if isinstance(doc, dict) else None
            if isinstance(recon, dict):
                seen_recon_paths.add(str(rp))
                job_recon = recon
                break
        counted_job_ids.add(j.id)
        if job_recon is not None:
            j_raw = int(job_recon.get("raw_before_suppression", job_recon.get("raw_count", 0)) or 0)
            engine_raw_events += max(j_raw, job_unique_counts.get(j.id, 0))
            engine_merged += int(job_recon.get("merged_count", 0) or 0)
            engine_suppressed += int(job_recon.get("suppressed_count", 0) or 0)
            excl = job_recon.get("excluded_records")
            engine_excluded_count += len(excl) if isinstance(excl, list) else 0
        else:
            engine_raw_events += job_unique_counts.get(j.id, 0)

    # Fold any findings whose job record wasn't passed in (guarantees raw >= unique even for synthetic calls)
    for jid, cnt in job_unique_counts.items():
        if jid not in counted_job_ids:
            engine_raw_events += cnt

    raw_total_guaranteed = max(engine_raw_events, raw_count)
    reconciliation = {
        "raw_detection_events": raw_total_guaranteed,
        "engine_merged_duplicates": engine_merged,
        "engine_suppressed": engine_suppressed,
        "engine_excluded_records": engine_excluded_count,
        "unique_instances": raw_count,
        "consolidated_groups": len(ordered_findings),
        "consolidation_merged": max(0, raw_count - len(ordered_findings)),
        "confirmed": status_counts_unique.get("Confirmed", 0),
        "potential": status_counts_unique.get("Potential", 0),
        "requires_review": status_counts_unique.get("Needs Review", 0),
        "open": status_counts_unique.get("Open", 0),
        "false_positive": status_counts_unique.get("False Positive", 0),
        "accepted_risk": status_counts_unique.get("Accepted Risk", 0),
        "suppressed": status_counts_unique.get("Suppressed", 0),
        "fixed": status_counts_unique.get("Fixed", 0),
        "informational": status_counts_unique.get("Informational", 0),
        "status_counts_consolidated": status_counts_consolidated,
    }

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
            "reconciliation": reconciliation,
            "severity_counts": sev_counts,
            "engine_counts": engine_counts,
            "run_count": len(runs),
            "job_count": len(jobs),
            "executive_ai_summary": latest_summary,
            "executive_ai_provider": latest_provider,
            "workflow_plan": latest_workflow,
            "qa_warnings": qa_warnings,
            "scope_metadata": {
                "languages": sorted(scope_langs),
                "files_count": scope_files_total,
                "excluded_solution_files": scope_excluded_solutions[:50],
                "git_commits": scope_git_commits,
                "git_history_scanned": scope_git_history,
                "dynamic_confirm_enabled": scope_dyn_confirm,
                "osv_db_updated_at": ", ".join(scope_osv_dates) if scope_osv_dates else "offline cache not populated",
                "cyclonedx_components": sbom_cyclonedx_total,
                "spdx_packages": sbom_spdx_total,
            },
        },
        "runs": [r.model_dump(mode="json") for r in runs],
        "jobs": [j.model_dump(mode="json") for j in jobs],
        "findings": [f.model_dump(mode="json") for f in ordered_findings],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    payload["provenance_sha256"] = sha256_text(canonical)
    payload["signature"] = sign_digest(payload["provenance_sha256"])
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
            preview_li = "".join(f"<li><code>{esc(str(x))}</code></li>" for x in aff_locs[:5])
            if len(aff_locs) > 5:
                rest_li = "".join(f"<li><code>{esc(str(x))}</code></li>" for x in aff_locs[5:])
                locs_html = (
                    f"<div style='margin:6px 0'><strong>Affected URLs / Endpoints / Locations ({len(aff_locs)}):</strong>"
                    f"<ul class='ho-list'>{preview_li}</ul>"
                    f"<details style='margin-top:4px'><summary class='small muted' style='cursor:pointer'>Show all {len(aff_locs)} locations</summary>"
                    f"<ul class='ho-list'>{rest_li}</ul></details></div>"
                )
            else:
                locs_html = f"<div style='margin:6px 0'><strong>Affected URLs / Endpoints / Locations ({len(aff_locs)}):</strong><ul class='ho-list'>{preview_li}</ul></div>"
        poc_html = ""
        poc_cmd_str = str(f.get("poc_command") or "").strip()
        dedup_seq = [str(s).strip() for s in (f.get("reproduction_sequence") or []) if str(s).strip() and str(s).strip() != poc_cmd_str]
        if poc_cmd_str or dedup_seq:
            seq_html = (
                "<pre style='background:#0f172a;color:#e2e8f0;margin:4px 0'>"
                + esc("\n".join(dedup_seq))
                + "</pre>"
                if dedup_seq else ""
            )
            poc_html = (
                "<div style='background:#0f172a;color:#e2e8f0;border-radius:6px;padding:10px 12px;margin:8px 0;font-size:11.5px'>"
                "<div style='color:#38bdf8;font-weight:700;margin-bottom:4px'>Safe Proof of Concept (PoC) / Verification</div>"
                + (f"<div style='color:#94a3b8;margin-bottom:4px'><em>Preconditions:</em> {esc(str(f['poc_preconditions']))}</div>" if f.get("poc_preconditions") else "")
                + (f"<div style='margin-bottom:4px'><code style='background:#1e293b;color:#f8fafc'>$ {esc(poc_cmd_str)}</code></div>" if poc_cmd_str else "")
                + seq_html
                + (f"<div style='color:#86efac;margin-top:4px'><strong>Expected Secure Behavior:</strong> {esc(str(f['poc_expected']))}</div>" if f.get("poc_expected") else "")
                + (f"<div style='color:#cbd5e1;margin-top:2px'><strong>Observed / Impact:</strong> {esc(str(f['poc_observed']))}</div>" if f.get("poc_observed") else "")
                + "</div>"
            )
        rem_extra = (
            (f"<div style='margin:6px 0'><strong>Before / After Remediation Example:</strong>"
             f"<div style='display:grid;grid-template-columns:1fr 1fr;gap:8px'>"
             f"<div><span class='small muted'>Before (flagged)</span><pre>{esc(str(f.get('evidence') or '')[:900])}</pre></div>"
             f"<div><span class='small muted'>After (recommended pattern)</span><pre>{esc(str(f['remediation_example']))}</pre></div>"
             f"</div></div>"
             if (f.get("remediation_example") and f.get("evidence"))
             else (f"<div style='margin:6px 0'><strong>Secure Code Example:</strong><pre>{esc(str(f['remediation_example']))}</pre></div>" if f.get("remediation_example") else ""))
            + (f"<p class='small'><strong>Retest Procedure:</strong> {esc(str(f['retest_procedure']))}</p>" if f.get("retest_procedure") else "")
        )
        conf_badge = f"<span class='status-badge'>Conf: {esc(str(f['confidence']))}</span>" if f.get("confidence") else ""
        life_badge = f"<span class='status-badge'>{esc(str(f['lifecycle_status']))}</span>" if f.get("lifecycle_status") else ""
        kind_val = str(f.get("artifact_kind") or "")
        kind_label = "Snippet / Doc" if kind_val == "doc_snippet" else ("Config / IaC" if kind_val == "config" else "")
        kind_badge = f"<span class='engine-badge' style='background:#fef3c7;color:#92400e'>{esc(kind_label)}</span>" if kind_label else ""
        rv_str = f" v{esc(str(f['rule_version']))}" if f.get("rule_version") else ""
        occ_badge = f"<span class='status-badge'>Merged: {occ}x</span>" if occ > 1 else ""
        cvss_str = (
            f"{f['cvss_score']:.1f} (<code>{esc(str(f.get('cvss_vector') or ''))}</code>)"
            if f.get("cvss_score") is not None and f.get("cvss_vector")
            else (f"{f['cvss_score']:.1f}" if f.get("cvss_score") is not None else "—")
        )
        sla_days = _SLA_DAYS.get(sev, 90)
        try:
            gen_dt = datetime.fromisoformat(str(bundle["generated_at"]).replace("Z", "+00:00"))
        except ValueError:
            gen_dt = datetime.now()
        sla_date = str(f.get("target_date") or (gen_dt + timedelta(days=sla_days)).strftime("%Y-%m-%d"))
        owner_txt = str(f.get("owner") or "Unassigned (assign during triage)")
        ext_refs = f.get("references") or []
        ext_refs_html = (
            f"<p class='muted small'><strong>References:</strong> {esc(', '.join(str(r) for r in ext_refs))}</p>"
            if ext_refs else ""
        )
        analysis_bits = ""
        if f.get("severity_rationale"):
            analysis_bits += f"<p class='small'><strong>Severity Rationale:</strong> {esc(str(f['severity_rationale']))}</p>"
        if f.get("source_to_sink"):
            analysis_bits += f"<p class='small'><strong>Source &rarr; Sink Path:</strong> <code>{esc(str(f['source_to_sink']))}</code></p>"
        if f.get("security_controls_observed"):
            analysis_bits += f"<p class='small'><strong>Security Controls Observed:</strong> {esc(str(f['security_controls_observed']))}</p>"
        ev_block = (
            f"<pre>{esc(str(f.get('evidence'))[:2400])}</pre>"
            if (f.get("evidence") and not f.get("remediation_example"))
            else ""
        )
        findings_html += f"""
        <article id="finding-{idx}" class="finding-card" data-severity="{esc(sev)}" data-status="{esc(str(f.get('status', '')))}" style="border-left:4px solid {color}">
          <div class="finding-head">
            <div>
              <span class="sev-badge" style="background:{color}">{esc(sev)}</span>
              <span class="engine-badge">{esc(str(f.get('engine_id', '')))}</span>
              {kind_badge}
              <span class="status-badge">{esc(str(f.get('status', '')))}</span>
              {conf_badge}{life_badge}{occ_badge}
            </div>
            <span class="muted">#{idx} · {esc(str(f.get('engine_finding_id') or f.get('uid', '')))}{rv_str}</span>
          </div>
          <h3>{esc(str(f.get('title', '')))}</h3>
          <div class="meta-grid">
            <div><strong>Archive / Project:</strong> {esc(str(f.get('asset') or '—'))}</div>
            <div><strong>File / Location:</strong> <code>{esc(str(f.get('location') or '—'))}</code></div>
            <div><strong>CWE:</strong> {esc(cwes)}</div>
            <div><strong>CVSS 4.0:</strong> {cvss_str}</div>
            <div><strong>Owner:</strong> {esc(owner_txt)}</div>
            <div><strong>Target SLA Date:</strong> {esc(sla_date)} ({sla_days}d target)</div>
            <div><strong>Correlated:</strong> {esc(corr)}</div>
          </div>
          {locs_html}
          {f"<p><strong>Description:</strong> {esc(str(f.get('description')))}</p>" if f.get('description') else ""}
          {analysis_bits}
          {poc_html}
          {ev_block}
          {f"<p><strong>Remediation:</strong> {esc(str(f.get('remediation')))}</p>" if f.get('remediation') else ""}
          {rem_extra}
          {ext_refs_html}
          <p class="muted small"><strong>Standards (related controls):</strong> {esc(refs)} &nbsp;|&nbsp; <strong>Evidence SHA-256:</strong> <code>{esc(str(f.get('evidence_hash', ''))[:24])}…</code> (full in Appendix)</p>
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

    recon = summary.get("reconciliation") or {}
    recon_html = ""
    if recon:
        recon_html = f"""
  <section class="card">
    <h2>Finding Count Reconciliation</h2>
    <table>
      <thead><tr>
        <th>Raw Detections</th><th>Engine Merged</th><th>Engine Suppressed</th>
        <th>Unique Instances</th><th>Consolidated Groups</th><th>Consolidation Merged</th>
      </tr></thead>
      <tbody><tr>
        <td>{int(recon.get('raw_detection_events', 0))}</td>
        <td>{int(recon.get('engine_merged_duplicates', 0))}</td>
        <td>{int(recon.get('engine_suppressed', 0))}</td>
        <td><strong>{int(recon.get('unique_instances', 0))}</strong></td>
        <td><strong>{int(recon.get('consolidated_groups', 0))}</strong></td>
        <td>{int(recon.get('consolidation_merged', 0))}</td>
      </tr></tbody>
    </table>
    <p class="muted small" style="margin:8px 0 0">
      <strong>Unique Instance Status Breakdown:</strong>
      Confirmed: {int(recon.get('confirmed', 0))} ·
      Potential: {int(recon.get('potential', 0))} ·
      Needs/Requires Review: {int(recon.get('requires_review', 0))} ·
      Open: {int(recon.get('open', 0))} ·
      False Positive: {int(recon.get('false_positive', 0))} ·
      Accepted Risk: {int(recon.get('accepted_risk', 0))} ·
      Suppressed: {int(recon.get('suppressed', 0))} ·
      Fixed: {int(recon.get('fixed', 0))} ·
      Informational: {int(recon.get('informational', 0))}
    </p>
  </section>"""

    # Build executive summary, top risks, scope/methodology, summary TOC, and filter bar
    scope_m = summary.get("scope_metadata") or {}
    sig_info = bundle.get("signature") or {}
    sig_badge_txt = (
        f"Signed ({esc(str(sig_info.get('algorithm')))} · key {esc(str(sig_info.get('key_id')))})"
        if sig_info.get("signed")
        else "Unsigned (set TIRSHIELD_SIGNING_KEY for HMAC-SHA256 signing)"
    )
    top_risks = [f for f in findings if str(f.get("severity")) in {"Critical", "High"}][:5]
    top_risks_html = (
        "<ol class='ho-list'>"
        + "".join(
            f"<li><a href='#finding-{findings.index(rf) + 1}'><strong>[{esc(str(rf['severity']))}]</strong> {esc(str(rf['title']))}</a> "
            f"<span class='muted'>({esc(str(rf.get('location') or rf.get('asset') or ''))})</span></li>"
            for rf in top_risks
        )
        + "</ol>"
        if top_risks
        else "<p class='muted small'>No Critical or High findings recorded.</p>"
    )
    excl_sol = scope_m.get("excluded_solution_files") or []
    scope_html = f"""
  <section class="card">
    <h2>Executive Summary, Scope &amp; Methodology</h2>
    <p><strong>Top Risks:</strong></p>
    {top_risks_html}
    <div class="meta-grid" style="margin-top:10px">
      <div><strong>Files Scanned:</strong> {int(scope_m.get('files_count') or 0) or 'See job logs'}</div>
      <div><strong>Languages:</strong> {esc(', '.join(scope_m.get('languages') or []) or 'Auto-detected')}</div>
      <div><strong>Git Commit(s):</strong> {esc(', '.join(scope_m.get('git_commits') or []) or 'N/A (non-git upload)')}</div>
      <div><strong>Git History Secrets Scan:</strong> {'Enabled' if scope_m.get('git_history_scanned') else 'Filesystem only'}</div>
      <div><strong>Offline SCA DB Updated:</strong> {esc(str(scope_m.get('osv_db_updated_at') or 'offline cache not populated'))}</div>
      <div><strong>SBOM Components:</strong> CycloneDX: {int(scope_m.get('cyclonedx_components') or 0)} · SPDX: {int(scope_m.get('spdx_packages') or 0)}</div>
      <div><strong>Dynamic Confirmation:</strong> {'Enabled (read-only allowlist)' if scope_m.get('dynamic_confirm_enabled') else 'Disabled (static-only by default)'}</div>
      <div><strong>Excluded Walkthroughs:</strong> {len(excl_sol)} solution file(s) excluded by default</div>
    </div>
    <p class="muted small" style="margin-top:8px">
      <strong>Status Definitions:</strong> <em>Confirmed</em> = validated by active/safe confirmation or unambiguous exploit path;
      <em>Potential</em> = plausible pattern/taint path requiring manual verification;
      <em>Needs/Requires Review</em> = defensive control observed or uncertain reachability;
      <em>False Positive</em> = verified non-issue; <em>Accepted Risk</em> / <em>Suppressed</em> = acknowledged/excluded with rationale.
      <strong>Limitations:</strong> Business-logic authorization, multi-step semantic abuse (e.g., coupon stacking without uniqueness constraints), and external binaries absent from PATH require manual pentester validation.
    </p>
  </section>"""

    def _fmt_cvss(val: Any) -> str:
        return f"{float(val):.1f}" if val is not None else "—"

    toc_rows = "".join(
        f"<tr><td><a href='#finding-{i}'>#{i}</a></td>"
        f"<td><span class='sev-badge' style='background:{_SEV_COLORS.get(str(f.get('severity','Info')), '#64748b')}'>{esc(str(f.get('severity','Info')))}</span></td>"
        f"<td>{_fmt_cvss(f.get('cvss_score'))}</td>"
        f"<td>{esc(str(f.get('status','')))}</td>"
        f"<td>{esc(str(f.get('confidence','') or '—'))}</td>"
        f"<td>{'Snippet' if f.get('artifact_kind') == 'doc_snippet' else ('Config' if f.get('artifact_kind') == 'config' else 'Source')}</td>"
        f"<td><a href='#finding-{i}'>{esc(str(f.get('title','')))}</a></td>"
        f"<td class='muted small'><code>{esc(str(f.get('location') or f.get('asset') or '')[:60])}</code></td></tr>"
        for i, f in enumerate(findings, 1)
    )
    toc_html = (
        f"""<section class="card">
    <h2>Findings Summary Table ({len(findings)})</h2>
    <table>
      <thead><tr><th>#</th><th>Severity</th><th>CVSS 4.0</th><th>Status</th><th>Conf</th><th>Type</th><th>Finding</th><th>Location</th></tr></thead>
      <tbody>{toc_rows}</tbody>
    </table>
  </section>"""
        if findings else ""
    )
    unique_statuses = sorted({str(f.get("status") or "") for f in findings if f.get("status")})
    status_opts = "".join(f"<option value='{esc(s)}'>{esc(s)}</option>" for s in unique_statuses)
    filter_bar_html = f"""<div class="filter-bar" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px">
      <select id="fltSev" aria-label="Filter severity"><option value="ALL">All Severities</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option><option value="Info">Info</option></select>
      <select id="fltStatus" aria-label="Filter status"><option value="ALL">All Statuses</option>{status_opts}</select>
      <input id="fltSearch" type="search" placeholder="Search title, rule, file, CWE..." style="flex:1;min-width:180px;padding:5px 8px;border:1px solid #cbd5e1;border-radius:6px">
      <span id="fltCount" class="muted small"></span>
    </div>"""

    logo_uri = _brand_logo_data_uri()
    logo_header_html = (
        f'<div class="brand-plate"><img src="{logo_uri}" alt="{esc(BRAND_NAME)}" class="report-logo"></div>'
        if logo_uri else ""
    )
    logo_footer_html = (
        f'<img src="{logo_uri}" alt="{esc(BRAND_NAME)}" style="height:22px;vertical-align:middle;margin-right:8px">'
        if logo_uri else ""
    )

    css_client = re.sub(r'["\\\r\n]', "", str(eng.get("client") or ""))
    css_eng_id = re.sub(r'["\\\r\n]', "", str(eng.get("id") or ""))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'sha256-{_FILTER_SCRIPT_CSP_HASH}'; base-uri 'none'; form-action 'none';">
<title>{esc(APP_NAME)} Report — {esc(eng['name'])}</title>
<style>
  @page {{
    size: A4;
    margin: 16mm 14mm 18mm 14mm;
    @top-right {{ content: "{esc(APP_NAME)} · {esc(css_eng_id)}"; font-size: 8pt; color: #64748b; font-family: 'Segoe UI', system-ui, sans-serif; }}
    @bottom-left {{ content: "Confidential — {esc(css_client)} · {esc(BRAND_TAGLINE)}"; font-size: 8pt; color: #64748b; font-family: 'Segoe UI', system-ui, sans-serif; }}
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
    <div class="seal">SHA-256 Provenance Seal: {esc(bundle['provenance_sha256'])} &nbsp;|&nbsp; {sig_badge_txt}</div>
  </header>

  <div class="kpis">{kpi_html}</div>

  {scope_html}

  {qa_block}

  {ai_block}

  {workflow_html}

  <section class="card">
    <h2>Severity Distribution</h2>
    {_render_severity_svg(sev_counts)}
  </section>

  {recon_html}

  {toc_html}

  <section class="card">
    <h2>Engine Orchestration Coverage</h2>
    <table>
      <thead><tr><th>Phase</th><th>Engine</th><th>Status</th><th>Worker</th><th>Duration</th><th>Findings</th><th>Notes</th></tr></thead>
      <tbody>{jobs_rows}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Consolidated Findings ({len(findings)})</h2>
    {filter_bar_html}
    {findings_html}
  </section>

  <section class="card">
    <h2>Integrity &amp; Provenance Appendix</h2>
    <p class="small muted">Full SHA-256 evidence digests for independent verification. Recompute canonical report JSON (without <code>provenance_sha256</code>) using SHA-256 to verify integrity; note a hash alone detects tampering rather than asserting signer identity.</p>
    <details>
      <summary class="small" style="cursor:pointer;font-weight:600">Show full Evidence SHA-256 digests ({len(findings)} finding(s))</summary>
      <table style="margin-top:8px">
        <thead><tr><th>#</th><th>UID / Rule</th><th>Full Evidence SHA-256</th></tr></thead>
        <tbody>{''.join(f"<tr><td>{i}</td><td><code>{esc(str(f.get('uid','')))}</code><br><span class='muted small'>{esc(str(f.get('engine_finding_id','')))}</span></td><td><code style='word-break:break-all'>{esc(str(f.get('evidence_hash','')))}</code></td></tr>" for i, f in enumerate(findings, 1))}</tbody>
      </table>
    </details>
  </section>

  <footer class="report-footer">
    {logo_footer_html}<strong>{esc(BRAND_TAGLINE)}</strong> &nbsp;·&nbsp; {esc(APP_NAME)} v{esc(APP_VERSION)}
  </footer>
</div>
<script>{_FILTER_SCRIPT}</script>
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
        "uid", "severity", "confidence", "cvss_score", "status", "lifecycle_status",
        "engine_id", "engine_finding_id", "rule_version", "fingerprint",
        "occurrence_count", "title", "category", "asset", "location", "affected_locations",
        "cwe_ids", "compliance_refs", "correlated_engines", "severity_rationale",
        "source_to_sink", "security_controls_observed", "poc_command",
        "remediation", "retest_procedure", "evidence_hash",
    ])
    for f in bundle["findings"]:
        writer.writerow([
            f["uid"], f["severity"], f.get("confidence", ""),
            f.get("cvss_score") if f.get("cvss_score") is not None else "",
            f["status"], f.get("lifecycle_status", ""),
            f["engine_id"], f.get("engine_finding_id", ""), f.get("rule_version", ""), f.get("fingerprint", ""),
            f.get("occurrence_count", 1),
            f["title"], f.get("category", ""), f.get("asset", ""), f.get("location", ""),
            ";".join(f.get("affected_locations") or []),
            ";".join(f.get("cwe_ids") or []),
            ";".join(f.get("compliance_refs") or []),
            ";".join(f.get("correlated_engines") or []),
            f.get("severity_rationale", ""), f.get("source_to_sink", ""), f.get("security_controls_observed", ""),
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
    recon = summary.get("reconciliation") or {}
    if recon:
        lines.extend([
            "## Finding Count Reconciliation",
            "",
            "| Raw Detections | Engine Merged | Engine Suppressed | Unique Instances | Consolidated Groups | Consolidation Merged |",
            "| :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| {recon.get('raw_detection_events', 0)} | {recon.get('engine_merged_duplicates', 0)} | {recon.get('engine_suppressed', 0)} | {recon.get('unique_instances', 0)} | {recon.get('consolidated_groups', 0)} | {recon.get('consolidation_merged', 0)} |",
            "",
        ])
    if summary.get("executive_ai_summary"):
        lines.extend(["## Executive Triage Brief", "", str(summary["executive_ai_summary"]), ""])
    lines.extend(["## Findings", ""])
    for idx, f in enumerate(bundle["findings"], start=1):
        occ = int(f.get("occurrence_count") or 1)
        conf_txt = f" · Confidence: {f['confidence']}" if f.get("confidence") else ""
        rv_txt = f" v{f['rule_version']}" if f.get("rule_version") else ""
        lines.append(f"### {idx}. [{f['severity']}] {f['title']} (`{f['engine_id']}`{rv_txt}){conf_txt}" + (f" · Merged {occ}x" if occ > 1 else ""))
        if f.get("location") or f.get("asset"):
            lines.append(f"- **Target / Location:** `{f.get('location') or f.get('asset')}`")
        if len(f.get("affected_locations") or []) > 1:
            lines.append("- **Affected Locations:** " + ", ".join(f"`{x}`" for x in f["affected_locations"][:20]))
        if f.get("cwe_ids"):
            lines.append(f"- **CWE:** {', '.join(f['cwe_ids'])}")
        if f.get("severity_rationale"):
            lines.append(f"- **Severity Rationale:** {f['severity_rationale']}")
        if f.get("source_to_sink"):
            lines.append(f"- **Source -> Sink:** `{f['source_to_sink']}`")
        if f.get("security_controls_observed"):
            lines.append(f"- **Security Controls Observed:** {f['security_controls_observed']}")
        if f.get("description"):
            lines.append(f"- **Description:** {f['description']}")
        if f.get("poc_command"):
            lines.append(f"- **Safe Verification PoC:** `{f['poc_command']}`")
        if f.get("poc_expected"):
            lines.append(f"- **Expected Secure Behavior:** {f['poc_expected']}")
        if f.get("remediation"):
            lines.append(f"- **Remediation:** {f['remediation']}")
        if f.get("remediation_example"):
            lines.append(f"- **Secure Code Example:** `{f['remediation_example']}`")
        if f.get("retest_procedure"):
            lines.append(f"- **Retest:** {f['retest_procedure']}")
        if f.get("references"):
            lines.append(f"- **References:** {', '.join(str(r) for r in f['references'])}")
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
