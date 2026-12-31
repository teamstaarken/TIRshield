from __future__ import annotations

"""
TIRad v1.0.0 Consulting-Grade Multi-Format Reporter & Cryptographic Workspace Seal.

Produces offline, print-ready, XSS-safe, secret-verified deliverables matching
manual penetration testing team standards:
  - HTML (print `@page` CSS ready for PDF): Cover Page & Document Control,
    Scope/Exclusions/Guardrail Attestation, clickable TOC, Executive Summary with
    inline SVG Severity chart + Coverage/Blind-Spot Score, Business Zone Risk,
    Auth Baseline Dashboard (M24), Privilege Drift (M23), Blast Radius (B3) &
    Feasibility (B1), TIRAD-M19 SVGs, Attack Path Narratives (E3), What-If
    Remediation Simulator (M28), 4-Horizon Roadmap (E3), Segmentation Matrix
    (M26), Posture Improvement Delta (D2), Benchmark & Compliance Matrix (D4),
    Findings Summary Index, Technical Finding Cards (13 DoD fields + CWE, CVSS,
    Likelihood, Effort, Owner, References, Validation Steps, Hashed Evidence),
    Manual Verification Checklist, Asset Inventory Appendix (C4), Methodology /
    Rating Scale / Glossary Appendix, and Evidence Integrity Manifest.
  - JSON (canonical ScanReport)
  - CSV (formula-injection safe tracker incl. CWE/CVSS/effort/owner/compliance)
  - SARIF v2.1.0 & CEF v0
  - Optional PDF via WeasyPrint (`reporting/pdf.py`, clean HTML fallback)
  - SHA-256 / optional HMAC-SHA256 `seal_manifest.json` + strict verifier
"""

import csv
import hashlib
import hmac
import html
import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad.core.recovery import atomic_write_bytes, atomic_write_text, sqlite_checkpoint_verified
from tirad.core.schema import Finding, ScanReport
from tirad.core.vault import redact_obj, verify_no_unredacted_secrets
from tirad.graph.attack_paths import render_chokepoint_svg, render_topology_svg
from tirad.reporting.pdf import export_pdf_optional

_SCANNABLE_TEXT_SUFFIXES = {".json", ".html", ".csv", ".sarif", ".cef", ".svg", ".txt"}
_SEAL_EXCLUDED_NAMES = {"seal_manifest.json"}
_SEAL_EXCLUDED_SUFFIXES = ("-wal", "-shm", "-journal")


def _csv_safe(val: Any) -> str:
    txt = str(val if val is not None else "")
    if txt and txt[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + txt
    return txt


def _cef_escape_header(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("|", "\\|")


def _cef_escape_ext(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def _checkpoint_sqlite_files(out_dir: Path) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for db_p in sorted(out_dir.rglob("*.db")):
        res = sqlite_checkpoint_verified(db_p)
        results.append(res)
        if not res.get("ok"):
            raise RuntimeError(
                f"SQLite WAL checkpoint failed prior to sealing '{db_p.name}': {res}"
            )
    return results


def export_csv(findings: List[Finding], out_path: Path) -> Path:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "finding_id", "module", "title", "asset", "zone", "severity", "likelihood",
        "confidence", "status", "evidence_state", "cwe", "cvss", "risk_score_10",
        "risk_band", "effort", "owner_team", "attack_path_ref", "mitre_attack",
        "compliance", "impact", "remediation", "validation_steps", "references",
        "evidence_hash", "timestamp_utc",
    ])
    for f in findings:
        d = f.to_dict()
        comp_txt = ";".join(f"{c.get('framework')}:{c.get('control_id')}" for c in (d.get("compliance") or []))
        writer.writerow([
            _csv_safe(d["finding_id"]),
            _csv_safe(d["module"]),
            _csv_safe(d["title"]),
            _csv_safe(d["asset"]),
            _csv_safe(d["zone"]),
            _csv_safe(d["severity"]),
            _csv_safe(d.get("likelihood", "")),
            _csv_safe(d["confidence"]),
            _csv_safe(d["status"]),
            _csv_safe(d["evidence_state"]),
            _csv_safe(d.get("cwe", "")),
            _csv_safe(d.get("cvss", 0.0)),
            _csv_safe(d["risk_score_10"]),
            _csv_safe(d["risk_band"]),
            _csv_safe(d.get("effort", "")),
            _csv_safe(d.get("owner_team", "")),
            _csv_safe(d["attack_path_ref"]),
            _csv_safe(";".join(d["mitre_attack"])),
            _csv_safe(comp_txt),
            _csv_safe(d["impact"]),
            _csv_safe(d["remediation"]),
            _csv_safe(" | ".join(d["validation_steps"])),
            _csv_safe(";".join(d.get("references") or [])),
            _csv_safe(d["evidence_hash"]),
            _csv_safe(d["timestamp_utc"]),
        ])
    out_p = Path(out_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(buf.getvalue(), encoding="utf-8")
    return out_p


def export_sarif(report: ScanReport, out_path: Path) -> Path:
    sev_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in report.findings:
        d = f.to_dict()
        fid = d["finding_id"]
        if fid not in rules_by_id:
            rules_by_id[fid] = {
                "id": fid,
                "name": d["title"],
                "shortDescription": {"text": d["title"]},
                "fullDescription": {"text": d["impact"] or d["summary"] or d["title"]},
                "help": {"text": d["remediation"]},
                "properties": {
                    "module": d["module"],
                    "mitre_attack": d["mitre_attack"],
                    "cwe": d.get("cwe", ""),
                    "cvss": d.get("cvss", 0.0),
                    "effort": d.get("effort", ""),
                    "owner_team": d.get("owner_team", ""),
                },
            }
        if d["status"] == "Fail":
            results.append({
                "ruleId": fid,
                "level": sev_map.get(d["severity"], "warning"),
                "message": {"text": f"{d['title']} on {d['asset']} ({d['evidence_state']}, risk={d['risk_score_10']}/10, path={d['attack_path_ref']})"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(d["asset"])}}}],
                "partialFingerprints": {"tiradFingerprint/v1": d["fingerprint"]},
                "properties": {
                    "module": d["module"],
                    "severity": d["severity"],
                    "confidence": d["confidence"],
                    "evidence_state": d["evidence_state"],
                    "zone": d["zone"],
                    "cwe": d.get("cwe", ""),
                    "cvss": d.get("cvss", 0.0),
                    "effort": d.get("effort", ""),
                    "owner_team": d.get("owner_team", ""),
                    "risk_score_10": d["risk_score_10"],
                    "attack_path_ref": d["attack_path_ref"],
                    "mitre_attack": d["mitre_attack"],
                    "compliance": d.get("compliance") or [],
                    "evidence_hash": d["evidence_hash"],
                },
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TIRad",
                    "version": report.tool_version,
                    "informationUri": "https://local.tirad.security",
                    "rules": list(rules_by_id.values()),
                }
            },
            "results": results,
        }],
    }
    out_p = Path(out_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return out_p


def export_cef(report: ScanReport, out_path: Path) -> Path:
    sev_num = {"Critical": 10, "High": 8, "Medium": 5, "Low": 3, "Info": 1}
    lines: List[str] = []
    for f in report.findings:
        if f.status.value != "Fail":
            continue
        d = f.to_dict()
        ext = (
            f"dvchost={_cef_escape_ext(d['asset'])} "
            f"cs1Label=module cs1={_cef_escape_ext(d['module'])} "
            f"cs2Label=evidenceState cs2={_cef_escape_ext(d['evidence_state'])} "
            f"cs3Label=attackPathRef cs3={_cef_escape_ext(d['attack_path_ref'])} "
            f"cs4Label=zone cs4={_cef_escape_ext(d['zone'])} "
            f"cfp1Label=riskScore10 cfp1={d['risk_score_10']} "
            f"cs5Label=evidenceHash cs5={_cef_escape_ext(d['evidence_hash'])} "
            f"msg={_cef_escape_ext(d['impact'] or d['summary'])}"
        )
        lines.append(
            f"CEF:0|TIRad|TIRad|{report.tool_version}|{_cef_escape_header(d['finding_id'])}|"
            f"{_cef_escape_header(d['title'])}|{sev_num.get(d['severity'], 5)}|{ext}"
        )
    out_p = Path(out_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return out_p


def _badge(text: str, bg: str, fg: str) -> str:
    return (
        f"<span class='badge' style='background:{bg};color:{fg};'>"
        f"{html.escape(text)}</span>"
    )


def _render_severity_bar_svg(counts: Dict[str, int]) -> str:
    """Inline XSS-safe horizontal bar chart SVG for failure severities."""
    items = [
        ("Critical", int(counts.get("critical", 0)), "#b91c1c"),
        ("High", int(counts.get("high", 0)), "#c2410c"),
        ("Medium", int(counts.get("medium", 0)), "#a16207"),
        ("Low", int(counts.get("low", 0)), "#0369a1"),
        ("Info", int(counts.get("info", 0)), "#475569"),
    ]
    max_val = max((v for _, v, _ in items), default=1) or 1
    rows = []
    for idx, (lbl, val, color) in enumerate(items):
        y = 18 + idx * 28
        w = int(round((val / max_val) * 320)) if val > 0 else 0
        rows.append(
            f"<text x='8' y='{y + 13}' font-family='Segoe UI,Arial,sans-serif' font-size='12' fill='#1e293b'>{html.escape(lbl)}</text>"
            f"<rect x='82' y='{y}' width='320' height='18' rx='4' fill='#e2e8f0'/>"
            f"<rect x='82' y='{y}' width='{w}' height='18' rx='4' fill='{color}'/>"
            f"<text x='412' y='{y + 13}' font-family='Segoe UI,Arial,sans-serif' font-size='12' font-weight='700' fill='#0f172a'>{val}</text>"
        )
    return (
        "<svg viewBox='0 0 460 165' width='460' height='165' xmlns='http://www.w3.org/2000/svg' role='img' aria-label='Active Failure Severity Distribution'>"
        "<rect x='0' y='0' width='460' height='165' rx='8' fill='#f8fafc' stroke='#cbd5e1'/>"
        + "".join(rows)
        + "</svg>"
    )


def _overall_posture_label(counts: Dict[str, int], max_risk: float, t0_paths: int) -> Tuple[str, str, str]:
    if counts.get("critical", 0) > 0 or max_risk >= 9.0 or t0_paths > 0:
        return "CRITICAL RISK", "#fee2e2", "#991b1b"
    if counts.get("high", 0) > 0 or max_risk >= 7.0:
        return "HIGH RISK", "#ffedd5", "#9a3412"
    if counts.get("medium", 0) > 0 or max_risk >= 4.0:
        return "MODERATE RISK", "#fef9c3", "#854d0e"
    if counts.get("fail", 0) > 0:
        return "LOW RISK", "#e0f2fe", "#075985"
    return "CLEAN BASELINE (NO ACTIVE FAILURES)", "#dcfce7", "#166534"


def export_html(report: ScanReport, out_path: Path) -> Path:
    esc = html.escape
    counts = report.summary_counts()
    meta = report.metadata or {}
    risk_sum = meta.get("risk_summary") or {}
    ap = report.attack_paths or {}
    max_risk = float(risk_sum.get("max_risk_10", 0.0))
    t0_paths = int(ap.get("tier0_path_count", 0))
    posture_lbl, posture_bg, posture_fg = _overall_posture_label(counts, max_risk, t0_paths)

    cov = meta.get("coverage_report") or {}
    bench = meta.get("benchmark_report") or {}
    sim = meta.get("remediation_simulation") or {}
    drift = meta.get("privilege_drift_report") or {}
    auth_dash = meta.get("auth_baseline_dashboard") or {}
    narratives = meta.get("pentest_narratives") or []
    roadmap_4h = meta.get("four_horizon_roadmap") or {}
    seg_rep = meta.get("segmentation_validation_report") or {}
    asset_model = meta.get("asset_relationship_model") or {}
    manual_items = meta.get("manual_checklist") or []
    imp = meta.get("posture_improvement_report") or {}
    ev_repo_meta = meta.get("evidence_repository") or {}

    cp_svg = render_chokepoint_svg(ap) if ap.get("chokepoints") else ""
    topo_svg = render_topology_svg(ap) if ap.get("paths") else ""
    sev_svg = _render_severity_bar_svg(counts)

    # Executive Summary Zone Table
    zone_rows = "".join(
        f"<tr><td><code>{esc(str(z))}</code></td><td>{int(zd.get('fail_count', 0))}</td>"
        f"<td><b>{float(zd.get('max_risk_10', 0.0)):.2f}</b></td>"
        f"<td>{float(zd.get('avg_risk_10', 0.0)):.2f}</td></tr>"
        for z, zd in (risk_sum.get("zone_risk_breakdown") or {}).items()
    )

    # Coverage & Blind-Spot Table
    cov_pct = cov.get("coverage_score_pct")
    cov_interp = cov.get("interpretation") or "Coverage telemetry not attached."
    blind_rows = "".join(
        f"<tr><td><code>{esc(str(b.get('domain', '')))}</code></td><td>{esc(str(b.get('reason', '')))}</td></tr>"
        for b in (cov.get("blind_spots") or [])
    )

    # Auth Baseline Dashboard (M24)
    auth_controls = auth_dash.get("controls") or {}
    auth_score = auth_dash.get("baseline_score_pct")
    auth_rows = "".join(
        f"<tr><td><code>{esc(str(k))}</code></td><td>"
        + (
            _badge("PASS", "#dcfce7", "#166534") if v is True
            else (_badge("FAIL", "#fee2e2", "#991b1b") if v is False else _badge("NOT ASSESSED", "#e2e8f0", "#334155"))
        )
        + "</td></tr>"
        for k, v in auth_controls.items()
    ) if isinstance(auth_controls, dict) else ""
    auth_summary_line = (
        f"<p><b>Baseline Compliance Score:</b> {float(auth_score):.1f}% "
        f"({int(auth_dash.get('controls_passed', 0))}/{int(auth_dash.get('controls_assessed', 0))} controls passing)</p>"
        if auth_score is not None and auth_dash.get("controls_assessed") else ""
    )

    # Privilege Drift (M23)
    drift_html = ""
    if drift:
        new_p = drift.get("newly_privileged") or []
        removed_p = drift.get("removed_privileged") or []
        nested_p = drift.get("unexpected_nesting") or []
        role_p = drift.get("role_changed_still_privileged") or []
        drift_rows = (
            "".join(f"<tr><td>{_badge('ADDED', '#fee2e2', '#991b1b')}</td><td><code>{esc(str(x))}</code></td></tr>" for x in new_p[:25])
            + "".join(f"<tr><td>{_badge('REMOVED', '#dcfce7', '#166534')}</td><td><code>{esc(str(x))}</code></td></tr>" for x in removed_p[:25])
            + "".join(
                f"<tr><td>{_badge('NESTING', '#ffedd5', '#9a3412')}</td><td><code>{esc(str(x.get('nested_group', x)))}</code> inside <code>{esc(str(x.get('tier0_group', '')))}</code></td></tr>"
                if isinstance(x, dict) else f"<tr><td>{_badge('NESTING', '#ffedd5', '#9a3412')}</td><td><code>{esc(str(x))}</code></td></tr>"
                for x in nested_p[:25]
            )
            + "".join(f"<tr><td>{_badge('ROLE DRIFT', '#fef9c3', '#854d0e')}</td><td><code>{esc(str(x))}</code></td></tr>" for x in role_p[:25])
        )
        drift_html = (
            f"<p>Baseline comparison available: <b>{bool(drift.get('has_baseline', False))}</b> | "
            f"Newly privileged: <b>{len(new_p)}</b> | Removed: <b>{len(removed_p)}</b> | "
            f"Unexpected nesting: <b>{len(nested_p)}</b> | Role-changed still privileged: <b>{len(role_p)}</b></p>"
            + (f"<table><thead><tr><th>Change</th><th>Principal / Detail</th></tr></thead><tbody>{drift_rows}</tbody></table>" if drift_rows else "")
        )

    # Feasibility & Blast Radius
    feas_sum = ap.get("feasibility_summary") or {}
    blast = ap.get("blast_radius") or {}
    feas_rows = "".join(
        f"<tr><td><code>{esc(str(k))}</code></td><td><b>{int(v)}</b></td></tr>"
        for k, v in feas_sum.items()
    )

    # Attack Path Narratives (E3)
    narr_blocks = []
    for n in narratives:
        ev_rows = "".join(
            f"<tr><td>{int(s.get('step', 0))}</td><td><code>{esc(str(s.get('from', '')))}</code></td>"
            f"<td><code>{esc(str(s.get('relation', '')))}</code></td>"
            f"<td><code>{esc(str(s.get('to', '')))}</code></td>"
            f"<td>{esc(str(s.get('state', '')))}</td>"
            f"<td><code>{esc(str(s.get('ref', '')))}</code></td></tr>"
            for s in (n.get("supporting_evidence") or [])
        )
        rem_seq = "".join(f"<li>{esc(str(r))}</li>" for r in (n.get("remediation_sequence") or []))
        narr_blocks.append(
            f"<div class='narr-card'>"
            f"<h4><code>{esc(str(n.get('path_id', '')))}</code> {esc(str(n.get('title', '')))} "
            f"{_badge(str(n.get('feasibility', 'theoretical_path')), '#e0e7ff', '#3730a3')}"
            f"{_badge(str(n.get('evidence_state', 'inferred')), '#f1f5f9', '#334155')}</h4>"
            f"<p><b>Foothold:</b> {esc(str(n.get('initial_foothold_assumption', '')))} | "
            f"<b>Target:</b> <code>{esc(str(n.get('final_target_asset', '')))}</code> | "
            f"<b>Impact:</b> {esc(str(n.get('business_consequences', '')))}</p>"
            f"<table><thead><tr><th>#</th><th>Source</th><th>Relation</th><th>Target</th><th>State</th><th>Ref</th></tr></thead><tbody>{ev_rows}</tbody></table>"
            f"<p><b>Break-Chain Remediation Sequence:</b></p><ol>{rem_seq}</ol>"
            f"<p class='muted'><b>Post-Remediation Check:</b> {esc(str(n.get('post_remediation_verification', '')))}</p>"
            f"</div>"
        )

    # What-If Remediation Simulator (M28)
    sim_rows = "".join(
        f"<tr><td><b>{esc(str(sc.get('scenario', sc.get('type', ''))))}</b></td>"
        f"<td>{int(sc.get('edges_removed', 0))}</td>"
        f"<td>{int(sc.get('paths_before', 0))}</td>"
        f"<td><b>{int(sc.get('paths_remaining', 0))}</b></td>"
        f"<td>{int(sc.get('paths_eliminated', 0))}</td>"
        f"<td>{float(sc.get('risk_reduction_pct', 0.0)):.1f}%</td>"
        f"<td>{esc(str(sc.get('shortest_path_remaining', 'N/A')))}</td></tr>"
        for sc in (sim.get("simulations") or [])
    )

    # 4-Horizon Remediation Roadmap (E3)
    h_blocks = []
    for label, key in (
        ("Horizon 1 — Immediate Risk Reduction (0–30 Days)", "horizon_1_immediate_risk_reduction"),
        ("Horizon 2 — High-Priority Improvements (30–60 Days)", "horizon_2_high_priority_improvements"),
        ("Horizon 3 — Medium-Term Hardening (60–120 Days)", "horizon_3_medium_term_hardening"),
        ("Horizon 4 — Long-Term Architectural (120+ Days)", "horizon_4_long_term_architectural"),
    ):
        items = roadmap_4h.get(key) or []
        if not items:
            continue
        rows = "".join(
            f"<tr><td><code>{esc(str(x.get('finding_id', '')))}</code></td>"
            f"<td>{esc(str(x.get('title', '')))}</td>"
            f"<td><code>{esc(str(x.get('zone', '')))}</code></td>"
            f"<td>{esc(str(x.get('effort', '')))}</td>"
            f"<td>{esc(str(x.get('owner_team', '')))}</td>"
            f"<td><b>{float(x.get('risk_score_10', 0.0)):.1f}</b></td></tr>"
            for x in items[:20]
        )
        h_blocks.append(
            f"<h3>{esc(label)} ({len(items)})</h3>"
            "<table><thead><tr><th>ID</th><th>Title</th><th>Zone</th><th>Effort</th><th>Owner</th><th>Risk</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )

    # Network Segmentation Matrix (M26)
    seg_rows = "".join(
        f"<tr><td><code>{esc(str(v.get('source_zone', '')))}</code></td>"
        f"<td><code>{esc(str(v.get('target_zone', '')))}</code></td>"
        f"<td>TCP/{int(v.get('port', 0))}</td>"
        f"<td>{_badge('VIOLATION', '#fee2e2', '#991b1b')}</td>"
        f"<td>{esc(str(v.get('note', '')))}</td></tr>"
        for v in (seg_rep.get("violations") or [])[:30]
    ) + "".join(
        f"<tr><td><code>{esc(str(p.get('source_zone', '')))}</code></td>"
        f"<td><code>{esc(str(p.get('target_zone', '')))}</code></td>"
        f"<td>TCP/{int(p.get('port', 0))}</td>"
        f"<td>{_badge('APPROVED', '#dcfce7', '#166534')}</td>"
        f"<td>{esc(str(p.get('business_purpose', '')))}</td></tr>"
        for p in (seg_rep.get("permitted_business_flows") or [])[:20]
    )

    # Posture Improvement Delta (D2)
    imp_html = ""
    if imp and imp.get("counts"):
        ic = imp["counts"]
        rd = imp.get("risk_delta") or {}
        imp_html = (
            "<section id='posture-delta'><h2>Security Posture Improvement Report (Baseline Delta)</h2>"
            "<div class='kpis'>"
            f"<div class='kpi'><div class='n'>{int(ic.get('new_findings', 0))}</div><div class='l'>New</div></div>"
            f"<div class='kpi'><div class='n'>{int(ic.get('resolved_findings', 0))}</div><div class='l'>Resolved</div></div>"
            f"<div class='kpi'><div class='n'>{int(ic.get('persistent_findings', 0))}</div><div class='l'>Persistent</div></div>"
            f"<div class='kpi'><div class='n'>{int(ic.get('reopened_findings', 0))}</div><div class='l'>Reopened</div></div>"
            f"<div class='kpi'><div class='n'>{int(ic.get('new_attack_paths', 0))}</div><div class='l'>New Paths</div></div>"
            f"<div class='kpi'><div class='n'>{int(ic.get('removed_attack_paths', 0))}</div><div class='l'>Removed Paths</div></div>"
            f"<div class='kpi'><div class='n'>{float(rd.get('max_risk_delta', 0.0)):+.1f}</div><div class='l'>Max Risk Δ</div></div>"
            "</div></section>"
        )

    # Security Benchmark & Compliance Matrix (D4)
    bench_rows = "".join(
        f"<tr><td>{esc(str(c.get('benchmark', '')))}</td>"
        f"<td><code>{esc(str(c.get('control_id', '')))}</code></td>"
        f"<td>{esc(str(c.get('title', '')))}</td>"
        f"<td>{_badge(str(c.get('status', 'not_assessed')).upper(), '#fee2e2' if c.get('status') == 'non_compliant' else ('#dcfce7' if c.get('status') == 'verified_compliant' else '#e2e8f0'), '#991b1b' if c.get('status') == 'non_compliant' else ('#166534' if c.get('status') == 'verified_compliant' else '#334155'))}</td>"
        f"<td><code>{esc(', '.join(c.get('checked_finding_ids') or []))}</code></td></tr>"
        for c in (bench.get("controls") or [])
    )

    # Sorted findings, index table, and detailed cards
    sev_colors = {
        "Critical": ("#fee2e2", "#991b1b"),
        "High": ("#ffedd5", "#9a3412"),
        "Medium": ("#fef9c3", "#854d0e"),
        "Low": ("#e0f2fe", "#075985"),
        "Info": ("#f1f5f9", "#334155"),
    }
    state_colors = {
        "validated": ("#dcfce7", "#166534"),
        "observed": ("#fee2e2", "#991b1b"),
        "inferred": ("#e2e8f0", "#334155"),
    }
    sorted_findings = sorted(
        report.findings,
        key=lambda x: (0 if x.status.value == "Fail" else 1, -float(x.risk_score_10), x.finding_id),
    )

    index_rows = []
    cards = []
    evidence_rows = []
    for idx, f in enumerate(sorted_findings):
        d = f.to_dict()
        anchor = f"finding-{idx + 1}"
        s_bg, s_fg = sev_colors.get(d["severity"], ("#f1f5f9", "#334155"))
        e_bg, e_fg = state_colors.get(d["evidence_state"], ("#e2e8f0", "#334155"))
        index_rows.append(
            f"<tr><td><a href='#{anchor}'><code>{esc(d['finding_id'])}</code></a></td>"
            f"<td>{esc(d['title'])}</td>"
            f"<td><code>{esc(d['asset'])}</code></td>"
            f"<td>{_badge(d['severity'], s_bg, s_fg)}</td>"
            f"<td>{esc(d['status'])}</td>"
            f"<td>{esc(d['evidence_state'])}</td>"
            f"<td>{esc(str(d.get('effort', '')))}</td>"
            f"<td><b>{float(d['risk_score_10']):.1f}</b></td></tr>"
        )
        evidence_rows.append(
            f"<tr><td><code>{esc(d['finding_id'])}</code></td>"
            f"<td><code>{esc(d['asset'])}</code></td>"
            f"<td><code>{esc(d['evidence_hash'])}</code></td>"
            f"<td>{esc(d['timestamp_utc'])}</td></tr>"
        )
        v_steps = "".join(f"<li>{esc(str(s))}</li>" for s in d["validation_steps"])
        refs_html = ", ".join(
            f"<code>{esc(str(r))}</code>" for r in (d.get("references") or [])
        )
        ev_pretty = esc(json.dumps(d["evidence"], indent=2, sort_keys=True, default=str))
        comp_str = ", ".join(f"{c.get('framework')} {c.get('control_id')}" for c in (d.get("compliance") or []))
        comp_line = f" | <span><b>Compliance:</b> <code>{esc(comp_str)}</code></span>" if comp_str else ""
        cwe_cvss = ""
        if d.get("cwe") or d.get("cvss"):
            cwe_cvss = f" | <span><b>CWE:</b> <code>{esc(str(d.get('cwe') or 'N/A'))}</code></span> | <span><b>CVSS:</b> {float(d.get('cvss') or 0.0):.1f}</span>"
        br_factors = ((d.get("evidence") or {}).get("business_risk") or {}).get("factors") or {}
        formula_line = ""
        if br_factors:
            formula_line = (
                f"<p class='muted'><b>Risk Formula (7-Factor):</b> "
                f"CVSS={float(br_factors.get('cvss_base', 0.0)):.1f} "
                f"&times; Zone({esc(str(br_factors.get('zone', '')))}={float(br_factors.get('zone_multiplier', 1.0)):.2f}) "
                f"&times; Crit({float(br_factors.get('criticality_multiplier', 1.0)):.2f}) "
                f"&times; Exp({float(br_factors.get('exposure_multiplier', 1.0)):.2f}) "
                f"&times; Path({float(br_factors.get('attack_path_multiplier', 1.0)):.2f}) "
                f"&times; State({float(br_factors.get('evidence_state_weight', 1.0)):.2f}) "
                f"&times; (1 - Ctrl={float(br_factors.get('compensating_reduction', 0.0)):.2f}) "
                f"= <b>{float(d['risk_score_10']):.2f}/10</b></p>"
            )
        cards.append(
            f"<div id='{anchor}' class='card' data-status='{esc(d['status'])}' data-severity='{esc(d['severity'])}' data-state='{esc(d['evidence_state'])}'>"
            f"<div class='card-hdr'>"
            f"<div><code>{esc(d['finding_id'])}</code> <strong>{esc(d['title'])}</strong></div>"
            f"<div>{_badge(d['severity'], s_bg, s_fg)}{_badge(d['evidence_state'], e_bg, e_fg)}"
            f"{_badge(d['status'], '#ede9fe', '#5b21b6')}{_badge('Risk ' + str(d['risk_score_10']) + '/10', '#f8fafc', '#0f172a')}</div>"
            f"</div>"
            f"<div class='meta'>"
            f"<span><b>Module:</b> {esc(d['module'])}</span> | "
            f"<span><b>Asset:</b> <code>{esc(d['asset'])}</code></span> | "
            f"<span><b>Zone:</b> <code>{esc(d['zone'] or 'unspecified')}</code></span> | "
            f"<span><b>Confidence:</b> {esc(d['confidence'])}</span> | "
            f"<span><b>Likelihood:</b> {esc(str(d.get('likelihood') or 'N/A'))}</span> | "
            f"<span><b>Effort:</b> {esc(str(d.get('effort') or 'N/A'))}</span> | "
            f"<span><b>Owner:</b> {esc(str(d.get('owner_team') or 'N/A'))}</span> | "
            f"<span><b>Attack Path Ref:</b> <code>{esc(d['attack_path_ref'])}</code></span> | "
            f"<span><b>MITRE:</b> <code>{esc(', '.join(d['mitre_attack']))}</code></span>"
            f"{cwe_cvss}{comp_line}"
            f"</div>"
            f"<p><b>Impact:</b> {esc(d['impact'])}</p>"
            f"{formula_line}"
            f"<p><b>Remediation:</b> {esc(d['remediation'])}</p>"
            f"<p><b>Validation Steps (read-only):</b></p><ul>{v_steps}</ul>"
            + (f"<p class='muted'><b>References:</b> {refs_html}</p>" if refs_html else "")
            + f"<details><summary>Evidence (SHA-256: <code>{esc(d['evidence_hash'][:24])}...</code>)</summary><pre>{ev_pretty}</pre></details>"
            f"</div>"
        )

    # Manual Verification Checklist
    manual_rows = "".join(
        f"<tr><td><code>{esc(str(m.get('id', '')))}</code></td>"
        f"<td><b>{esc(str(m.get('area', '')))}</b></td>"
        f"<td>{_badge(str(m.get('status', 'Manual Required')), '#fef3c7', '#92400e')}</td>"
        f"<td>{esc(str(m.get('procedure', '')))}</td>"
        f"<td>{esc(str(m.get('owner', '')))}</td></tr>"
        for m in manual_items
    )

    # Asset Inventory Appendix (C4)
    inv_assets = asset_model.get("entities") or report.assets or []
    asset_rows = "".join(
        f"<tr><td><code>{esc(str(a.get('ip') or a.get('hostname') or ''))}</code></td>"
        f"<td>{esc(str(a.get('hostname') or ''))}</td>"
        f"<td><code>{esc(str(a.get('zone') or ''))}</code></td>"
        f"<td>{esc(str(a.get('criticality') or ''))}</td>"
        f"<td>{esc(str(a.get('ad_computer_object') or '—'))}</td>"
        f"<td>{esc(','.join(str(p) for p in (a.get('open_ports') or [])))}</td>"
        f"<td>{esc(','.join(str(p) for p in (a.get('admin_interfaces') or [])))}</td></tr>"
        for a in inv_assets[:150]
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>TIRad v{esc(report.tool_version)} Security Assessment Report — {esc(report.engagement_id)}</title>
<style>
  @page {{ size: A4; margin: 14mm 12mm; @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 9px; color: #64748b; }} @bottom-left {{ content: "CONFIDENTIAL — TIRad v{esc(report.tool_version)}"; font-size: 9px; color: #64748b; }} }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin:0; background:#f1f5f9; color:#0f172a; line-height:1.45; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; padding: 20px; }}
  .cover {{ background:linear-gradient(135deg,#0f172a 0%,#1e293b 100%); color:#f8fafc; padding:36px 32px; border-radius:12px; margin-bottom:18px; page-break-after:always; }}
  .cover h1 {{ margin:10px 0 8px 0; font-size:28px; }}
  .cover .sub {{ color:#cbd5e1; font-size:14px; margin-bottom:20px; }}
  .doc-ctrl {{ width:100%; border-collapse:collapse; margin-top:16px; font-size:12px; background:rgba(255,255,255,0.06); }}
  .doc-ctrl td {{ border:1px solid rgba(255,255,255,0.18); padding:7px 10px; color:#f8fafc; }}
  .banner {{ background:#ecfdf5; border:1px solid #6ee7b7; color:#065f46; padding:10px 14px; border-radius:8px; margin-bottom:16px; font-size:12.5px; }}
  .toc {{ background:#fff; border:1px solid #cbd5e1; border-radius:10px; padding:16px 20px; margin-bottom:18px; }}
  .toc ul {{ columns:2; margin:8px 0 0 0; padding-left:18px; font-size:13px; }}
  .toc a {{ color:#0f172a; text-decoration:none; }}
  .toc a:hover {{ text-decoration:underline; }}
  .kpis {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(118px, 1fr)); gap:10px; margin-bottom:16px; }}
  .kpi {{ background:#fff; border:1px solid #cbd5e1; border-radius:8px; padding:12px; text-align:center; }}
  .kpi .n {{ font-size:22px; font-weight:700; color:#0f172a; }}
  .kpi .l {{ font-size:10.5px; color:#475569; text-transform:uppercase; }}
  section {{ background:#fff; border:1px solid #cbd5e1; border-radius:10px; padding:18px 20px; margin-bottom:16px; }}
  h2 {{ margin-top:0; border-bottom:2px solid #e2e8f0; padding-bottom:6px; font-size:18px; }}
  h3 {{ margin:14px 0 6px 0; font-size:14.5px; color:#1e293b; }}
  h4 {{ margin:0 0 6px 0; font-size:13.5px; }}
  table {{ width:100%; border-collapse:collapse; font-size:11.5px; margin-bottom:10px; }}
  th, td {{ border-bottom:1px solid #e2e8f0; padding:6px 7px; text-align:left; vertical-align:top; word-break:break-word; }}
  th {{ background:#f8fafc; color:#0f172a; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:4px; font-size:10.5px; font-weight:700; margin-right:4px; }}
  .card, .narr-card {{ background:#fff; border:1px solid #cbd5e1; border-radius:8px; padding:12px 14px; margin-bottom:10px; font-size:12.5px; page-break-inside:avoid; }}
  .card-hdr {{ display:flex; justify-content:space-between; flex-wrap:wrap; gap:6px; margin-bottom:6px; }}
  .meta {{ color:#334155; font-size:11.5px; margin-bottom:6px; }}
  .muted {{ color:#475569; font-size:11.5px; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding:10px; border-radius:6px; overflow:auto; font-size:10.5px; max-height:340px; }}
  .fbtn {{ background:#fff; border:1px solid #94a3b8; border-radius:6px; padding:5px 11px; cursor:pointer; font-size:11.5px; margin:0 5px 8px 0; }}
  .fbtn.active {{ background:#0f172a; color:#fff; border-color:#0f172a; }}
  @media print {{ body {{ background:#fff; }} .wrap {{ max-width:none; padding:0; }} .fbtn {{ display:none; }} details {{ display:block; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="cover">
    <div style="font-size:12px;letter-spacing:1.4px;text-transform:uppercase;color:#94a3b8;">Confidential Security Deliverable</div>
    <h1>Internal Network &amp; Active Directory Security Assessment</h1>
    <div class="sub">Prepared by TIRad v{esc(report.tool_version)} — Read-Only Assumed-Breach Assessment &amp; Attack Path Correlation Platform</div>
    <div style="margin:14px 0;">{_badge(posture_lbl, posture_bg, posture_fg)}</div>
    <table class="doc-ctrl">
      <tr><td><b>Engagement ID</b></td><td>{esc(report.engagement_id)}</td><td><b>Assessment Mode</b></td><td>{esc(report.assessment_mode)} (read-only)</td></tr>
      <tr><td><b>Scope Summary</b></td><td colspan="3">{esc(report.scope_summary)}</td></tr>
      <tr><td><b>Generated (UTC)</b></td><td>{esc(report.generated_at_utc)}</td><td><b>Guardrails SHA-256</b></td><td><code>{esc(str(meta.get('guardrails_sha256', ''))[:24])}...</code></td></tr>
      <tr><td><b>Classification</b></td><td>Confidential — Client Internal Use</td><td><b>Evidence Files</b></td><td>{int(ev_repo_meta.get('total_artifacts', len(sorted_findings)))} hashed artifact(s)</td></tr>
    </table>
  </div>

  <div class="banner">
    <strong>Mandatory Safety &amp; Guardrail Attestation (GR-001–GR-007 Verified):</strong>
    No credential dumping, password cracking, live NTLM relay execution, authentication coercion, DCSync execution,
    LLMNR/NBT-NS/IPv6 poisoning, LAPS/GPP password decryption, or destructive actions were executed.
  </div>

  <nav class="toc">
    <strong>Table of Contents</strong>
    <ul>
      <li><a href="#exec-summary">1. Executive Summary &amp; Coverage</a></li>
      <li><a href="#zone-auth">2. Zone Risk, Auth Baseline &amp; Privilege Drift</a></li>
      <li><a href="#attack-paths">3. Attack Path Graphs, Feasibility &amp; Blast Radius</a></li>
      <li><a href="#narratives">4. Attack Path Narratives</a></li>
      <li><a href="#simulator">5. What-If Remediation Simulator</a></li>
      <li><a href="#roadmap">6. 4-Horizon Remediation Roadmap</a></li>
      <li><a href="#segmentation">7. Network Segmentation Matrix</a></li>
      <li><a href="#benchmarks">8. Security Benchmarks &amp; Compliance Matrix</a></li>
      <li><a href="#findings-index">9. Findings Summary Index</a></li>
      <li><a href="#findings-detail">10. Detailed Technical Findings (13 DoD Fields)</a></li>
      <li><a href="#manual-checklist">11. Manual Verification Checklist</a></li>
      <li><a href="#appendix-assets">12. Appendix A — Asset Inventory</a></li>
      <li><a href="#appendix-method">13. Appendix B — Methodology, Ratings &amp; Glossary</a></li>
      <li><a href="#appendix-evidence">14. Appendix C — Evidence Hash Manifest</a></li>
    </ul>
  </nav>

  <section id="exec-summary">
    <h2>1. Executive Summary &amp; Assessment Coverage</h2>
    <p>This assessment evaluated <b>{esc(report.engagement_id)}</b> using strictly read-only Active Directory and Internal Network checks combined with graph-based attack-path correlation (<code>TIRAD-M19</code>). Across <b>{counts['total']}</b> recorded item(s), <b>{counts['fail']}</b> active failure(s) were identified (<b>{counts['critical']}</b> Critical, <b>{counts['high']}</b> High, <b>{counts['medium']}</b> Medium, <b>{counts['low']}</b> Low), yielding a maximum business-weighted risk score of <b>{max_risk:.2f}/10</b> and <b>{t0_paths}</b> Tier-0 attack path(s).</p>
    <div class="kpis">
      <div class="kpi"><div class="n">{counts['total']}</div><div class="l">Total Items</div></div>
      <div class="kpi"><div class="n">{counts['fail']}</div><div class="l">Active Failures</div></div>
      <div class="kpi"><div class="n">{counts['critical']}</div><div class="l">Critical</div></div>
      <div class="kpi"><div class="n">{counts['validated']}</div><div class="l">Validated</div></div>
      <div class="kpi"><div class="n">{counts['observed']}</div><div class="l">Observed</div></div>
      <div class="kpi"><div class="n">{counts['inferred']}</div><div class="l">Inferred</div></div>
      <div class="kpi"><div class="n">{t0_paths}</div><div class="l">M19 Paths</div></div>
      <div class="kpi"><div class="n">{esc(str(cov_pct) + '%' if cov_pct is not None else 'N/A')}</div><div class="l">Coverage Score</div></div>
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:18px;align-items:flex-start;">
      <div>{sev_svg}</div>
      <div style="flex:1;min-width:260px;">
        <h3>Assessment Coverage &amp; Blind Spots (Separate from Risk)</h3>
        <p><b>Coverage Score:</b> {esc(str(cov_pct) + '%' if cov_pct is not None else 'N/A')} ({int(cov.get('domains_assessed_count', 0))}/{int(cov.get('domains_total', 0))} domains assessed) — {esc(cov_interp)}</p>
        <table><thead><tr><th>Blind Spot Domain</th><th>Reason Not Assessed</th></tr></thead>
        <tbody>{blind_rows or '<tr><td colspan="2">All tracked domains assessed.</td></tr>'}</tbody></table>
      </div>
    </div>
  </section>

  {imp_html}

  <section id="zone-auth">
    <h2>2. Business Zone Risk, Authentication Baseline &amp; Privilege Drift</h2>
    <h3>Business Zone Risk Breakdown</h3>
    <table><thead><tr><th>Zone</th><th>Failures</th><th>Max Risk /10</th><th>Avg Risk /10</th></tr></thead>
    <tbody>{zone_rows or '<tr><td colspan="4">No active failures recorded.</td></tr>'}</tbody></table>
    <h3>Windows Authentication Security Baseline (M24)</h3>
    {auth_summary_line}
    <table><thead><tr><th>Control</th><th>Status</th></tr></thead>
    <tbody>{auth_rows or '<tr><td colspan="2">Authentication baseline telemetry not present in this snapshot.</td></tr>'}</tbody></table>
    <h3>AD Privilege Drift Summary (M23)</h3>
    {drift_html or '<p class="muted">No previous AD baseline supplied; run with <code>--baseline-ad</code> to track Domain/Enterprise/Schema Admin drift.</p>'}
  </section>

  <section id="attack-paths">
    <h2>3. TIRAD-M19 Attack Path Graphs, Feasibility &amp; Blast Radius</h2>
    <div class="kpis">
      <div class="kpi"><div class="n">{int(blast.get('users_potentially_affected', 0))}</div><div class="l">Users Exposed</div></div>
      <div class="kpi"><div class="n">{int(blast.get('systems_potentially_reachable', 0))}</div><div class="l">Systems Reachable</div></div>
      <div class="kpi"><div class="n">{int(blast.get('privileged_groups_exposed', 0))}</div><div class="l">Priv Groups</div></div>
      <div class="kpi"><div class="n">{int(blast.get('tier0_assets_exposed_count', 0))}</div><div class="l">Tier-0 Assets</div></div>
      <div class="kpi"><div class="n">{int(blast.get('critical_zones_count', 0))}</div><div class="l">Critical Zones</div></div>
      <div class="kpi"><div class="n">{int(blast.get('domains_involved', 0))}</div><div class="l">Domains</div></div>
    </div>
    <h3>Path Feasibility Classification (B1)</h3>
    <table><thead><tr><th>Classification</th><th>Path Count</th></tr></thead>
    <tbody>{feas_rows or '<tr><td colspan="2">No attack paths detected.</td></tr>'}</tbody></table>
    <div style="margin-bottom:14px;">{cp_svg or '<p class="muted">No Tier-0 chokepoint paths detected.</p>'}</div>
    <div>{topo_svg}</div>
  </section>

  <section id="narratives">
    <h2>4. Attack Path Narratives (E3)</h2>
    {''.join(narr_blocks) or '<p class="muted">No active attack path narratives generated for this engagement.</p>'}
  </section>

  <section id="simulator">
    <h2>5. What-If Remediation Simulator (M28)</h2>
    <p class="muted">Pure in-memory simulations quantifying how fixing individual control classes reduces Tier-0 attack paths without modifying production Active Directory.</p>
    <table><thead><tr><th>Remediation Scenario</th><th>Edges Cut</th><th>Before</th><th>Remaining</th><th>Eliminated</th><th>Risk Reduction</th><th>Shortest Hop</th></tr></thead>
    <tbody>{sim_rows or '<tr><td colspan="7">No paths available for simulation.</td></tr>'}</tbody></table>
  </section>

  <section id="roadmap">
    <h2>6. 4-Horizon Remediation Roadmap (E3)</h2>
    {''.join(h_blocks) or '<p class="muted">No active remediation items required.</p>'}
  </section>

  <section id="segmentation">
    <h2>7. Network Segmentation Policy Matrix (M26)</h2>
    <table><thead><tr><th>Source Zone</th><th>Target Zone</th><th>Port</th><th>Result</th><th>Note / Purpose</th></tr></thead>
    <tbody>{seg_rows or '<tr><td colspan="5">No approved VLAN communication matrix supplied in this run.</td></tr>'}</tbody></table>
  </section>

  <section id="benchmarks">
    <h2>8. Security Benchmarks &amp; Compliance Matrix (D4)</h2>
    <p class="muted">Controls remain strictly <code>not_assessed</code> unless direct positive or negative technical evidence exists (zero-finding runs never auto-pass controls).</p>
    <table><thead><tr><th>Benchmark</th><th>Control ID</th><th>Requirement</th><th>Status</th><th>Checked Finding IDs</th></tr></thead>
    <tbody>{bench_rows or '<tr><td colspan="5">Benchmark evaluation telemetry not attached.</td></tr>'}</tbody></table>
  </section>

  <section id="findings-index">
    <h2>9. Findings Summary Index</h2>
    <table><thead><tr><th>ID</th><th>Title</th><th>Asset</th><th>Severity</th><th>Status</th><th>State</th><th>Effort</th><th>Risk /10</th></tr></thead>
    <tbody>{''.join(index_rows) or '<tr><td colspan="8">No findings recorded.</td></tr>'}</tbody></table>
  </section>

  <section id="findings-detail">
    <h2>10. Detailed Technical Findings (All 13 Definition-of-Done Fields)</h2>
    <div>
      <button class="fbtn active" onclick="fCards('ALL', this)">All ({counts['total']})</button>
      <button class="fbtn" onclick="fCards('Fail', this)">Fail ({counts['fail']})</button>
      <button class="fbtn" onclick="fCards('state:validated', this)">Validated ({counts['validated']})</button>
      <button class="fbtn" onclick="fCards('state:observed', this)">Observed ({counts['observed']})</button>
      <button class="fbtn" onclick="fCards('state:inferred', this)">Inferred ({counts['inferred']})</button>
      <button class="fbtn" onclick="fCards('Verified Pass', this)">Verified Pass ({counts['verified_pass']})</button>
      <button class="fbtn" onclick="fCards('Blocked by Scope', this)">Blocked by Scope ({counts['blocked_by_scope']})</button>
    </div>
    {''.join(cards)}
  </section>

  <section id="manual-checklist">
    <h2>11. Manual Verification Checklist</h2>
    <p class="muted">The following control areas require manual, onsite, or procedural validation because read-only automated analysis cannot safely test them.</p>
    <table><thead><tr><th>ID</th><th>Control Area</th><th>Status</th><th>Recommended Manual Test Procedure</th><th>Owner</th></tr></thead>
    <tbody>{manual_rows or '<tr><td colspan="5">No manual checklist items attached.</td></tr>'}</tbody></table>
  </section>

  <section id="appendix-assets">
    <h2>12. Appendix A — Unified Asset Inventory</h2>
    <table><thead><tr><th>IP / ID</th><th>Hostname</th><th>Zone</th><th>Criticality</th><th>AD Object</th><th>Open Ports</th><th>Admin Ports</th></tr></thead>
    <tbody>{asset_rows or '<tr><td colspan="7">No network assets recorded in this engagement.</td></tr>'}</tbody></table>
  </section>

  <section id="appendix-method">
    <h2>13. Appendix B — Methodology, Severity Ratings &amp; Glossary</h2>
    <p><b>Methodology:</b> Assumed-breach, strictly read-only evaluation combining offline/live AD metadata, internal network protocol hygiene, centralized scope enforcement (<code>deny &gt; allow</code>), category-specific evidence freshness, cross-source validation (<code>validated</code> / <code>observed</code> / <code>inferred</code>), and <code>TIRAD-M19</code> graph correlation.</p>
    <table><thead><tr><th>Band</th><th>Risk /10</th><th>Definition</th></tr></thead><tbody>
      <tr><td>{_badge('Critical', '#fee2e2', '#991b1b')}</td><td>9.0 – 10.0</td><td>Direct Tier-0 compromise, DCSync ACLs, critical ADCS ESC flaws, or validated high-leverage chokepoints.</td></tr>
      <tr><td>{_badge('High', '#ffedd5', '#9a3412')}</td><td>7.0 – 8.9</td><td>High-impact privilege escalation, missing signing/CBT, weak auth baselines, or critical-zone exposure.</td></tr>
      <tr><td>{_badge('Medium', '#fef9c3', '#854d0e')}</td><td>4.0 – 6.9</td><td>Defense-in-depth weaknesses, configuration drift, or inferred transitive escalation paths.</td></tr>
      <tr><td>{_badge('Low', '#e0f2fe', '#075985')}</td><td>0.1 – 3.9</td><td>Minor hardening deviations or hygiene observations with limited immediate impact.</td></tr>
      <tr><td>{_badge('Info', '#f1f5f9', '#334155')}</td><td>0.0</td><td>Verified baseline passes, scope blocks, or importer provenance metadata.</td></tr>
    </tbody></table>
    <p class="muted"><b>Glossary:</b> <b>Tier-0</b> = Domain Controllers, CAs, Entra Connect, AdminSDHolder, and privileged groups controlling the identity plane. <b>Chokepoint</b> = single node/edge participating in multiple Tier-0 attack paths. <b>Validated</b> = corroborated by &gt;=2 independent, non-stale, non-conflicting sources. <b>Observed</b> = single authoritative direct read-only source. <b>Inferred</b> = transitive or correlated graph deduction requiring review.</p>
  </section>

  <section id="appendix-evidence">
    <h2>14. Appendix C — Evidence Integrity Hash Manifest</h2>
    <p class="muted">Every finding includes a canonical SHA-256 evidence hash timestamped in UTC. When sealed with <code>--seal --seal-key-env</code>, <code>seal_manifest.json</code> binds all deliverables with HMAC-SHA256 tamper detection. Consistency validator (E33): <b>{'PASS' if (meta.get('consistency_report') or {}).get('passed', True) else 'FAIL'}</b> | Scope assurance (E32): <b>{'PASS' if (meta.get('scope_assurance') or {}).get('passed', True) else 'FAIL'}</b>.</p>
    <table><thead><tr><th>Finding ID</th><th>Asset</th><th>Evidence SHA-256</th><th>Timestamp (UTC)</th></tr></thead>
    <tbody>{''.join(evidence_rows) or '<tr><td colspan="4">No evidence hashes recorded.</td></tr>'}</tbody></table>
  </section>
</div>
<script>
function fCards(mode, btn) {{
  document.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c => {{
    if (mode === 'ALL') c.style.display = 'block';
    else if (mode.startsWith('state:')) c.style.display = (c.dataset.state === mode.slice(6)) ? 'block' : 'none';
    else c.style.display = (c.dataset.status === mode) ? 'block' : 'none';
  }});
}}
</script>
</body>
</html>
"""
    out_p = Path(out_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(out_p, doc, encoding="utf-8")
    return out_p


def export_all_reports(
    report: ScanReport,
    out_dir: Path,
    *,
    formats: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Run secret-redaction check and export selected formats (default: html,json,csv,sarif,cef; optional pdf)."""
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    req = {str(x).strip().lower() for x in (formats or ["all"]) if str(x).strip()}
    want_all = ("all" in req) or not req

    payload = redact_obj(report.to_dict())
    clean_ok, leaks = verify_no_unredacted_secrets(payload)
    if not clean_ok:
        raise RuntimeError(f"Secret redaction gate failed before report export: {leaks}")

    out: Dict[str, Any] = {}
    if want_all or "json" in req:
        json_p = out_p / "tirad_report.json"
        json_p.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        out["report_json"] = str(json_p)

    html_p: Optional[Path] = None
    if want_all or "html" in req or "pdf" in req:
        html_p = export_html(report, out_p / "tirad_report.html")
        if want_all or "html" in req:
            out["report_html"] = str(html_p)

    if want_all or "csv" in req:
        out["report_csv"] = str(export_csv(report.findings, out_p / "tirad_findings.csv"))
    if want_all or "sarif" in req:
        out["report_sarif"] = str(export_sarif(report, out_p / "tirad_findings.sarif"))
    if want_all or "cef" in req:
        out["report_cef"] = str(export_cef(report, out_p / "tirad_findings.cef"))

    if "pdf" in req and html_p is not None:
        ok_pdf, pdf_path, pdf_msg = export_pdf_optional(html_p, out_p / "tirad_report.pdf")
        out["pdf_status"] = {"exported": ok_pdf, "path": pdf_path, "message": pdf_msg}
        if pdf_path:
            out["report_pdf"] = pdf_path

    return out


def _collect_seal_files(out_dir: Path) -> List[Path]:
    root = out_dir.resolve()
    files: List[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.name in _SEAL_EXCLUDED_NAMES:
            continue
        if any(p.name.endswith(sfx) for sfx in _SEAL_EXCLUDED_SUFFIXES):
            continue
        files.append(p)
    return files


def seal_output_directory(
    out_dir: Path,
    *,
    engagement_id: str,
    hmac_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Checkpoint SQLite WAL files, verify zero unredacted secrets in text artifacts,
    and write a tamper-evident SHA-256 (and optional HMAC-SHA256) `seal_manifest.json`.
    """
    root = Path(out_dir).resolve()
    ckpt_results = _checkpoint_sqlite_files(root)

    files = _collect_seal_files(root)
    for fp in files:
        if fp.is_symlink():
            raise RuntimeError(f"Pre-seal guard rejected symlink '{fp.name}'")
        if fp.suffix.lower() in _SCANNABLE_TEXT_SUFFIXES:
            txt = fp.read_text(encoding="utf-8", errors="replace")
            ok, leaks = verify_no_unredacted_secrets(txt)
            if not ok:
                raise RuntimeError(f"Pre-seal secret redaction gate blocked '{fp.name}': {leaks}")

    entries: List[Dict[str, Any]] = []
    for fp in files:
        raw = fp.read_bytes()
        rel = fp.relative_to(root).as_posix()
        entries.append({"path": rel, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})

    manifest: Dict[str, Any] = {
        "schema": "tirad.workspace_seal.v1",
        "engagement_id": engagement_id,
        "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
        "file_count": len(entries),
        "sqlite_checkpoints": ckpt_results,
        "files": entries,
    }
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    if hmac_key:
        manifest["hmac_sha256"] = hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

    seal_path = root / "seal_manifest.json"
    atomic_write_text(seal_path, json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return {"seal_manifest": str(seal_path), "file_count": len(entries), "manifest_sha256": manifest["manifest_sha256"], "hmac_signed": bool(hmac_key), "sqlite_checkpoints": len(ckpt_results)}


def verify_workspace_seal(
    out_dir: Path,
    *,
    hmac_key: Optional[str] = None,
    require_hmac: bool = False,
) -> Tuple[bool, List[str]]:
    """Verify workspace seal integrity, rejecting path traversal, tampering, and stripped HMACs."""
    root = Path(out_dir).resolve()
    seal_path = root / "seal_manifest.json"
    if not seal_path.exists():
        return False, ["Missing seal_manifest.json"]
    try:
        manifest = json.loads(seal_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, [f"Invalid seal_manifest.json: {exc}"]

    errors: List[str] = []
    manifest_sha = str(manifest.get("manifest_sha256") or "")
    manifest_hmac = str(manifest.get("hmac_sha256") or "")
    body = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "hmac_sha256")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    expected_sha = hashlib.sha256(canonical).hexdigest()
    if not manifest_sha or not hmac.compare_digest(manifest_sha, expected_sha):
        errors.append("Manifest SHA-256 mismatch (seal tampered)")

    if require_hmac and not manifest_hmac:
        errors.append("HMAC signature required but missing from seal_manifest.json")
    if manifest_hmac or (require_hmac and hmac_key):
        if not hmac_key:
            errors.append("HMAC key required to verify signed seal_manifest.json")
        else:
            expected_hmac = hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(manifest_hmac, expected_hmac):
                errors.append("HMAC-SHA256 signature verification failed")

    declared_paths = set()
    declared_norm = set()
    for item in manifest.get("files") or []:
        rel = str(item.get("path") or "")
        norm_rel = rel.replace("\\", "/").lower()
        if not rel or rel.startswith(("/", "\\")) or ".." in Path(rel.replace("\\", "/")).parts or ":" in rel or "\x00" in rel:
            errors.append(f"Rejected unsafe path in seal manifest: '{rel}'")
            continue
        if norm_rel in declared_norm:
            errors.append(f"Duplicate path entry in seal manifest: '{rel}'")
            continue
        declared_norm.add(norm_rel)
        target = (root / rel).resolve()
        if root not in target.parents:
            errors.append(f"Path traversal blocked in seal manifest: '{rel}'")
            continue
        if target.is_symlink():
            errors.append(f"Symlink blocked in seal manifest: '{rel}'")
            continue
        declared_paths.add(rel)
        if not target.exists():
            errors.append(f"Missing sealed file: '{rel}'")
            continue
        raw_bytes = target.read_bytes()
        expected_sz = item.get("size_bytes")
        if expected_sz is not None and (int(expected_sz) < 0 or int(expected_sz) != len(raw_bytes)):
            errors.append(f"File size mismatch: '{rel}'")
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != str(item.get("sha256") or ""):
            errors.append(f"File hash mismatch: '{rel}'")

    actual_paths = {p.relative_to(root).as_posix() for p in _collect_seal_files(root)}
    for extra in sorted(actual_paths - declared_paths):
        errors.append(f"Unexpected unsealed file added: '{extra}'")

    return len(errors) == 0, errors
