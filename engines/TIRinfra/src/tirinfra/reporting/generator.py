"""Report generation orchestrator covering all 17 SOW sections + evidence manifest (M17)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from tirinfra.analysis.remediation import RemediationManager
from tirinfra.core.audit import AuditLogger
from tirinfra.core.config import RuntimePaths
from tirinfra.core.db import Database
from tirinfra.core.enums import Severity
from tirinfra.core.models import utc_iso
from tirinfra.intel.store import IntelStore
from tirinfra.reporting.html_pdf import render_html_report, render_pdf_report
from tirinfra.reporting.tabular import export_findings_csv, export_report_json, export_report_xlsx

SUPPORTED_FORMATS = ("html", "pdf", "xlsx", "csv", "json")


def build_report_context(db: Database, paths: RuntimePaths, engagement_id: str) -> dict[str, Any]:
    engagement = db.get_engagement(engagement_id)
    if not engagement:
        raise KeyError(f"Engagement not found: {engagement_id}")

    assets = db.list_assets(engagement_id)
    findings = db.list_findings(engagement_id)
    violations = db.list_segmentation_violations(engagement_id)
    attack_paths = db.list_attack_paths(engagement_id)
    rem_summary = RemediationManager(db).summarize(engagement_id)
    intel_status = IntelStore(paths, db).status()
    audit_ok, audit_count, audit_msg = AuditLogger(db).verify_chain()
    execs = db.list_check_executions(engagement_id, limit=500)
    skipped_checks = [e.model_dump(mode="json") for e in execs if e.outcome == "skipped"]

    by_sev = {s.value: 0 for s in Severity}
    for f in findings:
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
    by_cat = dict(Counter(a.device_category.value for a in assets).most_common())
    vlans = {a.vlan for a in assets if a.vlan}
    mgmt_ports = {22, 23, 80, 161, 443, 623, 3389, 4370, 4444, 5900, 8000, 8006, 8443, 10443, 37777}
    exposed_mgmt = sum(sum(1 for s in a.services if s.port in mgmt_ports) for a in assets)
    evidence_count = sum(len(f.evidence) for f in findings)

    return {
        "generated_at": utc_iso(),
        "engagement": engagement.model_dump(mode="json"),
        "assets": [a.model_dump(mode="json") for a in assets],
        "findings": [f.model_dump(mode="json") for f in findings],
        "violations": [v.model_dump(mode="json") for v in violations],
        "attack_paths": [p.model_dump(mode="json") for p in attack_paths],
        "summary": {
            "total_assets": len(assets),
            "total_findings": len(findings),
            "vlan_count": len(vlans),
            "by_severity": by_sev,
            "by_category": by_cat,
            "kev_count": sum(1 for f in findings if f.kev_listed),
            "ot_protected_count": sum(1 for a in assets if a.ot_protected),
            "excluded_count": sum(1 for a in assets if a.excluded),
            "unknown_count": sum(1 for a in assets if a.device_category.value == "unknown"),
            "exposed_mgmt_ports": exposed_mgmt,
            "evidence_count": evidence_count,
        },
        "remediation_summary": rem_summary,
        "intel_status": intel_status,
        "audit_status": f"{'INTACT' if audit_ok else 'TAMPERED'} ({audit_count} events — {audit_msg})",
        "skipped_checks": skipped_checks,
        "_models": {
            "engagement": engagement,
            "assets": assets,
            "findings": findings,
            "violations": violations,
            "attack_paths": attack_paths,
        },
    }


def generate_reports(
    db: Database,
    paths: RuntimePaths,
    engagement_id: str,
    formats: list[str],
    output_dir: Path | None = None,
) -> dict[str, Path]:
    """Generate requested report formats plus SHA-256 evidence_manifest.json."""
    out_dir = output_dir or (paths.engagement_dir(engagement_id) / "reports")
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = build_report_context(db, paths, engagement_id)
    models = ctx.pop("_models")

    # Always write immutable evidence manifest (SHA-256 chain of custody)
    ev_manifest = [
        {
            "finding_id": f.finding_id,
            "evidence_id": e.evidence_id,
            "evidence_type": e.evidence_type,
            "sha256": e.sha256,
            "collected_at_utc": e.collected_at_utc,
            "collector_version": e.collector_version,
            "rule_version": e.rule_version,
            "redacted": e.redacted,
        }
        for f in models["findings"]
        for e in f.evidence
    ]
    manifest_path = out_dir / "evidence_manifest.json"
    manifest_path.write_text(json.dumps(ev_manifest, indent=2), encoding="utf-8")

    generated: dict[str, Path] = {"evidence_manifest": manifest_path}
    for fmt in formats:
        fmt_l = fmt.lower().strip()
        if fmt_l == "html":
            generated["html"] = render_html_report(ctx, out_dir / f"{engagement_id}_report.html")
        elif fmt_l == "pdf":
            generated["pdf"] = render_pdf_report(ctx, out_dir / f"{engagement_id}_report.pdf")
        elif fmt_l in {"xlsx", "excel"}:
            generated["xlsx"] = export_report_xlsx(
                models["engagement"],
                models["assets"],
                models["findings"],
                models["violations"],
                models["attack_paths"],
                ctx["summary"],
                out_dir / f"{engagement_id}_report.xlsx",
            )
        elif fmt_l == "csv":
            generated["csv"] = export_findings_csv(models["findings"], out_dir / f"{engagement_id}_findings.csv")
        elif fmt_l == "json":
            generated["json"] = export_report_json(ctx, out_dir / f"{engagement_id}_report.json")
        else:
            raise ValueError(f"Unsupported report format {fmt!r}. Supported: {SUPPORTED_FORMATS}")
    return generated
