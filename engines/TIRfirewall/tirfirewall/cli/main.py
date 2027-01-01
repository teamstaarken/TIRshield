"""TIRfirewall Command-Line Interface (Typer + Rich).

Offline-first, read-only multi-vendor firewall security assessment platform.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from tirfirewall import __product__, __vendor__, __version__
from tirfirewall.adapters.registry import VENDOR_CAPABILITY_MATRIX
from tirfirewall.core.config import AppConfig, BrandingConfig
from tirfirewall.core.constants import (
    BaselineProfile,
    ControlStatus,
    FindingStatus,
    Severity,
    ValidationStatus,
)
from tirfirewall.core.orchestrator import AssessmentOrchestrator
from tirfirewall.core.posture import analyze_fleet_posture
from tirfirewall.core.trend import compute_engagement_trend
from tirfirewall.database.connection import (
    backup_db,
    check_db_integrity,
    connect_db,
    find_interrupted_assessments,
)
from tirfirewall.database.repository import TIRRepository
from tirfirewall.engagement.manager import EngagementManager
from tirfirewall.engines.access_request.engine import AccessRequestManager
from tirfirewall.engines.app_map.engine import build_application_connectivity_map
from tirfirewall.engines.assurance.engine import run_continuous_assurance
from tirfirewall.engines.change_designer.engine import design_change_for_request
from tirfirewall.engines.change_verify.engine import verify_network_change
from tirfirewall.engines.collection.manager import CollectionJob, plan_or_execute_collection
from tirfirewall.engines.drift.engine import compute_config_drift
from tirfirewall.engines.guided.engine import GUIDED_STEPS, translate_error_plain_language
from tirfirewall.engines.hybrid.coverage import evaluate_hybrid_coverage
from tirfirewall.engines.hygiene.engine import analyze_hygiene
from tirfirewall.engines.manual.engine import ManualAssessmentEngine
from tirfirewall.engines.optimization.workbench import build_optimization_workbench
from tirfirewall.engines.ownership.engine import RuleOwnershipManager
from tirfirewall.engines.policy_intel.engine import evaluate_normalization_intelligence
from tirfirewall.engines.policy_repo.engine import UnifiedPolicyRepository
from tirfirewall.engines.policy_search.engine import search_policies
from tirfirewall.engines.prechange.workflow import PreChangeWorkflow
from tirfirewall.engines.recertification.engine import RecertificationManager
from tirfirewall.engines.rulebase.log_usage import import_rule_hits
from tirfirewall.engines.segmentation.matrix import evaluate_segmentation_matrix, load_segmentation_matrix
from tirfirewall.engines.segmentation.unified import build_unified_segmentation_matrix
from tirfirewall.engines.simulation.engine import simulate_flow
from tirfirewall.engines.simulation.whatif import run_whatif_analysis
from tirfirewall.engines.topology.engine import build_dynamic_topology
from tirfirewall.engines.topology.path_calc import calculate_end_to_end_path
from tirfirewall.engines.topology.routing_nat import analyze_routing_and_nat_intelligence
from tirfirewall.evidence.manager import EvidenceManager
from tirfirewall.integrations.itsm import export_itsm_tickets
from tirfirewall.intelligence.store import IntelligenceStore
from tirfirewall.intelligence.updater import refresh_kev_and_epss
from tirfirewall.remediation.tracker import RemediationTracker
from tirfirewall.reporting.excel_report import export_excel
from tirfirewall.reporting.html_report import export_html
from tirfirewall.reporting.json_csv import export_findings_csv, export_inventory_csv, export_json
from tirfirewall.reporting.pdf_report import export_pdf
from tirfirewall.reporting.sarif_report import export_sarif
from tirfirewall.reporting.stig_ckl import export_stig_ckl
from tirfirewall.retest.engine import RetestEngine
from tirfirewall.security.audit import AuditLogger
from tirfirewall.security.vault import ConfigVault

app = typer.Typer(
    name="tirfirewall",
    help="TIRfirewall v1.0.0 — Multi-Vendor Firewall Security Assessment & Audit Platform (Staarken Infosec).",
    no_args_is_help=True,
)
eng_app = typer.Typer(help="Manage client engagements, authorization, and scopes.")
finding_app = typer.Typer(help="List and update finding remediation lifecycle.")
ev_app = typer.Typer(help="Manage and verify SHA-256 chain-of-custody evidence.")
intel_app = typer.Typer(help="Offline CVE/EPSS/KEV/lifecycle intelligence store.")
manual_app = typer.Typer(help="Record evidence-backed manual analyst checks.")
audit_app = typer.Typer(help="Verify tamper-evident audit trail & signed checkpoints.")
vault_app = typer.Typer(help="Manage raw-configuration encryption vault keys.")
db_app = typer.Typer(help="Database integrity, backup, and interrupted-assessment recovery.")
repo_app = typer.Typer(help="M36 — Unified multi-vendor policy repository.")
changes_app = typer.Typer(help="M38 — Event-driven configuration change monitoring.")
owner_app = typer.Typer(help="M41 — Rule ownership & business context mapping.")
recert_app = typer.Typer(help="M42 — Periodic rule recertification campaigns.")
prechange_app = typer.Typer(help="M44 — Ticketed pre-change risk analysis workflow.")
itsm_app = typer.Typer(help="M45 — ServiceNow / Jira / BMC Helix ticket exports.")
access_req_app = typer.Typer(help="M51 — Network access request lifecycle.")
assurance_app = typer.Typer(help="M55 — Continuous security assurance checks.")

app.add_typer(eng_app, name="engagement")
app.add_typer(finding_app, name="findings")
app.add_typer(ev_app, name="evidence")
app.add_typer(intel_app, name="intel")
app.add_typer(manual_app, name="manual")
app.add_typer(audit_app, name="audit")
app.add_typer(vault_app, name="vault")
app.add_typer(db_app, name="db")
app.add_typer(repo_app, name="repo")
app.add_typer(changes_app, name="changes")
app.add_typer(owner_app, name="rule-owner")
app.add_typer(recert_app, name="recertify")
app.add_typer(prechange_app, name="prechange")
app.add_typer(itsm_app, name="itsm")
app.add_typer(access_req_app, name="access-req")
app.add_typer(assurance_app, name="assurance")

console = Console()


def _bootstrap(workspace: Path | None = None, allow_unencrypted_vault: bool = False):
    cfg = AppConfig(workspace_dir=workspace) if workspace else AppConfig()
    cfg.ensure_dirs()
    conn = connect_db(cfg.db_path)
    repo = TIRRepository(conn)
    audit = AuditLogger(conn, signing_key_path=cfg.workspace_dir / "audit_ed25519.pem")
    intel = IntelligenceStore(cfg.intel_db_path)
    vault = ConfigVault(cfg.vault_dir, allow_unencrypted=allow_unencrypted_vault)
    if allow_unencrypted_vault and not vault.encrypted_at_rest:
        audit.log("vault.unencrypted_override", actor="analyst", target=str(cfg.vault_dir))
    ev = EvidenceManager(cfg.evidence_dir, repo, audit)
    orch = AssessmentOrchestrator(cfg, repo, audit, intel, vault, ev)
    return cfg, conn, repo, audit, intel, vault, ev, orch


@app.command()
def version() -> None:
    """Print version and ecosystem banner."""
    console.print(f"[bold]{__product__} v{__version__}[/bold] — {__vendor__} TIR Security Assessment Ecosystem")


@app.command()
def vendors(as_json: Annotated[bool, typer.Option("--json", help="Output JSON")] = False) -> None:
    """Display canonical 29-platform vendor capability matrix."""
    if as_json:
        console.print_json(json.dumps(VENDOR_CAPABILITY_MATRIX))
        return
    tbl = Table(title="TIRfirewall v1.0.0 — Vendor Capability Matrix (29 Platforms)")
    for col in ("#", "Category", "Vendor", "Platform", "Tier", "Formats", "Profile"):
        tbl.add_column(col)
    for row in VENDOR_CAPABILITY_MATRIX:
        tbl.add_row(str(row["no"]), row["category"], row["vendor"], row["platform"], row["tier"], row["formats"], row["profile"])
    console.print(tbl)
    console.print("[dim]*Arista platforms require per-asset product capability validation (not all are traditional stateful NGFWs).[/dim]")


@eng_app.command("create")
def eng_create(
    client: Annotated[str, typer.Option("--client", help="Client organization name")],
    project: Annotated[str, typer.Option("--project", help="Project/audit name")],
    engagement_id: Annotated[str | None, typer.Option("--id", help="Optional explicit ID")] = None,
    authorized: Annotated[bool, typer.Option("--authorized", help="Written authorization obtained")] = False,
    auth_ref: Annotated[str | None, typer.Option("--auth-ref", help="Authorization ticket/SOW reference")] = None,
    approval_start: Annotated[str | None, typer.Option("--approval-start", help="ISO start date/time of authorized window")] = None,
    approval_end: Annotated[str | None, typer.Option("--approval-end", help="ISO end date/time of authorized window")] = None,
    activities: Annotated[str, typer.Option("--activities", help="Comma-separated permitted activities")] = "offline_config_audit",
    scope: Annotated[str | None, typer.Option("--scope", help="Comma-separated target network CIDRs/IPs")] = None,
    asset_scope: Annotated[str | None, typer.Option("--asset-scope", help="Comma-separated firewall asset IDs/hostnames")] = None,
    config_scope: Annotated[str | None, typer.Option("--config-scope", help="Comma-separated config scope descriptions")] = None,
    analyst: Annotated[str | None, typer.Option("--analyst", help="Lead analyst name")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Create a new client engagement with explicit window and separated scopes."""
    _, conn, repo, audit, intel, *_ = _bootstrap(workspace)
    try:
        mgr = EngagementManager(repo, audit)
        targets = [s.strip() for s in (scope or "").split(",") if s.strip()]
        a_scope = [s.strip() for s in (asset_scope or "").split(",") if s.strip()]
        c_scope = [s.strip() for s in (config_scope or "").split(",") if s.strip()]
        acts = [s.strip() for s in activities.split(",") if s.strip()]
        rec = mgr.create(
            client_name=client,
            project_name=project,
            engagement_id=engagement_id,
            authorized=authorized,
            authorization_ref=auth_ref,
            approval_start=approval_start,
            approval_end=approval_end,
            permitted_activities=acts,
            scope_targets=targets,
            asset_scope=a_scope,
            config_scope=c_scope,
            lead_analyst=analyst,
        )
        console.print(f"[green]Created engagement:[/green] {rec['engagement_id']} ({rec['client_name']} — {rec['project_name']})")
    finally:
        intel.close()
        conn.close()


@eng_app.command("list")
def eng_list(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """List engagements."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        tbl = Table(title="Engagements")
        for c in ("ID", "Client", "Project", "Authorized", "Auth Ref", "Scope"):
            tbl.add_column(c)
        for e in repo.list_engagements():
            tbl.add_row(e["engagement_id"], e["client_name"], e["project_name"], str(e["authorized"]), e["authorization_ref"] or "-", ",".join(e["scope_targets"]) or "-")
        console.print(tbl)
    finally:
        intel.close()
        conn.close()


@app.command()
def assess(
    files: Annotated[list[Path], typer.Argument(help="Firewall configuration file(s) or archive(s)")],
    engagement: Annotated[str, typer.Option("--engagement", "-e", help="Engagement ID")] = "DEFAULT",
    client: Annotated[str | None, typer.Option("--client", help="Client name (derived from engagement if omitted; mismatch rejected)")] = None,
    vendor: Annotated[str | None, typer.Option("--vendor", "-v", help="Force vendor adapter ID (overrides auto-detect)")] = None,
    formats: Annotated[str, typer.Option("--format", "-f", help="Comma-separated outputs: json,csv,excel,html,pdf")] = "json,html",
    out_dir: Annotated[Path, typer.Option("--out-dir", "-o", help="Output directory for generated reports")] = Path("output"),
    baseline: Annotated[str | None, typer.Option("--baseline", help="Optional M30 baseline profile name")] = None,
    allow_unencrypted_vault: Annotated[bool, typer.Option("--allow-unencrypted-vault", help="Explicit audited opt-out from vault encryption")] = False,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Run full offline-first firewall assessment on one or more configuration files."""
    cfg, conn, repo, audit, intel, _, _, orch = _bootstrap(workspace, allow_unencrypted_vault=allow_unencrypted_vault)
    try:
        existing_eng = repo.get_engagement(engagement)
        if existing_eng and client and client != existing_eng["client_name"]:
            console.print(
                f"[red]Client mismatch:[/red] engagement '{engagement}' belongs to '{existing_eng['client_name']}', "
                f"not '{client}'. Omit --client to derive it automatically."
            )
            raise typer.Exit(code=1)
        eff_client = existing_eng["client_name"] if existing_eng else (client or "Client Organization")
        results = []
        failures = []
        bp = BaselineProfile(baseline) if baseline else None
        for fp in files:
            try:
                res, _ = orch.assess_file(
                    fp, engagement_id=engagement, vendor_override=vendor,
                    client_name=eff_client, baseline_profile=bp,
                )
                results.append(res)
            except Exception as exc:
                msg = translate_error_plain_language(exc)
                failures.append({"file": str(fp), "error": msg})
        for r in results:
            s = r.summary
            console.print(
                f"[green]✓[/green] [bold]{r.hostname}[/bold] ({r.vendor} {r.platform}, fw={r.firmware_version or 'n/a'}) "
                f"| ASM={r.assessment_id} | Risk=[bold]{s.overall_risk_rating.value} ({s.overall_risk_score})[/bold] "
                f"| Findings={s.total_findings} (C:{s.critical} H:{s.high} M:{s.medium} L:{s.low} I:{s.informational}) "
                f"| CIS={s.cis_compliance_percent if s.cis_compliance_percent is not None else 'N/A'}% "
                f"| Redacted={s.secrets_redacted}"
            )
        for fail in failures:
            console.print(f"[red]✗[/red] {fail['file']}: {fail['error']}")

        if results:
            out_dir.mkdir(parents=True, exist_ok=True)
            fmts = {x.strip().lower() for x in formats.split(",") if x.strip()}
            brand = BrandingConfig(client_name=eff_client)
            eng_meta = repo.get_engagement(engagement) or {"engagement_id": engagement}
            intel_info = intel.stats()
            if "json" in fmts:
                for r in results:
                    p = export_json(r, out_dir / f"{r.hostname}_{r.assessment_id}.json", extra={"failed_assets": failures, "intel": intel_info})
                    console.print(f"  → JSON: {p}")
            if "csv" in fmts:
                console.print(f"  → CSV findings: {export_findings_csv(results, out_dir / f'{engagement}_findings.csv')}")
                console.print(f"  → CSV inventory: {export_inventory_csv(results, out_dir / f'{engagement}_inventory.csv')}")
            if "excel" in fmts or "xlsx" in fmts:
                console.print(f"  → Excel: {export_excel(results, out_dir / f'{engagement}_report.xlsx', branding=brand, failed_assets=failures, intel_info=intel_info)}")
            if "html" in fmts:
                console.print(f"  → HTML: {export_html(results, out_dir / f'{engagement}_report.html', branding=brand, failed_assets=failures, intel_info=intel_info)}")
            if "sarif" in fmts:
                console.print(f"  → SARIF: {export_sarif(results, out_dir / f'{engagement}_report.sarif')}")
            if "pdf" in fmts:
                console.print(f"  → PDF: {export_pdf(results, out_dir / f'{engagement}_report.pdf', branding=brand, engagement_meta=eng_meta, failed_assets=failures, intel_info=intel_info)}")
            if "stig-ckl" in fmts or "ckl" in fmts:
                for r in results:
                    console.print(f"  → STIG CKL: {export_stig_ckl(r, out_dir / f'{r.hostname}_{r.assessment_id}.ckl')}")
            for r in results:
                if r.quality_gate and not r.quality_gate.passed:
                    console.print(f"[yellow]Quality gate warning on {r.hostname}:[/yellow] {r.quality_gate.blocking_issues}")
        # S-06: ALWAYS exit non-zero if ANY asset failed (1 = all failed, 2 = partial failure)!
        if failures and not results:
            raise typer.Exit(code=1)
        if failures:
            console.print(f"[yellow]Partial batch failure ({len(failures)} asset(s) failed; included in cover report). Exiting with code 2.[/yellow]")
            raise typer.Exit(code=2)
    finally:
        intel.close()
        conn.close()


@finding_app.command("list")
def finding_list(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    assessment_id: Annotated[str | None, typer.Option("--assessment", "-a")] = None,
    severity: Annotated[str | None, typer.Option("--severity", "-s")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """List findings stored in workspace."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        items = repo.list_findings(engagement_id=engagement, assessment_id=assessment_id, severity=severity)
        tbl = Table(title=f"Findings ({len(items)})")
        for col in ("ID", "Check", "Asset", "Severity", "Status", "Title", "Owner"):
            tbl.add_column(col)
        for f in items:
            tbl.add_row(f.finding_id, f.check_id, f.asset_hostname, f.severity.value, f.status.value, f.title[:60], f.owner or "-")
        console.print(tbl)
    finally:
        intel.close()
        conn.close()


@finding_app.command("update")
def finding_update(
    assessment_id: Annotated[str, typer.Argument(help="Assessment ID")],
    finding_id: Annotated[str, typer.Argument(help="Finding ID (e.g., FW-001) or fingerprint")],
    status: Annotated[str, typer.Option("--status", help="New FindingStatus value")],
    owner: Annotated[str | None, typer.Option("--owner")] = None,
    target_date: Annotated[str | None, typer.Option("--target-date")] = None,
    comment: Annotated[str | None, typer.Option("--comment")] = None,
    validation: Annotated[str | None, typer.Option("--validation")] = None,
    approver: Annotated[str | None, typer.Option("--approver", help="Required for Accepted Risk")] = None,
    expiry: Annotated[str | None, typer.Option("--expiry", help="Required for Accepted Risk")] = None,
    actor: Annotated[str, typer.Option("--actor")] = "analyst",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Transition finding lifecycle status with audit trail."""
    _, conn, repo, audit, intel, *_ = _bootstrap(workspace)
    try:
        tracker = RemediationTracker(repo, audit)
        updated = tracker.transition(
            assessment_id, finding_id, FindingStatus(status),
            actor=actor, owner=owner, target_date=target_date, comment=comment,
            validation_status=ValidationStatus(validation) if validation else None,
            accepted_risk_approver=approver, accepted_risk_expiry=expiry,
        )
        console.print(f"[green]Updated[/green] {updated.finding_id} -> {updated.status.value} (owner={updated.owner})")
    finally:
        intel.close()
        conn.close()


@finding_app.command("risk-register")
def finding_risk_register(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Display the Risk Acceptance Register (owner, approver, expiry, comments)."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        items = repo.list_findings(engagement_id=engagement, status=FindingStatus.ACCEPTED_RISK.value)
        tbl = Table(title=f"Risk Acceptance Register ({len(items)})")
        for c in ("ID", "Asset", "Severity", "Owner", "Approver", "Expiry", "Title"):
            tbl.add_column(c)
        for f in items:
            tbl.add_row(f.finding_id, f.asset_hostname, f.severity.value, f.owner or "-", f.accepted_risk_approver or "-", f.accepted_risk_expiry or "-", f.title[:50])
        console.print(tbl)
    finally:
        intel.close()
        conn.close()


@app.command()
def retest(
    baseline_assessment_id: Annotated[str, typer.Argument(help="Baseline Assessment ID")],
    retest_config: Annotated[Path, typer.Argument(help="Updated/remediated configuration file")],
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    out_json: Annotated[Path | None, typer.Option("--out-json")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Re-assess updated config and compare against baseline by deterministic fingerprint."""
    _, conn, repo, audit, intel, _, _, orch = _bootstrap(workspace)
    try:
        baseline = repo.load_assessment(baseline_assessment_id)
        if not baseline:
            console.print(f"[red]Baseline assessment not found:[/red] {baseline_assessment_id}")
            raise typer.Exit(code=1)
        retest_res = orch.assess_file(
            retest_config,
            engagement_id=baseline[0].engagement_id,
            vendor_override=vendor,
            asset_id=baseline[0].asset_id,
        )
        engine = RetestEngine(repo, audit)
        report = engine.compare_assessments(baseline, retest_res)
        console.print(
            f"[bold]Retest {report['retest_id']}[/bold] | "
            f"Resolved=[green]{report['resolved_count']}[/green] | "
            f"Partial=[yellow]{report['partially_resolved_count']}[/yellow] | "
            f"Still Open=[red]{report['still_open_count']}[/red] | "
            f"New={report['new_findings_count']} | "
            f"Risk Δ={report['risk_delta']}"
        )
        if out_json:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    finally:
        intel.close()
        conn.close()


@app.command()
def diff(
    config_a: Annotated[Path, typer.Argument(help="Baseline config file")],
    config_b: Annotated[Path, typer.Argument(help="Updated config file")],
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Compare two firewall configurations for security-relevant drift (without persisting)."""
    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        _, norm_a = orch.assess_file(config_a, vendor_override=vendor, persist=False)
        _, norm_b = orch.assess_file(config_b, vendor_override=vendor, persist=False)
        drift = compute_config_drift(norm_a, norm_b)
        tbl = Table(title=f"Configuration Drift ({drift['total_changes']} changes)")
        for col in ("Category", "Type", "Target", "Impact", "Summary"):
            tbl.add_column(col)
        for ch in drift["changes"]:
            tbl.add_row(ch["category"], ch["change_type"], ch["target"], ch["security_impact"], ch["summary"])
        console.print(tbl)
    finally:
        intel.close()
        conn.close()


@app.command()
def posture(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Evaluate cross-firewall policy consistency and fleet posture."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        asms = repo.list_assessments(engagement_id=engagement)
        loaded = [x for a in asms if (x := repo.load_assessment(a["assessment_id"])) is not None]
        # Keep latest per asset_id
        latest: dict[str, tuple[object, object]] = {}
        for res, norm in loaded:
            latest.setdefault(res.asset_id, (res, norm))
        report = analyze_fleet_posture(list(latest.values()))  # type: ignore[arg-type]
        console.print_json(json.dumps(report, indent=2))
    finally:
        intel.close()
        conn.close()


@ev_app.command("add")
def ev_add(
    engagement: Annotated[str, typer.Option("--engagement", "-e")],
    title: Annotated[str, typer.Option("--title")],
    ev_type: Annotated[str, typer.Option("--type", help="screenshot|api_record|analyst_note|advisory|config_excerpt")],
    file: Annotated[Path, typer.Option("--file")],
    asset_id: Annotated[str | None, typer.Option("--asset-id")] = None,
    analyst: Annotated[str, typer.Option("--analyst")] = "analyst",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Upload evidence artifact with SHA-256 hash & redaction."""
    _, conn, _, _, intel, _, ev, _ = _bootstrap(workspace)
    try:
        res = ev.add_file_evidence(engagement, title, ev_type, file, asset_id=asset_id, collected_by=analyst)
        console.print(f"[green]Stored evidence[/green] {res['evidence_id']} (SHA-256: {res['sha256']})")
    finally:
        intel.close()
        conn.close()


@ev_app.command("verify")
def ev_verify(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Verify SHA-256 integrity of every stored evidence artifact."""
    _, conn, _, _, intel, _, ev, _ = _bootstrap(workspace)
    try:
        ok, issues = ev.verify_integrity(engagement)
        if ok:
            console.print("[green]✓ All stored evidence artifacts verified intact (SHA-256 match).[/green]")
        else:
            console.print(f"[red]✗ Integrity issues detected:[/red] {issues}")
            raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@manual_app.command("add")
def manual_add(
    engagement: Annotated[str, typer.Option("--engagement", "-e")],
    asset_id: Annotated[str, typer.Option("--asset-id")],
    control_id: Annotated[str, typer.Option("--control-id")],
    title: Annotated[str, typer.Option("--title")],
    status: Annotated[str, typer.Option("--status", help="PASS|FAIL|PARTIAL|NOT APPLICABLE|NOT ASSESSED|MANUAL REVIEW")],
    severity: Annotated[str, typer.Option("--severity")] = "Medium",
    notes: Annotated[str, typer.Option("--notes")] = "",
    analyst: Annotated[str, typer.Option("--analyst")] = "analyst",
    evidence_id: Annotated[str | None, typer.Option("--evidence-id")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Submit a manual analyst check outcome."""
    _, conn, repo, audit, intel, *_ = _bootstrap(workspace)
    try:
        eng = ManualAssessmentEngine(repo, audit)
        out = eng.record(
            engagement, asset_id, control_id, title,
            ControlStatus(status), Severity(severity), notes, analyst, evidence_id,
        )
        console.print(f"[green]Recorded manual result[/green] {out['manual_id']} ({out['control_id']} = {out['status']})")
    finally:
        intel.close()
        conn.close()


@intel_app.command("stats")
def intel_stats(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """Show local offline vulnerability intelligence database statistics."""
    _, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(intel.stats(), indent=2))
    finally:
        intel.close()
        conn.close()


@intel_app.command("refresh")
def intel_refresh(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """Refresh CISA KEV and FIRST EPSS online (requires internet connectivity)."""
    _, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(refresh_kev_and_epss(intel), indent=2))
    finally:
        intel.close()
        conn.close()


@intel_app.command("override")
def intel_override(
    asset_id: Annotated[str, typer.Option("--asset-id")],
    cve_id: Annotated[str, typer.Option("--cve")],
    status: Annotated[str, typer.Option("--status")],
    justification: Annotated[str, typer.Option("--justification")],
    analyst: Annotated[str, typer.Option("--analyst")] = "analyst",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Apply an analyst override to CVE applicability with mandatory justification."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        intel.set_override(asset_id, cve_id, status, justification, analyst)
        audit.log("intel.override", actor=analyst, target=f"{asset_id}:{cve_id}", details={"status": status, "justification": justification})
        console.print(f"[green]Override saved[/green] for {asset_id} / {cve_id} -> {status}")
    finally:
        intel.close()
        conn.close()


@audit_app.command("verify")
def audit_verify(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """Verify SHA-256 hash-chain continuity of the audit log."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        ok, count, err = audit.verify_chain()
        if ok:
            console.print(f"[green]✓ Audit log chain valid ({count} records verified).[/green]")
        else:
            console.print(f"[red]✗ Audit log tampering detected:[/red] {err}")
            raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@vault_app.command("keygen")
def vault_keygen() -> None:
    """Generate a Fernet encryption key for TIRFIREWALL_VAULT_KEY."""
    console.print(ConfigVault.generate_key())


@app.command()
def doctor() -> None:
    """Inspect Python runtime, platform count, and optional dependency availability."""
    import importlib.util
    import sys

    console.print(f"[bold]{__product__} v{__version__}[/bold] — Runtime Diagnostics")
    console.print(f"Python: {sys.version.split()[0]} (supported: >=3.11)")
    console.print(f"Registered platforms: {len(VENDOR_CAPABILITY_MATRIX)} (19 Enterprise (10 deep + 9 catalog) + 5 Cloud (beta) + 5 Virtual variants)")
    for pkg, extra in (
        ("pydantic", "core"), ("typer", "core"), ("defusedxml", "core"),
        ("yaml", "core"), ("reportlab", "core"), ("openpyxl", "core"),
        ("networkx", "core"), ("cryptography", "core"),
        ("paramiko", "tirfirewall\\[ssh]"), ("docx", "tirfirewall\\[docx]"),
        ("fastapi", "tirfirewall\\[dashboard]"), ("uvicorn", "tirfirewall\\[dashboard]"),
    ):
        ok = importlib.util.find_spec(pkg) is not None
        tag = "[green]installed[/green]" if ok else f"[yellow]missing[/yellow] (install via `{extra}`)"
        console.print(f"  - {pkg:<14} {tag}")


@app.command()
def guided() -> None:
    """Display the 10-step guided firewall assessment workflow (M35)."""
    tbl = Table(title="TIRfirewall Guided Assessment Workflow (M35)")
    tbl.add_column("#")
    tbl.add_column("Stage")
    tbl.add_column("Command")
    for s in GUIDED_STEPS:
        tbl.add_row(s["step"], s["title"], s["command"])
    console.print(tbl)


@app.command()
def readiness(
    config_file: Annotated[Path, typer.Argument(help="Configuration file to check readiness & parser coverage")],
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Evaluate configuration completeness & semantic parser coverage without saving an assessment (M25)."""
    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        res, _ = orch.assess_file(config_file, vendor_override=vendor, persist=False)
        console.print_json(json.dumps({
            "hostname": res.hostname,
            "vendor": res.vendor,
            "readiness": res.readiness_report.model_dump() if res.readiness_report else None,
            "parser_coverage": res.parser_coverage,
        }, indent=2))
    except Exception as exc:
        console.print(f"[red]{translate_error_plain_language(exc)}[/red]")
        raise typer.Exit(code=1) from exc
    finally:
        intel.close()
        conn.close()


@app.command()
def simulate(
    config_file: Annotated[Path, typer.Argument(help="Firewall configuration file")],
    src: Annotated[str, typer.Option("--src", help="Source IP")],
    dst: Annotated[str, typer.Option("--dst", help="Destination IP")],
    port: Annotated[int, typer.Option("--port", help="Destination port")],
    proto: Annotated[str, typer.Option("--protocol", "--proto", help="Protocol (tcp/udp/icmp)")] = "tcp",
    in_zone: Annotated[str | None, typer.Option("--in-zone", help="Ingress zone")] = None,
    out_zone: Annotated[str | None, typer.Option("--out-zone", help="Egress zone")] = None,
    user: Annotated[str | None, typer.Option("--user")] = None,
    app_id: Annotated[str | None, typer.Option("--app")] = None,
    dst_post_nat: Annotated[bool, typer.Option("--dst-post-nat", help="Treat --dst as post-NAT internal IP")] = False,
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Simulate a hypothetical traffic flow against firewall rules, NAT, and routes (M29)."""
    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        _, norm = orch.assess_file(config_file, vendor_override=vendor, persist=False)
        sim = simulate_flow(norm, src, dst, proto, port, in_zone, out_zone, user, app_id, dst_is_post_nat=dst_post_nat)
        console.print_json(sim.model_dump_json(indent=2))
    finally:
        intel.close()
        conn.close()


@app.command()
def quality(
    assessment_id: Annotated[str, typer.Argument(help="Assessment ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Inspect Report Quality Gate status for an assessment (M32)."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        loaded = repo.load_assessment(assessment_id)
        if not loaded:
            console.print(f"[red]Assessment not found:[/red] {assessment_id}")
            raise typer.Exit(code=1)
        res, _ = loaded
        if res.quality_gate:
            console.print_json(res.quality_gate.model_dump_json(indent=2))
            if not res.quality_gate.passed:
                raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@audit_app.command("checkpoint")
def audit_checkpoint(
    export_file: Annotated[Path | None, typer.Option("--export", help="Optional off-host JSON checkpoint (do NOT place in output/)")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Create an Ed25519 asymmetrically signed checkpoint anchoring the audit chain."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        if export_file and any(p.lower() in ("output", "reports") for p in export_file.parts):
            console.print("[yellow]Warning: storing audit checkpoints alongside client deliverables in output/reports is discouraged; prefer secure-backup/ off-host storage.[/yellow]")
        cp = audit.create_signed_checkpoint(export_file)
        console.print_json(json.dumps(cp, indent=2))
    finally:
        intel.close()
        conn.close()


@audit_app.command("verify-checkpoint")
def audit_verify_checkpoint(
    checkpoint_file: Annotated[Path, typer.Argument(help="Externally exported checkpoint JSON")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Verify database audit chain against an externally anchored signed checkpoint."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        ok, msg = audit.verify_external_checkpoint(checkpoint_file)
        if ok:
            console.print(f"[green]✓ {msg}[/green]")
        else:
            console.print(f"[red]✗ {msg}[/red]")
            raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@db_app.command("verify")
def db_verify(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """Run SQLite integrity check and detect interrupted assessments."""
    _, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        ok, msg = check_db_integrity(conn)
        interrupted = find_interrupted_assessments(conn)
        console.print(f"Integrity: {'[green]OK[/green]' if ok else '[red]' + msg + '[/red]'}")
        console.print(f"Interrupted/failed assessments: {len(interrupted)}")
        if not ok:
            raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@db_app.command("backup")
def db_backup(
    dest: Annotated[Path, typer.Argument(help="Destination backup SQLite file (use secure-backup/, NOT output/)")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Create a consistent online backup of the TIRfirewall database."""
    cfg, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        if any(p.lower() in ("output", "reports") for p in dest.parts):
            console.print("[red]Refusing to write internal DB backup inside client output/reports directory. Choose a separate encrypted backup folder.[/red]")
            raise typer.Exit(code=1)
        out = backup_db(cfg.db_path, dest)
        console.print(f"[green]Database backed up to:[/green] {out}")
    finally:
        intel.close()
        conn.close()


@vault_app.command("status")
def vault_status(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """Show raw-config vault encryption status and key source."""
    _, conn, _, _, intel, vault, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(vault.status(), indent=2))
    finally:
        intel.close()
        conn.close()


@vault_app.command("rotate")
def vault_rotate(workspace: Annotated[Path | None, typer.Option("--workspace")] = None) -> None:
    """Re-encrypt all raw vault artifacts with a newly generated Fernet key."""
    _, conn, _, audit, intel, vault, *_ = _bootstrap(workspace)
    try:
        _, count = vault.rotate_key()
        audit.log("vault.key_rotated", actor="analyst", details={"reencrypted_files": count})
        console.print(f"[green]Rotated vault key and re-encrypted {count} artifact(s). Back up vault.key securely.[/green]")
    finally:
        intel.close()
        conn.close()


@intel_app.command("export-bundle")
def intel_export_bundle(
    output_file: Annotated[Path, typer.Argument(help="Destination signed bundle JSON")],
    priv_key: Annotated[Path, typer.Option("--priv-key", help="Ed25519 private signing key PEM")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Export an Ed25519-signed offline vulnerability intelligence bundle."""
    _, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        out = intel.export_signed_bundle(output_file, priv_key)
        console.print(f"[green]Exported signed intel bundle:[/green] {out}")
    finally:
        intel.close()
        conn.close()


@intel_app.command("import-bundle")
def intel_import_bundle(
    bundle_file: Annotated[Path, typer.Argument(help="Signed intel bundle JSON")],
    pub_key: Annotated[Path, typer.Option("--pub-key", help="Ed25519 trusted public key PEM")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Verify Ed25519 signature and import an offline vulnerability intelligence bundle."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        cnt = intel.import_signed_bundle(bundle_file, pub_key)
        audit.log("intel.signed_bundle_imported", actor="analyst", target=str(bundle_file.name), details={"count": cnt})
        console.print(f"[green]Verified signature and imported {cnt} advisory record(s).[/green]")
    finally:
        intel.close()
        conn.close()


@audit_app.command("keygen")
def audit_keygen(
    priv_key: Annotated[Path, typer.Option("--priv-key", help="Output Ed25519 private key PEM")],
    pub_key: Annotated[Path | None, typer.Option("--pub-key", help="Output Ed25519 public key PEM")] = None,
) -> None:
    """Generate an Ed25519 asymmetric keypair for audit checkpoints and intel bundles."""
    from tirfirewall.security.audit import generate_ed25519_keypair

    p, pub = generate_ed25519_keypair(priv_key, pub_key)
    console.print(f"[green]Generated Ed25519 keypair:[/green] priv={p}, pub={pub}")


@app.command("trend")
def trend_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Display historical risk trend, CIS progression, and remediation velocity."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(compute_engagement_trend(repo, engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("hygiene")
def hygiene_cmd(
    config_file: Annotated[Path, typer.Argument(help="Firewall configuration file")],
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Detect unused, empty, duplicate objects and mergeable/duplicate rules (Nipper/NSPM-class)."""
    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        _, norm = orch.assess_file(config_file, vendor_override=vendor, persist=False)
        console.print_json(json.dumps(analyze_hygiene(norm), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("seg-matrix")
def seg_matrix_cmd(
    config_file: Annotated[Path, typer.Argument(help="Firewall configuration file")],
    matrix_file: Annotated[Path, typer.Argument(help="Intended allow/deny YAML/JSON matrix")],
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Validate firewall policy against an intended allow/deny segmentation matrix (e.g., PCI DSS)."""
    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        _, norm = orch.assess_file(config_file, vendor_override=vendor, persist=False)
        mat = load_segmentation_matrix(matrix_file)
        rep = evaluate_segmentation_matrix(norm, mat)
        console.print_json(json.dumps(rep, indent=2))
        if rep["failed"] > 0:
            raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@app.command("what-if")
def whatif_cmd(
    config_file: Annotated[Path, typer.Argument(help="Baseline firewall configuration file")],
    change_file: Annotated[Path, typer.Argument(help="Proposed rule change JSON/YAML (add/modify/delete)")],
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Run in-memory what-if security impact analysis for a proposed rule change (never deploys!)."""
    from tirfirewall.security.safe_io import parse_json_safe, parse_yaml_safe, read_file_bytes_safe

    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        _, norm = orch.assess_file(config_file, vendor_override=vendor, persist=False)
        raw = read_file_bytes_safe(change_file).decode("utf-8", errors="replace")
        spec = parse_json_safe(raw) if change_file.suffix.lower() == ".json" else parse_yaml_safe(raw)
        console.print_json(json.dumps(run_whatif_analysis(norm, spec), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("import-hits")
def import_hits_cmd(
    config_file: Annotated[Path, typer.Argument(help="Firewall configuration file")],
    hits_file: Annotated[Path, typer.Argument(help="Exported rule hit-counts or log summary (CSV/JSON)")],
    window_days: Annotated[float, typer.Option("--window-days", help="Observation period in days")] = 90.0,
    vendor: Annotated[str | None, typer.Option("--vendor", "-v")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Import rule hit-counts/traffic-log summaries and re-run nuanced RB-004 usage analysis."""
    _, conn, _, _, intel, _, _, orch = _bootstrap(workspace)
    try:
        _, norm = orch.assess_file(config_file, vendor_override=vendor, persist=False)
        console.print_json(json.dumps(import_rule_hits(norm, hits_file, window_days), indent=2))
    finally:
        intel.close()
        conn.close()


# --- M36..M45 Enterprise NSPM / FireMon-Parity Commands ---
@repo_app.command("revisions")
def repo_revisions(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    asset_id: Annotated[str | None, typer.Option("--asset-id")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """List policy revisions stored in the Unified Policy Repository (M36)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        console.print_json(json.dumps(pr.list_revisions(asset_id=asset_id, engagement_id=engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@changes_app.command("list")
def changes_list(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    asset_id: Annotated[str | None, typer.Option("--asset-id")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """List semantic change events detected across policy revisions (M38)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        console.print_json(json.dumps(pr.list_change_events(engagement_id=engagement, asset_id=asset_id), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("policy-intel")
def policy_intel_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Evaluate cross-vendor normalization fidelity & semantic equivalence (M39)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norms = pr.list_latest_normalized_for_engagement(engagement)
        console.print_json(json.dumps(evaluate_normalization_intelligence(norms), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("query")
def query_cmd(
    pql: Annotated[str, typer.Argument(help="PQL query, e.g. 'vendor:fortinet dst:10.20.0.5 action:allow unowned'")],
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    limit: Annotated[int, typer.Option("--limit")] = 200,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Enterprise-wide CIDR-aware policy search across all indexed firewalls (M40)."""
    _, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(search_policies(conn, pql, engagement_id=engagement, limit=limit), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("collect")
def collect_cmd(
    vendor: Annotated[str, typer.Option("--vendor", "-v")],
    host: Annotated[str, typer.Option("--host")],
    port: Annotated[int, typer.Option("--port")] = 22,
    authorized: Annotated[bool, typer.Option("--authorized")] = False,
    auth_ref: Annotated[str | None, typer.Option("--auth-ref")] = None,
    approval_start: Annotated[str | None, typer.Option("--approval-start")] = None,
    approval_end: Annotated[str | None, typer.Option("--approval-end")] = None,
    scope: Annotated[str, typer.Option("--scope", help="Comma-separated approved target IPs/CIDRs")] = "",
    execute: Annotated[bool, typer.Option("--execute", help="Actually connect (default is safe dry-run)")] = False,
    username: Annotated[str | None, typer.Option("--username")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Plan or execute authorized read-only device collection (M37 — dry-run by default)."""
    import os

    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        job = CollectionJob(
            vendor=vendor, host=host, port=port, dry_run=not execute,
            authorized=authorized, authorization_ref=auth_ref,
            approval_start=approval_start, approval_end=approval_end,
            allowed_scope=[s.strip() for s in scope.split(",") if s.strip()],
        )
        # Never pass passwords on CLI args; read from env var only if executing!
        pw = os.environ.get("TIRFIREWALL_DEVICE_PASSWORD") if execute else None
        out = plan_or_execute_collection(job, audit, username=username, password=pw)
        console.print_json(json.dumps(out, indent=2))
    finally:
        intel.close()
        conn.close()


@owner_app.command("set")
def owner_set(
    asset_id: Annotated[str, typer.Option("--asset-id")],
    rule_id: Annotated[str, typer.Option("--rule-id")],
    owner: Annotated[str, typer.Option("--owner")],
    app_name: Annotated[str | None, typer.Option("--app")] = None,
    department: Annotated[str | None, typer.Option("--department")] = None,
    ticket: Annotated[str | None, typer.Option("--ticket")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Assign persistent owner & business application context to a rule (M41)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        mgr = RuleOwnershipManager(conn, audit)
        console.print_json(json.dumps(mgr.set_owner(asset_id, rule_id, owner, business_app=app_name, department=department, ticket_ref=ticket), indent=2))
    finally:
        intel.close()
        conn.close()


@owner_app.command("list")
def owner_list(
    asset_id: Annotated[str | None, typer.Option("--asset-id")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """List persistent rule ownership mappings (M41)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(RuleOwnershipManager(conn, audit).list_owners(asset_id), indent=2))
    finally:
        intel.close()
        conn.close()


@owner_app.command("import")
def owner_import(
    csv_file: Annotated[Path, typer.Argument(help="CSV with asset_id,rule_id,owner,business_app,department,ticket_ref")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Bulk import rule ownership mappings from CSV (M41)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        cnt = RuleOwnershipManager(conn, audit).import_csv(csv_file)
        console.print(f"[green]Imported {cnt} rule ownership record(s).[/green]")
    finally:
        intel.close()
        conn.close()


@recert_app.command("start")
def recert_start(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    due_days: Annotated[int, typer.Option("--due-days")] = 30,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Launch a periodic rule recertification campaign for active indexed rules (M42)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(RecertificationManager(conn, audit).start_campaign(engagement, due_days=due_days), indent=2))
    finally:
        intel.close()
        conn.close()


@recert_app.command("decide")
def recert_decide(
    recert_id: Annotated[str, typer.Argument(help="Recertification record ID (RC-...) ")],
    decision: Annotated[str, typer.Option("--decision", help="CERTIFIED|DECERTIFIED|MODIFICATION_REQUESTED")],
    reviewer: Annotated[str, typer.Option("--reviewer")],
    justification: Annotated[str, typer.Option("--justification")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Record a recertification decision with reviewer attribution & justification (M42)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(RecertificationManager(conn, audit).decide(recert_id, decision, reviewer, justification), indent=2))
    finally:
        intel.close()
        conn.close()


@recert_app.command("status")
def recert_status(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Show recertification campaign progress & overdue rules (M42)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(RecertificationManager(conn, audit).status(engagement_id=engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("optimize")
def optimize_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Build enterprise-wide prioritized Policy Optimization Workbench (M43)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        console.print_json(json.dumps(build_optimization_workbench(conn, pr, engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@prechange_app.command("submit")
def prechange_submit(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    asset_id: Annotated[str, typer.Option("--asset-id")],
    change_file: Annotated[Path, typer.Option("--change-file")],
    requester: Annotated[str, typer.Option("--requester")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Submit a ticketed pre-change request with automated in-memory risk analysis (M44)."""
    from tirfirewall.security.safe_io import parse_json_safe, parse_yaml_safe, read_file_bytes_safe

    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norm = pr.get_latest_normalized(asset_id)
        if not norm:
            console.print(f"[red]No indexed policy revision found for asset '{asset_id}'.[/red]")
            raise typer.Exit(code=1)
        raw = read_file_bytes_safe(change_file).decode("utf-8", errors="replace")
        spec = parse_json_safe(raw) if change_file.suffix.lower() == ".json" else parse_yaml_safe(raw)
        console.print_json(json.dumps(PreChangeWorkflow(conn, audit).submit(engagement, norm, spec, requester), indent=2))
    finally:
        intel.close()
        conn.close()


@prechange_app.command("decide")
def prechange_decide(
    change_id: Annotated[str, typer.Argument(help="Change Request ID (CHG-...) ")],
    decision: Annotated[str, typer.Option("--decision", help="APPROVED|REJECTED|NEEDS_REVISION")],
    approver: Annotated[str, typer.Option("--approver")],
    comment: Annotated[str, typer.Option("--comment")] = "",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Approve/reject/revise a submitted pre-change request (M44)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(PreChangeWorkflow(conn, audit).decide(change_id, decision, approver, comment), indent=2))
    finally:
        intel.close()
        conn.close()


@prechange_app.command("list")
def prechange_list(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """List pre-change requests and verdicts (M44)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(PreChangeWorkflow(conn, audit).list_requests(engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@itsm_app.command("export")
def itsm_export(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    provider: Annotated[str, typer.Option("--provider", help="servicenow|jira|bmc")] = "servicenow",
    group: Annotated[str, typer.Option("--group", help="Assignment group or Jira project key")] = "SECOPS",
    min_severity: Annotated[str, typer.Option("--min-severity")] = "High",
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("output/itsm_tickets.json"),
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Export findings as ServiceNow / Jira / BMC Helix ticket payloads (M45 dry-run)."""
    _, conn, repo, audit, intel, *_ = _bootstrap(workspace)
    try:
        findings = repo.list_findings(engagement_id=engagement)
        path = export_itsm_tickets(findings, provider, out, project_or_group=group, min_severity=min_severity)
        audit.log("itsm.exported", actor="analyst", target=engagement, details={"provider": provider, "path": str(path)})
        console.print(f"[green]Exported {provider} ticket bundle:[/green] {path}")
    finally:
        intel.close()
        conn.close()


# --- M46..M55 Enterprise NSPM / Tufin-Parity Commands ---
@app.command("topology")
def topology_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Build dynamic multi-device L3 topology & Mermaid diagram from latest configs (M46)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norms = pr.list_latest_normalized_for_engagement(engagement)
        _, summary = build_dynamic_topology(norms)
        console.print_json(json.dumps(summary, indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("path")
def path_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    src: Annotated[str, typer.Option("--src", help="Source IP address")],
    dst: Annotated[str, typer.Option("--dst", help="Destination IP address")],
    protocol: Annotated[str, typer.Option("--protocol", "--proto", help="tcp|udp|icmp")] = "tcp",
    port: Annotated[int, typer.Option("--port", "-p")] = 443,
    user: Annotated[str | None, typer.Option("--user")] = None,
    application: Annotated[str | None, typer.Option("--app")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Calculate multi-hop end-to-end firewall path decision (M47)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norms = pr.list_latest_normalized_for_engagement(engagement)
        res = calculate_end_to_end_path(norms, src, dst, protocol=protocol, port=port, user=user, application=application)
        console.print_json(json.dumps(res, indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("routing-intel")
def routing_intel_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Correlate routes, interface subnets, NAT VIP conflicts & next-hops across devices (M48)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norms = pr.list_latest_normalized_for_engagement(engagement)
        console.print_json(json.dumps(analyze_routing_and_nat_intelligence(norms), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("app-map")
def app_map_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Map business applications & owners to active firewall flows (M49)."""
    _, conn, _, _, intel, *_ = _bootstrap(workspace)
    try:
        console.print_json(json.dumps(build_application_connectivity_map(conn, engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("unified-matrix")
def unified_matrix_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Build organization-wide Zone x Zone segmentation matrix & violations (M50)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norms = pr.list_latest_normalized_for_engagement(engagement)
        console.print_json(json.dumps(build_unified_segmentation_matrix(norms), indent=2))
    finally:
        intel.close()
        conn.close()


@access_req_app.command("submit")
def access_req_submit(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    requester: Annotated[str, typer.Option("--requester")],
    src: Annotated[str, typer.Option("--src")],
    dst: Annotated[str, typer.Option("--dst")],
    protocol: Annotated[str, typer.Option("--protocol", "--proto")] = "tcp",
    port: Annotated[int, typer.Option("--port", "-p")] = 443,
    justification: Annotated[str, typer.Option("--justification")] = "",
    app_name: Annotated[str | None, typer.Option("--app")] = None,
    src_zone: Annotated[str | None, typer.Option("--src-zone")] = None,
    dst_zone: Annotated[str | None, typer.Option("--dst-zone")] = None,
    expires_at: Annotated[str | None, typer.Option("--expires")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Submit a network access request with automated multi-hop risk assessment (M51)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        mgr = AccessRequestManager(conn, audit, pr)
        out = mgr.submit(
            engagement, requester, src, dst, protocol, port, justification,
            business_app=app_name, src_zone=src_zone, dst_zone=dst_zone, expires_at=expires_at,
        )
        console.print_json(json.dumps(out, indent=2))
    finally:
        intel.close()
        conn.close()


@access_req_app.command("decide")
def access_req_decide(
    request_id: Annotated[str, typer.Argument(help="Access request ID (NAR-...) ")],
    decision: Annotated[str, typer.Option("--decision", help="APPROVED|REJECTED|CLOSED")],
    approver: Annotated[str, typer.Option("--approver")],
    comment: Annotated[str, typer.Option("--comment")] = "",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Approve, reject, or close a network access request (M51)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        mgr = AccessRequestManager(conn, audit, pr)
        console.print_json(json.dumps(mgr.decide(request_id, decision, approver, comment), indent=2))
    finally:
        intel.close()
        conn.close()


@access_req_app.command("list")
def access_req_list(
    engagement: Annotated[str | None, typer.Option("--engagement", "-e")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """List network access requests (M51)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        console.print_json(json.dumps(AccessRequestManager(conn, audit, pr).list_requests(engagement), indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("design-change")
def design_change_cmd(
    request_id: Annotated[str, typer.Argument(help="Approved access request ID (NAR-...) ")],
    vendor: Annotated[str, typer.Option("--vendor", "-v")] = "fortinet",
    rule_id: Annotated[str, typer.Option("--rule-id")] = "PROPOSED-1",
    designer: Annotated[str, typer.Option("--designer")] = "analyst",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Generate advisory-only vendor CLI & rollback plan for an APPROVED request (M52)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        out = design_change_for_request(conn, audit, request_id, vendor=vendor, rule_id=rule_id, designer=designer)
        console.print_json(json.dumps(out, indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("verify-change")
def verify_change_cmd(
    request_id: Annotated[str, typer.Argument(help="Access request ID (NAR-...) ")],
    verifier: Annotated[str, typer.Option("--verifier")] = "analyst",
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Verify exact approved access & canary port denial on latest policy revisions (M53)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        out = verify_network_change(conn, audit, pr, request_id, verifier=verifier)
        console.print_json(json.dumps(out, indent=2))
    finally:
        intel.close()
        conn.close()


@app.command("hybrid-coverage")
def hybrid_coverage_cmd(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Display hybrid infrastructure coverage matrix across NGFW, virtual, cloud, WAF & planned (M54)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        norms = pr.list_latest_normalized_for_engagement(engagement)
        console.print_json(json.dumps(evaluate_hybrid_coverage(norms), indent=2))
    finally:
        intel.close()
        conn.close()


@assurance_app.command("run")
def assurance_run(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Execute continuous security assurance checks (CSA-01..06); exits 1 on FAIL (M55)."""
    _, conn, _, audit, intel, *_ = _bootstrap(workspace)
    try:
        pr = UnifiedPolicyRepository(conn, audit)
        rep = run_continuous_assurance(conn, audit, pr, intel, engagement)
        console.print_json(json.dumps(rep, indent=2))
        if rep["overall_status"] == "FAIL":
            raise typer.Exit(code=1)
    finally:
        intel.close()
        conn.close()


@app.command()
def report(
    engagement: Annotated[str, typer.Argument(help="Engagement ID")],
    formats: Annotated[str, typer.Option("--format", "-f")] = "pdf,excel,html,csv,json",
    client: Annotated[str, typer.Option("--client")] = "Client Organization",
    view: Annotated[str, typer.Option("--view", help="HTML report view: full|executive|technical|compliance|assessor")] = "full",
    primary_color: Annotated[str, typer.Option("--primary-color", help="Brand primary hex color")] = "#0F2B46",
    accent_color: Annotated[str, typer.Option("--accent-color", help="Brand accent hex color")] = "#C84B31",
    out_dir: Annotated[Path, typer.Option("--out-dir", "-o")] = Path("output"),
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Generate executive & technical reports for an engagement."""
    _, conn, repo, _, intel, *_ = _bootstrap(workspace)
    try:
        asms = repo.list_assessments(engagement_id=engagement)
        loaded = [x for a in asms if (x := repo.load_assessment(a["assessment_id"])) is not None]
        if not loaded:
            console.print(f"[red]No assessments found for engagement:[/red] {engagement}")
            raise typer.Exit(code=1)
        latest_res: dict[str, object] = {}
        for res, _norm in loaded:
            latest_res.setdefault(res.asset_id, res)
        results = list(latest_res.values())  # type: ignore[arg-type]
        brand = BrandingConfig(client_name=client, primary_color_hex=primary_color, accent_color_hex=accent_color)
        eng_meta = repo.get_engagement(engagement) or {"engagement_id": engagement}
        retests = repo.list_retests(engagement_id=engagement)
        fmts = {x.strip().lower() for x in formats.split(",")}
        out_dir.mkdir(parents=True, exist_ok=True)
        if "pdf" in fmts:
            console.print(f"→ PDF: {export_pdf(results, out_dir / f'{engagement}_report.pdf', brand, eng_meta, retests)}")  # type: ignore[arg-type]
        if "stig-ckl" in fmts or "ckl" in fmts:
            for r in results:
                console.print(f"→ STIG CKL: {export_stig_ckl(r, out_dir / f'{r.hostname}_{r.assessment_id}.ckl')}")  # type: ignore[arg-type,attr-defined]
        if "excel" in fmts or "xlsx" in fmts:
            console.print(f"→ Excel: {export_excel(results, out_dir / f'{engagement}_report.xlsx', brand)}")  # type: ignore[arg-type]
        if "html" in fmts:
            console.print(f"→ HTML: {export_html(results, out_dir / f'{engagement}_report.html', brand, intel_info=intel.stats(), report_view=view)}")  # type: ignore[arg-type]
        if "sarif" in fmts:
            console.print(f"→ SARIF: {export_sarif(results, out_dir / f'{engagement}_report.sarif')}")  # type: ignore[arg-type]
        if "csv" in fmts:
            console.print(f"→ CSV: {export_findings_csv(results, out_dir / f'{engagement}_findings.csv')}")  # type: ignore[arg-type]
            console.print(f"→ Inventory CSV: {export_inventory_csv(results, out_dir / f'{engagement}_inventory.csv')}")  # type: ignore[arg-type]
        if "json" in fmts:
            for r in results:
                console.print(f"→ JSON: {export_json(r, out_dir / f'{r.hostname}_{r.assessment_id}.json')}")  # type: ignore[arg-type,attr-defined]
    finally:
        intel.close()
        conn.close()


@app.command()
def dashboard(
    host: Annotated[str, typer.Option("--host", help="Bind address (default localhost only)")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8765,
    ssl_certfile: Annotated[Path | None, typer.Option("--ssl-certfile", help="Required TLS cert for non-loopback binding")] = None,
    ssl_keyfile: Annotated[Path | None, typer.Option("--ssl-keyfile", help="Required TLS key for non-loopback binding")] = None,
    workspace: Annotated[Path | None, typer.Option("--workspace")] = None,
) -> None:
    """Launch optional read-only local coverage dashboard (requires TIRFIREWALL_DASHBOARD_TOKEN)."""
    import os

    try:
        import uvicorn
    except ImportError as exc:
        console.print("[red]Install optional dashboard dependencies: pip install tirfirewall[dashboard][/red]")
        raise typer.Exit(code=1) from exc
    if not os.environ.get("TIRFIREWALL_DASHBOARD_TOKEN", "").strip():
        console.print("[red]Refusing to start dashboard: set TIRFIREWALL_DASHBOARD_TOKEN environment variable first.[/red]")
        raise typer.Exit(code=1)
    if host not in ("127.0.0.1", "localhost", "::1") and not (ssl_certfile and ssl_keyfile):
        console.print("[red]Refusing non-loopback dashboard binding without --ssl-certfile and --ssl-keyfile (S-05).[/red]")
        raise typer.Exit(code=1)
    from tirfirewall.dashboard.app import create_dashboard_app

    cfg = AppConfig(workspace_dir=workspace) if workspace else AppConfig()
    uvicorn.run(
        create_dashboard_app(cfg),
        host=host,
        port=port,
        ssl_certfile=str(ssl_certfile) if ssl_certfile else None,
        ssl_keyfile=str(ssl_keyfile) if ssl_keyfile else None,
    )


if __name__ == "__main__":
    app()
