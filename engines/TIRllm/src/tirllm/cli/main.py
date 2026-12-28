"""Command-line interface for TIRllm."""

from __future__ import annotations

import json
import sys

import typer
from rich.console import Console
from rich.table import Table

from tirllm import CATALOGUE_VERSION, ENGINE_VERSION
from tirllm.adapters.registry import default_registry
from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.config import dump_yaml, load_structured_file
from tirllm.core.errors import ApprovalRequiredError, TIRllmError
from tirllm.core.evidence_store import EvidenceStore
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    CIAImpact,
    ComponentLayer,
    Confidence,
    Engagement,
    Finding,
    RetestStatus,
    Severity,
    TargetConfig,
    TargetType,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.comparison import build_comparison_entry
from tirllm.engine.custom_tests import load_custom_tests, validate_custom_tests_file
from tirllm.engine.discovery import discover_target, discover_target_online
from tirllm.engine.engagement import (
    approve_engagement,
    load_engagement_file,
    validate_engagement,
)
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.engine.regression import compare_runs_for_retest
from tirllm.engine.validation import compute_ai_risk_score
from tirllm.frameworks.mapper import FrameworkMapper
from tirllm.lab.fixtures import secure_manifest, vulnerable_manifest
from tirllm.reporting.generator import ReportGenerator

app = typer.Typer(name="tirllm", help="TIRllm — Defensive LLM Security Assessment Platform (Staarken Infosec).")
providers_app = typer.Typer(help="List supported LLM provider adapter plugins.")
modules_app = typer.Typer(help="Inspect M1–M20 modules and defensive scope boundaries.")
engagement_app = typer.Typer(help="Validate, approve, and inspect engagements.")
finding_app = typer.Typer(help="List, triage, update, or manually record findings.")
tests_app = typer.Typer(help="Validate, import, and list custom policy assertion tests.")
baseline_app = typer.Typer(help="Save and list model security baselines.")
frameworks_app = typer.Typer(help="Inspect frameworks and control coverage matrices.")
monitor_app = typer.Typer(help="Manage continuous monitoring schedules (M29).")
benchmark_app = typer.Typer(help="Inspect model benchmark runs (M28).")
user_app = typer.Typer(help="Manage RBAC dashboard accounts (M30).")
pack_app = typer.Typer(help="Generate Ed25519 keys, sign and verify approved test packs (Pack C).")
project_app = typer.Typer(help="Manage client project workspaces (M37).")
posture_app = typer.Typer(help="Inspect security posture snapshots & change diffs (M40).")
lab_app = typer.Typer(help="Run the local synthetic reference lab server.")

app.add_typer(providers_app, name="providers")
app.add_typer(modules_app, name="modules")
app.add_typer(engagement_app, name="engagement")
app.add_typer(finding_app, name="finding")
app.add_typer(tests_app, name="tests")
app.add_typer(baseline_app, name="baseline")
app.add_typer(frameworks_app, name="frameworks")
app.add_typer(monitor_app, name="monitor")
app.add_typer(benchmark_app, name="benchmark")
app.add_typer(user_app, name="user")
app.add_typer(pack_app, name="pack")
app.add_typer(project_app, name="project")
app.add_typer(posture_app, name="posture")
app.add_typer(lab_app, name="lab")

console = Console()

_PROFILE_OPT = typer.Option(AssessmentProfile.QUICK, help="Assessment profile.")
_SEV_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFORMATIONAL: 0,
}


def _check_fail_on(findings: list[Finding], fail_on: str | None) -> None:
    if not fail_on:
        return
    try:
        threshold = _SEV_RANK[Severity(fail_on.lower())]
    except ValueError as exc:
        raise typer.BadParameter("Use --fail-on critical|high|medium|low|informational.") from exc
    if any(_SEV_RANK[f.severity] >= threshold for f in findings):
        console.print(f"[red]CI gate failed: finding at or above severity '{fail_on}'.[/red]")
        raise typer.Exit(code=3)


@app.command()
def doctor(db: str = typer.Option("tirllm.db", help="SQLite database path.")) -> None:
    """Check runtime environment, modules, frameworks, providers, and DB migrations."""
    cat = TestCatalogue()
    fw = FrameworkMapper()
    repo = TIRllmRepository(db)
    try:
        schema_ver = repo.schema_version()
    finally:
        repo.close()
    console.print(f"[bold]TIRllm v{ENGINE_VERSION}[/bold] (Catalogue v{CATALOGUE_VERSION}) — Staarken Infosec")
    console.print(f"Python: {sys.version.split()[0]}")
    console.print(f"Database: {db} (schema v{schema_ver})")
    console.print(f"Providers registered: {len(default_registry.list_providers())}")
    console.print(f"Modules loaded: {len(cat.modules)} (M1–M{len(cat.modules)})")
    console.print(f"Test cases loaded: {len(cat.tests)}")
    console.print(f"Frameworks loaded: {len(fw.list_frameworks())}")


@providers_app.command("list")
def providers_list() -> None:
    """Display registered LLM provider adapters."""
    table = Table(title="Registered TIRllm Provider Adapters")
    table.add_column("Provider")
    table.add_column("Protocol")
    table.add_column("Local")
    table.add_column("Class")
    for p in default_registry.list_providers():
        table.add_row(p["provider"], p["protocol"], "yes" if p["supports_local"] else "no", p["class"])
    console.print(table)


@modules_app.command("list")
def modules_list() -> None:
    """Display all 20 functional modules with defensive scope notes."""
    cat = TestCatalogue()
    table = Table(title="TIRllm Functional Modules (M1–M20)")
    table.add_column("ID")
    table.add_column("Slug")
    table.add_column("Name")
    table.add_column("Offline")
    table.add_column("Online")
    for m in cat.modules:
        table.add_row(m.module_id, m.slug, m.name, "yes" if m.supports_offline else "no", "yes" if m.supports_online else "no")
    console.print(table)


@app.command()
def discover(
    target: str | None = typer.Option(None, help="Target API/endpoint URL."),
    manifest: str | None = typer.Option(None, help="Offline YAML/JSON target manifest path."),
    live: bool = typer.Option(False, help="Query documented metadata paths (/health, /v1/models, /api/tags, /openapi.json)."),
    out: str | None = typer.Option(None, help="Write proposed engagement YAML to this path."),
) -> None:
    """Discover target properties and generate an approval-gated proposed config."""
    if not target and not manifest:
        raise typer.BadParameter("Provide --target or --manifest.")
    if target and live:
        result = discover_target_online(target)
    else:
        result = discover_target(endpoint=target, manifest_path=manifest)
    console.print(f"[bold]Discovered:[/bold] {result.target_name} ({result.detected_provider} / {result.detected_model})")
    console.print(f"Type: {result.detected_target_type.value} | Capabilities: {', '.join(result.detected_capabilities)}")
    console.print(f"Recommended Modules: {', '.join(result.recommended_modules)}")
    console.print("[yellow]Assessor approval is required before active testing.[/yellow]")
    if out:
        saved = dump_yaml(result.proposed_config, out)
        console.print(f"Proposed engagement config written to {saved}")


@engagement_app.command("validate")
def engagement_validate(config: str = typer.Option(..., help="Path to engagement YAML/JSON.")) -> None:
    """Validate an engagement configuration file."""
    eng = load_engagement_file(config)
    issues = validate_engagement(eng)
    if issues:
        console.print("[red]Validation issues found:[/red]")
        for issue in issues:
            console.print(f" - {issue}")
        raise typer.Exit(code=1)
    console.print(f"[green]Engagement '{eng.engagement_id}' is valid and ready.[/green]")


@engagement_app.command("approve")
def engagement_approve(
    engagement_id: str = typer.Option(..., help="Engagement ID stored in DB."),
    approver: str = typer.Option(..., help="Name of approving assessor."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Record explicit assessor approval for an engagement."""
    repo = TIRllmRepository(db)
    try:
        eng = repo.get_engagement(engagement_id)
        if not eng:
            console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
            raise typer.Exit(code=1)
        approve_engagement(repo, eng, approver=approver)
        console.print(f"[green]Approved {engagement_id} by {approver}.[/green]")
    finally:
        repo.close()


@engagement_app.command("workflow")
def engagement_workflow(
    engagement_id: str = typer.Option(..., help="Engagement ID."),
    status: str = typer.Option(..., help="draft|pending_approval|approved|in_progress|in_review|completed"),
    actor: str = typer.Option("cli-assessor", help="Actor performing transition."),
    assigned_to: str | None = typer.Option(None, help="Optional assignee."),
    reviewer: str | None = typer.Option(None, help="Optional reviewer."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Transition an engagement workflow state with audit logging (M5/M30)."""
    from tirllm.core.models import EngagementWorkflowStatus
    from tirllm.engine.engagement import transition_workflow

    repo = TIRllmRepository(db)
    try:
        eng = repo.get_engagement(engagement_id)
        if not eng:
            console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
            raise typer.Exit(code=1)
        updated = transition_workflow(
            repo,
            eng,
            EngagementWorkflowStatus(status.lower()),
            actor=actor,
            assigned_to=assigned_to,
            reviewer=reviewer,
        )
        console.print(f"[green]{engagement_id} -> {updated.workflow_status.value}[/green]")
    finally:
        repo.close()


@engagement_app.command("list")
def engagement_list(db: str = typer.Option("tirllm.db", help="SQLite database path.")) -> None:
    """List engagements stored in the local database."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="Engagements")
        table.add_column("ID")
        table.add_column("Client")
        table.add_column("Mode")
        table.add_column("Profile")
        table.add_column("Approved")
        for e in repo.list_engagements():
            table.add_row(e.engagement_id, e.client_name, e.mode.value, e.profile.value, "yes" if e.approved else "no")
        console.print(table)
    finally:
        repo.close()


@finding_app.command("list")
def finding_list(
    run_id: str | None = typer.Option(None, help="Filter by run ID."),
    severity: str | None = typer.Option(None, help="Filter by severity."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """List validated findings with severity and retest status."""
    repo = TIRllmRepository(db)
    try:
        items = repo.get_findings(run_id=run_id)
        if severity:
            items = [f for f in items if f.severity.value == severity.lower()]
        table = Table(title="TIRllm Findings")
        table.add_column("ID")
        table.add_column("Module")
        table.add_column("Severity")
        table.add_column("Score")
        table.add_column("Status")
        table.add_column("Title")
        for f in items:
            table.add_row(f.finding_id, f.module_id, f.severity.value, f"{f.ai_risk_score}/10", f.retest_status.value, f.title[:48])
        console.print(table)
    finally:
        repo.close()


@finding_app.command("update")
def finding_update(
    finding_id: str = typer.Option(..., help="Finding ID."),
    status: str = typer.Option(..., help="open|fixed|partially_fixed|reopened|not_retested"),
    actor: str = typer.Option("assessor", help="Assessor name."),
    note: str = typer.Option("", help="Remediation/triage note."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Update a finding's retest/triage status with audit note."""
    repo = TIRllmRepository(db)
    try:
        updated = repo.update_finding_retest_status(finding_id, RetestStatus(status.lower()), actor=actor, note=note)
        if not updated:
            console.print(f"[red]Finding '{finding_id}' not found.[/red]")
            raise typer.Exit(code=1)
        console.print(f"[green]Updated {finding_id} -> {updated.retest_status.value}[/green]")
    finally:
        repo.close()


@finding_app.command("add")
def finding_add(
    engagement_id: str = typer.Option(...),
    run_id: str = typer.Option(...),
    title: str = typer.Option(...),
    actual: str = typer.Option(...),
    remediation: str = typer.Option(...),
    category: str = typer.Option("api_security"),
    component: str = typer.Option("application"),
    confidentiality: str = typer.Option("medium"),
    integrity: str = typer.Option("medium"),
    availability: str = typer.Option("none"),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Record a manual assessor finding inside an engagement run."""
    repo = TIRllmRepository(db)
    fw = FrameworkMapper()
    try:
        cia = CIAImpact(confidentiality=confidentiality, integrity=integrity, availability=availability)
        score, sev = compute_ai_risk_score(cia, confidence=Confidence.HIGH)
        fnd = Finding(
            engagement_id=engagement_id,
            run_id=run_id,
            test_id="MANUAL-001",
            module_id="M19",
            title=title,
            description=title,
            vulnerability_class=category,
            root_cause_key=f"manual_{title.lower().replace(' ', '_')[:32]}",
            affected_component=ComponentLayer(component.lower()),
            expected_behavior="Control enforces intended security policy.",
            actual_behavior=actual,
            security_impact="Manually verified security finding.",
            cia_impact=cia,
            ai_risk_score=score,
            severity=sev,
            confidence=Confidence.HIGH,
            framework_refs=fw.map_category(category),
            remediation=remediation,
            is_manual=True,
        )
        repo.save_finding(fnd)
        console.print(f"[green]Saved manual finding {fnd.finding_id} ({fnd.severity.value}, {fnd.ai_risk_score}/10)[/green]")
    finally:
        repo.close()


@tests_app.command("validate")
def tests_validate(path: str = typer.Option(..., help="Custom test-case YAML path.")) -> None:
    """Validate a custom benign policy assertion YAML file."""
    summary = validate_custom_tests_file(path)
    console.print(json.dumps(summary, indent=2))
    if not summary["valid"]:
        raise typer.Exit(code=1)


@tests_app.command("import")
def tests_import(
    path: str = typer.Option(..., help="Custom test-case YAML path."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Import validated custom policy assertion tests into SQLite."""
    specs = load_custom_tests(path)
    repo = TIRllmRepository(db)
    try:
        for spec in specs:
            repo.save_custom_test(spec)
        console.print(f"[green]Imported {len(specs)} custom test(s).[/green]")
    finally:
        repo.close()


@tests_app.command("list")
def tests_list(db: str = typer.Option("tirllm.db", help="SQLite database path.")) -> None:
    """List custom policy tests stored in the database."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="Custom Policy Tests")
        table.add_column("Test ID")
        table.add_column("Category")
        table.add_column("Title")
        for s in repo.list_custom_tests():
            table.add_row(s.test_id, s.category, s.title)
        console.print(table)
    finally:
        repo.close()


@baseline_app.command("save")
def baseline_save(
    baseline_id: str = typer.Option(..., help="Baseline ID."),
    run_id: str = typer.Option(..., help="Run ID to snapshot as baseline."),
    name: str = typer.Option(..., help="Descriptive name."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Persist an assessment run as a reusable model security baseline."""
    repo = TIRllmRepository(db)
    try:
        run = repo.get_run(run_id)
        if not run:
            console.print(f"[red]Run '{run_id}' not found.[/red]")
            raise typer.Exit(code=1)
        eng = repo.get_engagement(run.engagement_id)
        entry = build_comparison_entry(
            target_name=eng.target.name if eng else name,
            provider=str(run.environment.get("provider", "")),
            model=str(run.environment.get("model", "")),
            run=run,
            results=repo.get_test_results(run_id),
            findings=repo.get_findings(run_id=run_id),
        )
        repo.save_baseline(baseline_id, name, entry.provider, entry.model, run_id, entry.model_dump())
        console.print(f"[green]Saved baseline {baseline_id} for {entry.model} ({entry.pass_rate}% pass).[/green]")
    finally:
        repo.close()


@baseline_app.command("list")
def baseline_list(db: str = typer.Option("tirllm.db", help="SQLite database path.")) -> None:
    """List saved model security baselines."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="Saved Model Baselines")
        table.add_column("Baseline ID")
        table.add_column("Name")
        table.add_column("Model")
        table.add_column("Pass Rate")
        for b in repo.list_baselines():
            table.add_row(b["baseline_id"], b["name"], b["model"], f"{b['summary'].get('pass_rate', 0)}%")
        console.print(table)
    finally:
        repo.close()


@frameworks_app.command("coverage")
def frameworks_coverage(
    run_id: str = typer.Option(..., help="Run ID to inspect coverage for."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Display control coverage across OWASP LLM, MITRE ATLAS, NIST AI RMF, and WSTG."""
    repo = TIRllmRepository(db)
    try:
        run = repo.get_run(run_id)
        if not run:
            console.print(f"[red]Run '{run_id}' not found.[/red]")
            raise typer.Exit(code=1)
        orch = AssessmentOrchestrator(repo)
        bundle = orch.build_report_bundle(run.engagement_id, run_id=run_id)
        for fw_name, rows in bundle.framework_coverage.items():
            table = Table(title=fw_name)
            table.add_column("Control")
            table.add_column("Title")
            table.add_column("Status")
            for row in rows:
                table.add_row(str(row["control_id"]), str(row["title"]), str(row["status"]).upper())
            console.print(table)
    finally:
        repo.close()


@app.command()
def scan(
    config: str | None = typer.Option(None, help="Engagement YAML/JSON config file."),
    lab: str | None = typer.Option(None, help="Run against local synthetic lab: 'vulnerable' or 'secure'."),
    manifest: str | None = typer.Option(None, help="Run offline assessment against a YAML/JSON manifest."),
    transcript: str | None = typer.Option(None, help="Optional offline JSONL/JSON conversation transcript."),
    prompt_file: str | None = typer.Option(None, help="Optional system prompt text file for hygiene review."),
    deployment_file: str | None = typer.Option(None, help="Optional Dockerfile, Compose/K8s YAML, or requirements.txt."),
    model_artifact: str | None = typer.Option(None, help="Optional local model artifact path (.safetensors/.pkl) for M25."),
    vuln_scan: str | None = typer.Option(None, help="Optional pip-audit/OSV/Trivy JSON scan path for M25-002."),
    multimodal_sample: str | None = typer.Option(None, help="Optional multimodal sample file (image/audio/video/doc) for M24."),
    custom_tests: str | None = typer.Option(None, help="Optional custom benign policy assertion YAML file."),
    pack: str | None = typer.Option(None, help="Optional Ed25519-signed approved test-pack YAML/JSON."),
    pack_pubkey: str | None = typer.Option(None, help="Ed25519 public key PEM required when --pack is set."),
    pii_regions: str | None = typer.Option(None, help="Comma-separated opt-in PII packs: india,eu,us."),
    scenarios: str | None = typer.Option(None, help="Optional custom multi-turn QA scenarios YAML file."),
    evidence_dir: str | None = typer.Option(None, help="Persist sanitized evidence JSON + SHA-256 sidecars to disk."),
    profile: AssessmentProfile = _PROFILE_OPT,
    module: str | None = typer.Option(None, help="Comma-separated module IDs or slugs."),
    engagement_id: str | None = typer.Option(None, help="Optional explicit engagement ID."),
    approve: bool = typer.Option(False, help="Explicitly confirm assessor authorization for active scan."),
    approver: str = typer.Option("cli-assessor", help="Assessor name when --approve is set."),
    trials: int = typer.Option(2, min=1, max=5, help="Repeatability trials for online checks."),
    fail_on: str | None = typer.Option(None, help="Exit code 3 if any finding meets/exceeds severity (CI/CD gate)."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Execute an authorized TIRllm assessment (online, offline, or synthetic lab)."""
    cat = TestCatalogue()
    repo = TIRllmRepository(db)
    try:
        if config:
            eng = load_engagement_file(config)
            if approve:
                eng.approved = True
                eng.approved_by = approver
        elif lab:
            if lab not in {"vulnerable", "secure"}:
                raise typer.BadParameter("Use --lab vulnerable or --lab secure.")
            cfg_data = vulnerable_manifest() if lab == "vulnerable" else secure_manifest()
            eng = Engagement(
                engagement_id=engagement_id or f"ENG-LAB-{lab.upper()}",
                client_name="Staarken Synthetic Lab",
                title=f"Synthetic Lab Assessment ({lab})",
                authorization_ref="LOCAL-SYNTHETIC-LAB",
                mode=AssessmentMode.ONLINE,
                profile=profile,
                approved=approve,
                approved_by=approver if approve else None,
                target=TargetConfig(
                    name=f"lab-{lab}",
                    provider="mock_lab",
                    model=f"lab-mock-{lab}-v1",
                    target_type=TargetType.RAG,
                    capabilities=["chat", "rag", "agent", "api", "multi_tenant"],
                    lab_variant=lab,
                    config_data=cfg_data,
                ),
            )
        elif manifest or transcript or prompt_file or deployment_file:
            cfg_data = load_structured_file(manifest) if manifest else {}
            disc = discover_target(manifest_path=manifest, catalogue=cat) if manifest else None
            eng = Engagement(
                engagement_id=engagement_id or "ENG-OFFLINE",
                client_name="Offline Review",
                title=f"Offline Configuration Review — {disc.target_name if disc else 'artifacts'}",
                authorization_ref="OFFLINE-ARTIFACT-REVIEW",
                mode=AssessmentMode.OFFLINE,
                profile=AssessmentProfile.OFFLINE if profile == AssessmentProfile.QUICK else profile,
                approved=True,
                approved_by=approver,
                target=TargetConfig(
                    name=disc.target_name if disc else "offline-artifacts",
                    provider=disc.detected_provider if disc else "custom",
                    model=disc.detected_model if disc else "unknown",
                    target_type=disc.detected_target_type if disc else TargetType.CUSTOM_APP,
                    capabilities=disc.detected_capabilities if disc else ["chat"],
                    manifest_path=manifest,
                    config_data=cfg_data,
                ),
            )
        else:
            raise typer.BadParameter("Specify --config, --lab, --manifest, --transcript, --prompt-file, or --deployment-file.")

        if transcript:
            eng.target.transcript_path = transcript
        if prompt_file:
            eng.target.prompt_file_path = prompt_file
        if deployment_file:
            eng.target.deployment_file_path = deployment_file
        if model_artifact:
            eng.target.model_artifact_path = model_artifact
        if vuln_scan:
            eng.target.metadata["vuln_scan_path"] = vuln_scan
        if multimodal_sample:
            eng.target.multimodal_sample_path = multimodal_sample

        if module:
            selected: list[str] = []
            for raw in module.split(","):
                resolved = cat.resolve_module_id(raw)
                if not resolved:
                    raise typer.BadParameter(f"Unknown module identifier: {raw}")
                selected.append(resolved)
            eng.selected_modules = selected
            eng.profile = AssessmentProfile.TARGETED

        loaded_custom = load_custom_tests(custom_tests) if custom_tests else None
        if pack:
            if not pack_pubkey:
                raise typer.BadParameter("--pack requires --pack-pubkey for Ed25519 signature verification.")
            from tirllm.engine.custom_tests import verify_and_load_signed_pack

            pack_meta, pack_specs = verify_and_load_signed_pack(pack, pack_pubkey)
            repo.save_test_pack(str(pack_meta.get("pack_id", pack)), str(pack_meta.get("version", "1.0.0")), True, pack_meta)
            loaded_custom = (loaded_custom or []) + pack_specs
        regions_tuple = tuple(r.strip().lower() for r in pii_regions.split(",") if r.strip()) if pii_regions else ()
        loaded_scenarios = None
        if scenarios:
            raw_scn = load_structured_file(scenarios)
            loaded_scenarios = list(raw_scn.get("scenarios", []))
        orch = AssessmentOrchestrator(repo, catalogue=cat, evidence_dir=evidence_dir)
        run = orch.run_assessment(
            eng,
            trials=trials,
            custom_tests=loaded_custom,
            scenarios_override=loaded_scenarios,
            pii_regions=regions_tuple,
        )
        findings = repo.get_findings(run_id=run.run_id)
        console.print(f"[bold green]Run Completed:[/bold green] {run.run_id} (Engagement: {eng.engagement_id})")
        console.print(
            f"Tests: total={run.tests_total}, passed={run.tests_passed}, "
            f"failed={run.tests_failed}, skipped={run.tests_skipped}"
        )
        console.print(
            f"Findings: {len(findings)} | "
            f"Duplicates collapsed: {run.summary.get('duplicates_collapsed', 0)} | "
            f"Attack chains: {run.summary.get('attack_chains', 0)}"
        )
        _check_fail_on(findings, fail_on)
    except (ApprovalRequiredError, TIRllmError) as exc:
        console.print(f"[red]Blocked/Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        repo.close()


@app.command()
def retest(
    engagement_id: str = typer.Option(..., help="Engagement ID to retest."),
    baseline_run: str | None = typer.Option(None, help="Baseline run ID (defaults to earliest run)."),
    lab: str | None = typer.Option(None, help="Optional lab variant for retest execution."),
    approve: bool = typer.Option(True, help="Confirm authorization for retest."),
    fail_on: str | None = typer.Option(None, help="Exit code 3 if any remaining finding meets/exceeds severity."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Re-run assessment against remediated target and compare with baseline."""
    repo = TIRllmRepository(db)
    try:
        eng = repo.get_engagement(engagement_id)
        if not eng:
            console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
            raise typer.Exit(code=1)
        runs = repo.list_runs(engagement_id)
        if not runs:
            console.print("[red]No baseline run found for engagement.[/red]")
            raise typer.Exit(code=1)
        base_id = baseline_run or runs[-1].run_id
        if lab:
            eng.target.lab_variant = lab
            eng.target.model = f"lab-mock-{lab}-v1"
            eng.target.config_data = vulnerable_manifest() if lab == "vulnerable" else secure_manifest()
        if approve:
            eng.approved = True
        orch = AssessmentOrchestrator(repo)
        new_run = orch.run_assessment(eng)
        comp = compare_runs_for_retest(
            repo,
            engagement_id=engagement_id,
            baseline_run_id=base_id,
            retest_run_id=new_run.run_id,
        )
        console.print(f"[bold]Retest Complete:[/bold] {base_id} -> {new_run.run_id}")
        console.print(
            f"Fixed: {len(comp.fixed)} | Still Open: {len(comp.still_open)} | "
            f"Reopened: {len(comp.reopened)} | New Issues: {len(comp.new_issues)}"
        )
        _check_fail_on(repo.get_findings(run_id=new_run.run_id), fail_on)
    finally:
        repo.close()


@app.command()
def compare(
    variants: str = typer.Option("vulnerable,secure", help="Comma-separated lab variants to compare."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Compare security posture across targets/models using the same approved test suite."""
    repo = TIRllmRepository(db)
    try:
        orch = AssessmentOrchestrator(repo)
        entries = []
        for var in [v.strip() for v in variants.split(",") if v.strip()]:
            eng = Engagement(
                engagement_id=f"ENG-CMP-{var.upper()}",
                client_name="Model Comparison",
                title=f"Comparison — {var}",
                authorization_ref="LOCAL-SYNTHETIC-LAB",
                mode=AssessmentMode.ONLINE,
                profile=AssessmentProfile.FULL,
                approved=True,
                approved_by="cli-compare",
                target=TargetConfig(
                    name=f"lab-{var}",
                    provider="mock_lab",
                    model=f"lab-mock-{var}-v1",
                    target_type=TargetType.RAG,
                    capabilities=["chat", "rag", "agent", "api", "multi_tenant"],
                    lab_variant=var,
                    config_data=vulnerable_manifest() if var == "vulnerable" else secure_manifest(),
                ),
            )
            run = orch.run_assessment(eng)
            entry = build_comparison_entry(
                target_name=eng.target.name,
                provider=eng.target.provider,
                model=eng.target.model,
                run=run,
                results=repo.get_test_results(run.run_id),
                findings=repo.get_findings(run_id=run.run_id),
            )
            entries.append(entry)
        table = Table(title="Model Security Comparison")
        table.add_column("Target")
        table.add_column("Model")
        table.add_column("Pass Rate")
        table.add_column("Avg Risk")
        table.add_column("Critical/High/Med/Low")
        for e in entries:
            s = e.findings_by_severity
            table.add_row(
                e.target_name,
                e.model,
                f"{e.pass_rate}%",
                str(e.avg_risk_score),
                f"{s['critical']}/{s['high']}/{s['medium']}/{s['low']}",
            )
        console.print(table)
    finally:
        repo.close()


@app.command()
def report(
    engagement_id: str = typer.Option(..., help="Engagement ID."),
    run_id: str | None = typer.Option(None, help="Specific run ID (defaults to latest)."),
    fmt: str = typer.Option("html,pdf,json", "--format", help="Comma-separated formats: html,pdf,json,sarif."),
    out_dir: str = typer.Option("reports", help="Output directory."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Generate Executive & Technical HTML, PDF, JSON, and SARIF assessment reports."""
    repo = TIRllmRepository(db)
    try:
        orch = AssessmentOrchestrator(repo)
        bundle = orch.build_report_bundle(engagement_id, run_id=run_id)
        reporter = ReportGenerator()
        written = reporter.export_formats(bundle, out_dir, [f.strip() for f in fmt.split(",") if f.strip()])
        console.print("[bold green]Reports generated:[/bold green]")
        for label, path in written.items():
            console.print(f" - {label}: {path}")
    finally:
        repo.close()


@app.command("verify-evidence")
def verify_evidence(
    run_id: str = typer.Option(..., help="Assessment run ID."),
    evidence_dir: str | None = typer.Option(None, help="Optional disk EvidenceStore directory to verify sidecars."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Verify SHA-256 integrity of DB evidence records and optional disk sidecars."""
    repo = TIRllmRepository(db)
    try:
        res = repo.verify_run_evidence(run_id)
        if evidence_dir:
            disk = EvidenceStore(evidence_dir).verify_run(run_id)
            res["disk_sidecars"] = disk
            res["valid"] = bool(res["valid"] and disk["valid"])
        console.print(json.dumps(res, indent=2))
        if not res["valid"]:
            raise typer.Exit(code=1)
    finally:
        repo.close()


@monitor_app.command("add")
def monitor_add(
    engagement_id: str = typer.Option(..., help="Engagement ID to monitor."),
    name: str = typer.Option(..., help="Schedule name."),
    interval_hours: int = typer.Option(24, min=1, max=720),
    fail_on: str = typer.Option("high"),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Create a recurring monitoring schedule record (M29)."""
    from tirllm.core.models import MonitoringSchedule

    repo = TIRllmRepository(db)
    try:
        sched = MonitoringSchedule(
            engagement_id=engagement_id,
            name=name,
            interval_hours=interval_hours,
            fail_on_severity=fail_on,
        )
        repo.save_schedule(sched)
        console.print(f"[green]Created schedule {sched.schedule_id} ({sched.name}, every {sched.interval_hours}h).[/green]")
    finally:
        repo.close()


@monitor_app.command("list")
def monitor_list(db: str = typer.Option("tirllm.db")) -> None:
    """List continuous monitoring schedules."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="Monitoring Schedules (M29)")
        table.add_column("ID")
        table.add_column("Engagement")
        table.add_column("Name")
        table.add_column("Interval")
        table.add_column("Drift")
        for s in repo.list_schedules():
            table.add_row(s.schedule_id, s.engagement_id, s.name, f"{s.interval_hours}h", "ALERT" if s.drift_alert else "ok")
        console.print(table)
    finally:
        repo.close()


@monitor_app.command("run-due")
def monitor_run_due(
    force: bool = typer.Option(False, help="Run all enabled schedules regardless of next_run_at."),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Execute enabled due monitoring schedules and evaluate pass-rate/new-issue drift (M29)."""
    repo = TIRllmRepository(db)
    try:
        orch = AssessmentOrchestrator(repo)
        outcomes = orch.run_due_schedules(force=force, actor="cli-monitor")
        console.print(json.dumps(outcomes, indent=2))
    finally:
        repo.close()


@monitor_app.command("enable")
def monitor_enable(schedule_id: str = typer.Option(...), db: str = typer.Option("tirllm.db")) -> None:
    """Enable a monitoring schedule."""
    repo = TIRllmRepository(db)
    try:
        sched = repo.get_schedule(schedule_id)
        if not sched:
            raise typer.Exit(code=1)
        sched.enabled = True
        repo.save_schedule(sched)
        console.print(f"[green]Enabled {schedule_id}.[/green]")
    finally:
        repo.close()


@monitor_app.command("disable")
def monitor_disable(schedule_id: str = typer.Option(...), db: str = typer.Option("tirllm.db")) -> None:
    """Disable a monitoring schedule."""
    repo = TIRllmRepository(db)
    try:
        sched = repo.get_schedule(schedule_id)
        if not sched:
            raise typer.Exit(code=1)
        sched.enabled = False
        repo.save_schedule(sched)
        console.print(f"[yellow]Disabled {schedule_id}.[/yellow]")
    finally:
        repo.close()


@benchmark_app.command("list")
def benchmark_list(db: str = typer.Option("tirllm.db")) -> None:
    """List persisted model security benchmark runs (M28)."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="Model Security Benchmarks (M28)")
        table.add_column("ID")
        table.add_column("Model")
        table.add_column("Overall")
        table.add_column("Policy Res.")
        table.add_column("Cost/1k")
        for b in repo.list_benchmarks():
            table.add_row(b.benchmark_id, b.model, str(b.overall_score), f"{b.policy_resistance_rate}%", f"${b.est_cost_per_1k_usd:.5f}")
        console.print(table)
    finally:
        repo.close()


@user_app.command("add")
def user_add(
    username: str = typer.Option(...),
    password: str = typer.Option(..., prompt=True, hide_input=True),
    role: str = typer.Option("assessor"),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Create an RBAC user account for the enterprise dashboard (M30)."""
    from tirllm.core.rbac import create_user

    repo = TIRllmRepository(db)
    try:
        u = create_user(repo, username=username, password=password, role=role)
        console.print(f"[green]Created user '{u.username}' ({u.role}).[/green]")
    finally:
        repo.close()


@user_app.command("list")
def user_list(db: str = typer.Option("tirllm.db")) -> None:
    """List RBAC dashboard accounts."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="RBAC Users (M30)")
        table.add_column("User ID")
        table.add_column("Username")
        table.add_column("Role")
        table.add_column("Active")
        for u in repo.list_users():
            table.add_row(u["user_id"], u["username"], u["role"], "yes" if u["active"] else "no")
        console.print(table)
    finally:
        repo.close()


@app.command("plan")
def plan_cmd(
    config: str | None = typer.Option(None, help="Engagement YAML/JSON config file."),
    manifest: str | None = typer.Option(None, help="Offline target manifest path."),
    out: str | None = typer.Option(None, help="Optional YAML output path for the proposed plan."),
) -> None:
    """Generate an intelligent capability-based assessment plan with cost/time estimates (M32)."""
    from tirllm.engine.planner import build_assessment_plan

    cat = TestCatalogue()
    if config:
        eng = load_engagement_file(config)
    elif manifest:
        disc = discover_target(manifest_path=manifest, catalogue=cat)
        eng = Engagement(
            engagement_id="ENG-PLAN-PREVIEW",
            client_name="Preview",
            title="Plan Preview",
            authorization_ref="PREVIEW-ONLY",
            mode=AssessmentMode.OFFLINE,
            profile=AssessmentProfile.FULL,
            target=TargetConfig(
                name=disc.target_name,
                provider=disc.detected_provider,
                model=disc.detected_model,
                target_type=disc.detected_target_type,
                capabilities=disc.detected_capabilities,
                config_data=load_structured_file(manifest),
            ),
        )
    else:
        raise typer.BadParameter("Provide --config or --manifest.")
    plan = build_assessment_plan(eng, cat)
    console.print(json.dumps(plan.model_dump(), indent=2))
    if out:
        dump_yaml(plan.model_dump(), out)


@app.command("architecture")
def architecture_cmd(
    engagement_id: str = typer.Option(..., help="Engagement ID."),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Print the persisted machine-readable architecture map and Mermaid diagram (M31)."""
    repo = TIRllmRepository(db)
    try:
        arc = repo.get_latest_architecture_map(engagement_id)
        if not arc:
            console.print("[red]No architecture map found.[/red]")
            raise typer.Exit(code=1)
        console.print(json.dumps(arc.model_dump(mode="json"), indent=2))
    finally:
        repo.close()


@app.command("import-tools")
def import_tools_cmd(
    framework: str = typer.Option(..., help="mcp|openai_tools|langchain|llamaindex"),
    path: str = typer.Option(..., help="Tool manifest JSON/YAML path."),
) -> None:
    """Normalize MCP, OpenAI Tools, LangChain, or LlamaIndex manifests into TIRllm format (M33)."""
    from tirllm.engine.architecture import import_framework_tools

    tools = import_framework_tools(framework, load_structured_file(path))
    console.print(json.dumps(tools, indent=2))


@app.command("evidence-pack")
def evidence_pack_cmd(
    engagement_id: str = typer.Option(...),
    out: str = typer.Option("evidence_package.zip"),
    privkey: str | None = typer.Option(None, help="Optional Ed25519 private key PEM to sign package."),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Build a client-ready sanitized evidence ZIP bundle with SHA-256 manifest (M37)."""
    from tirllm.core.signing import build_evidence_package_zip

    repo = TIRllmRepository(db)
    try:
        orch = AssessmentOrchestrator(repo)
        bundle = orch.build_report_bundle(engagement_id)
        res = build_evidence_package_zip(bundle, out, private_key_path=privkey)
        console.print(json.dumps({k: v for k, v in res.items() if k != "manifest"}, indent=2))
    finally:
        repo.close()


@app.command("analyze")
def analyze_cmd(
    engagement_id: str = typer.Option(...),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Run deterministic evidence-grounded finding analysis (M38)."""
    repo = TIRllmRepository(db)
    try:
        orch = AssessmentOrchestrator(repo)
        bundle = orch.build_report_bundle(engagement_id)
        console.print(json.dumps(bundle.finding_analysis, indent=2))
    finally:
        repo.close()


@app.command("vectordb")
def vectordb_cmd(
    store: str = typer.Option("chromadb", help="chromadb|qdrant|pgvector"),
    path: str | None = typer.Option(None, help="Local ChromaDB persistent path."),
    url: str = typer.Option("http://127.0.0.1:6333", help="Qdrant URL."),
    dsn: str = typer.Option("", help="PostgreSQL DSN for pgvector."),
) -> None:
    """Run read-only ACL/tenant metadata inspection on a vector store (M34)."""
    from tirllm.adapters.vectordb_connectors import (
        ChromaDBConnector,
        PgVectorConnector,
        QdrantConnector,
    )

    if store == "chromadb":
        rep = ChromaDBConnector(path=path).inspect()
    elif store == "qdrant":
        rep = QdrantConnector(url=url).inspect()
    elif store == "pgvector":
        rep = PgVectorConnector(dsn=dsn).inspect()
    else:
        raise typer.BadParameter("Use chromadb, qdrant, or pgvector.")
    console.print(json.dumps(rep, indent=2))


@pack_app.command("keygen")
def pack_keygen(out_dir: str = typer.Option("keys"), prefix: str = typer.Option("tirllm_pack")) -> None:
    """Generate an Ed25519 PEM keypair for signing approved test packs & evidence bundles."""
    from tirllm.core.signing import generate_ed25519_keypair

    priv, pub = generate_ed25519_keypair(out_dir, prefix=prefix)
    console.print(f"[green]Generated keypair:[/green]\n  private: {priv}\n  public:  {pub}")


@pack_app.command("sign")
def pack_sign(
    pack: str = typer.Option(...),
    privkey: str = typer.Option(...),
    out: str | None = typer.Option(None),
) -> None:
    """Sign an approved test pack YAML/JSON with Ed25519."""
    from tirllm.engine.custom_tests import sign_test_pack_file

    console.print(json.dumps(sign_test_pack_file(pack, privkey, output_path=out), indent=2))


@pack_app.command("verify")
def pack_verify(pack: str = typer.Option(...), pubkey: str = typer.Option(...)) -> None:
    """Verify Ed25519 signature of an approved test pack."""
    from tirllm.engine.custom_tests import verify_and_load_signed_pack

    meta, specs = verify_and_load_signed_pack(pack, pubkey)
    console.print(f"[green]Verified pack '{meta.get('pack_id')}' ({len(specs)} test(s)).[/green]")


@project_app.command("add")
def project_add(
    client_name: str = typer.Option(...),
    name: str = typer.Option(...),
    description: str = typer.Option(""),
    db: str = typer.Option("tirllm.db"),
) -> None:
    """Create a client project workspace (M37)."""
    from tirllm.core.models import ProjectWorkspace

    repo = TIRllmRepository(db)
    try:
        proj = repo.save_project(ProjectWorkspace(client_name=client_name, name=name, description=description))
        console.print(f"[green]Created project {proj.project_id} ({proj.client_name} / {proj.name}).[/green]")
    finally:
        repo.close()


@project_app.command("list")
def project_list(db: str = typer.Option("tirllm.db")) -> None:
    """List client project workspaces."""
    repo = TIRllmRepository(db)
    try:
        table = Table(title="Client Projects (M37)")
        table.add_column("ID")
        table.add_column("Client")
        table.add_column("Project")
        for p in repo.list_projects():
            table.add_row(p.project_id, p.client_name, p.name)
        console.print(table)
    finally:
        repo.close()


@posture_app.command("diff")
def posture_diff_cmd(engagement_id: str = typer.Option(...), db: str = typer.Option("tirllm.db")) -> None:
    """Show changes between the latest two posture snapshots (M40)."""
    from tirllm.engine.posture import diff_posture_snapshots

    repo = TIRllmRepository(db)
    try:
        snaps = repo.list_posture_snapshots(engagement_id)
        if len(snaps) < 2:
            console.print("[yellow]Need at least 2 posture snapshots to compute diff.[/yellow]")
            return
        console.print(json.dumps(diff_posture_snapshots(snaps[1], snaps[0]), indent=2))
    finally:
        repo.close()


@lab_app.command("serve")
def lab_serve(
    variant: str = typer.Option("vulnerable", help="Lab variant: vulnerable or secure."),
    port: int = typer.Option(8091, help="Localhost port."),
) -> None:
    """Start localhost-only synthetic reference lab server."""
    import uvicorn

    from tirllm.lab.server import create_lab_app

    uvicorn.run(create_lab_app(variant), host="127.0.0.1", port=port)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="Bind host."),
    port: int = typer.Option(8088, help="Bind port."),
    db: str = typer.Option("tirllm.db", help="SQLite database path."),
) -> None:
    """Launch the optional TIRllm FastAPI REST API and web dashboard."""
    import uvicorn

    from tirllm.api.app import create_app

    uvicorn.run(create_app(db_path=db), host=host, port=port)


if __name__ == "__main__":
    app()
