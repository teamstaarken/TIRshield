"""TIRdb Command-Line Interface (Typer + Rich)."""

from __future__ import annotations

import json
import platform
import shutil
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import APP_NAME, PRODUCT_SUBTITLE, RELEASE_TYPE, __version__
from .connectors import list_supported_databases
from .core.correlation import TIREcosystemIntegrator
from .core.models import (
    AssessmentType,
    AuthProfile,
    EngagementRecord,
    ModuleExecutionResult,
    RetestStatus,
    SafetyOptions,
    TargetAsset,
)
from .core.safety import AuthorizationError, EmergencyStopError, ScopeViolationError
from .core.secrets import EncryptedSecretVault, SecretRedactor
from .core.storage import TIRdbStorage
from .discovery.scanner import DatabaseDiscoveryScanner
from .engine.orchestrator import AssessmentOrchestrator
from .engine.retest import RetestEngine
from .intel.cve_manager import CVEIntelManager
from .reporting import BrandingConfig, ReportGenerator, TIRdbWebDashboard, generate_cyclonedx_sbom

app = typer.Typer(
    name="tirdb",
    help=f"{APP_NAME} v{__version__} ({RELEASE_TYPE}) — {PRODUCT_SUBTITLE}",
    no_args_is_help=True,
)
database_app = typer.Typer(help="Inspect supported database engines and security capabilities.")
engagement_app = typer.Typer(help="Create, manage, authorize, stop, and resume engagements.")
report_app = typer.Typer(help="Generate executive, technical, and specialized reports.")
intel_app = typer.Typer(help="Manage offline & online CVE vulnerability intelligence.")
vault_app = typer.Typer(help="Manage encrypted secret vault key rotation and recovery.")
finding_app = typer.Typer(help="Inspect and track vulnerability remediation status.")
integrate_app = typer.Typer(help="Import and correlate findings across the TIR ecosystem.")
manual_app = typer.Typer(help="Manage manual penetration testing checks and worksheets.")
evidence_app = typer.Typer(help="Attach screenshot/file evidence artifacts to engagement findings.")

app.add_typer(database_app, name="database")
app.add_typer(engagement_app, name="engagement")
app.add_typer(report_app, name="report")
app.add_typer(intel_app, name="intel")
app.add_typer(vault_app, name="vault")
app.add_typer(finding_app, name="finding")
app.add_typer(integrate_app, name="integrate")
app.add_typer(manual_app, name="manual")
app.add_typer(evidence_app, name="evidence")

console = Console()


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"{APP_NAME} v{__version__} ({RELEASE_TYPE}) — {PRODUCT_SUBTITLE}")
        raise typer.Exit()


@app.callback()
def _main(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", callback=_version_callback, is_eager=True, help="Show TIRdb version"),
    ] = False,
) -> None:
    """TIRdb Database Security Assessment & Penetration Testing CLI."""
    _ = version


@app.command("version")
def show_version() -> None:
    """Display TIRdb version and product details."""
    console.print(f"{APP_NAME} v{__version__} ({RELEASE_TYPE}) — {PRODUCT_SUBTITLE}")


@app.command("doctor")
def run_doctor() -> None:
    """Run environment diagnostics for runtime, wire connectors, vault, SQLite, PDF, and offline CVE intel."""
    table = Table(title=f"{APP_NAME} v{__version__} — Environment Diagnostics (doctor)")
    table.add_column("Component", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("Details")

    table.add_row(
        f"Python {sys.version.split()[0]} ({platform.system()} {platform.machine()})",
        "[green]READY[/green]",
        "Cross-platform Python runtime active.",
    )

    storage = TIRdbStorage()
    table.add_row(
        "SQLite Storage Engine",
        "[green]READY[/green]",
        f"Schema v{storage.get_schema_version()} at {storage.db_path}",
    )

    vault = EncryptedSecretVault()
    table.add_row(
        "Encrypted Secret Vault",
        "[green]READY[/green]",
        f"PBKDF2+Fernet vault directory: {vault.vault_dir}",
    )

    intel = CVEIntelManager(storage)
    istats = intel.stats()
    table.add_row(
        "Offline CVE Intelligence DB",
        "[green]READY[/green]",
        f"{istats['total_cves']} CVE records, {istats['eol_branches']} EOL branches loaded.",
    )

    table.add_row(
        "Built-in Wire Connectors",
        "[green]READY[/green]",
        "Pure-Python MySQL, MariaDB, PostgreSQL, MSSQL TDS, Oracle TNS, MongoDB BSON, SQLite, Redis, Elasticsearch",
    )

    for pkg_name, label in (
        ("weasyprint", "WeasyPrint HTML-to-PDF"),
        ("reportlab", "ReportLab PDF Fallback"),
        ("pymysql", "Optional PyMySQL Driver"),
        ("psycopg", "Optional Psycopg Driver"),
        ("pymongo", "Optional PyMongo Driver"),
        ("oracledb", "Optional python-oracledb Driver"),
        ("pyodbc", "Optional pyodbc MSSQL Driver"),
    ):
        try:
            __import__(pkg_name)
            table.add_row(label, "[green]INSTALLED[/green]", "Available")
        except Exception:
            table.add_row(label, "[yellow]OPTIONAL[/yellow]", "Built-in pure-Python wire engine active.")

    if shutil.which("docker"):
        table.add_row("Docker CLI", "[green]AVAILABLE[/green]", "Containerized test labs supported.")
    console.print(table)


@database_app.command("list")
def database_list() -> None:
    """List all supported initial and extensible database platforms."""
    table = Table(title="TIRdb Supported Database Platforms")
    table.add_column("Engine", style="cyan", no_wrap=True)
    table.add_column("Support Tier", style="magenta")
    table.add_column("Default Port", justify="right")
    table.add_column("Required Assessment Coverage")
    for row in list_supported_databases():
        table.add_row(row["engine"], row["tier"], str(row["default_port"] or "File/N/A"), row["coverage"])
    console.print(table)


@app.command("discover")
def discover_command(
    target: Annotated[str, typer.Option("--target", "-t", help="Target IP, hostname, CIDR, host:port, file, or TXT/CSV list")],
    ports: Annotated[str | None, typer.Option("--ports", "-p", help="Comma-separated ports or ranges (e.g. 3306,5432,1433)")] = None,
    timeout: Annotated[float, typer.Option("--timeout", help="Connection timeout in seconds")] = 2.0,
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", help="Optional engagement ID to save inventory")] = None,
) -> None:
    """Discover database hosts, ports, engines, versions, exposure, and authentication status."""
    scanner = DatabaseDiscoveryScanner(timeout=timeout)
    assets = scanner.discover([target], port_spec=ports)

    if engagement_id:
        storage = TIRdbStorage()
        eng = storage.get_engagement(engagement_id)
        if eng is None:
            eng = EngagementRecord(
                engagement_id=engagement_id,
                authorized_targets=[target],
                assessment_type=AssessmentType.BLACK_BOX,
            )
            storage.save_engagement(eng)
        storage.save_discovered_databases(engagement_id, assets)

    table = Table(title=f"M1 Database Discovery Results ({len(assets)} service(s))")
    table.add_column("Target IP / Host", style="cyan")
    table.add_column("Database Type", style="magenta")
    table.add_column("Version")
    table.add_column("Port", justify="right")
    table.add_column("Service Status")
    table.add_column("Exposure")
    table.add_column("Authentication")
    table.add_column("Risk", style="bold")

    for a in assets:
        table.add_row(
            a.target_host,
            a.database_type,
            a.version,
            str(a.port),
            a.service_status.value,
            a.exposure.value,
            a.authentication.value,
            a.risk,
        )
    console.print(table)


@engagement_app.command("create")
def engagement_create(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    client: Annotated[str, typer.Option("--client", "-c")] = "Internal Assessment Client",
    project: Annotated[str, typer.Option("--project", "-p")] = "Database Security Assessment",
    tester: Annotated[str, typer.Option("--tester")] = "Security Assessment Team",
    targets: Annotated[str, typer.Option("--targets", help="Comma-separated authorized IPs, CIDRs, hosts, or paths")] = "localhost",
    assessment_type: Annotated[AssessmentType, typer.Option("--assessment-type")] = AssessmentType.BLACK_BOX,
    databases: Annotated[str, typer.Option("--databases")] = "mysql,mariadb,postgresql,mssql,oracle,mongodb,sqlite",
    confirm_authorized: Annotated[bool, typer.Option("--confirm-authorized", help="Record explicit authorization for active/intrusive checks")] = False,
    evidence_dir: Annotated[str, typer.Option("--evidence-dir")] = "",
) -> None:
    """Create a new database penetration testing engagement."""
    storage = TIRdbStorage()
    eng = EngagementRecord(
        engagement_id=engagement_id,
        client_name=client,
        project_name=project,
        tester_name=tester,
        authorized_targets=_split_csv(targets),
        approved_database_types=_split_csv(databases),
        assessment_type=assessment_type,
        evidence_directory=evidence_dir,
        authorization_confirmed=confirm_authorized,
    )
    storage.save_engagement(eng)
    console.print(f"[green]Created engagement {eng.engagement_id}[/green] ({eng.assessment_type.value}) for {eng.client_name}.")


@engagement_app.command("list")
def engagement_list() -> None:
    """List recorded database security engagements."""
    storage = TIRdbStorage()
    table = Table(title="TIRdb Engagements")
    table.add_column("Engagement ID", style="cyan")
    table.add_column("Client")
    table.add_column("Type")
    table.add_column("Status")
    table.add_column("Authorized Scope")
    for eng in storage.list_engagements():
        table.add_row(
            eng.engagement_id,
            eng.client_name,
            eng.assessment_type.value,
            eng.assessment_status,
            ", ".join(eng.authorized_targets),
        )
    console.print(table)


@engagement_app.command("show")
def engagement_show(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """Show full metadata, targets, findings summary, and execution runs for an engagement."""
    storage = TIRdbStorage()
    eng = storage.get_engagement(engagement_id)
    if eng is None:
        console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
        raise typer.Exit(code=1)
    targets = storage.list_targets(engagement_id)
    findings = storage.list_findings(engagement_id)
    console.print(Panel.fit(eng.model_dump_json(indent=2), title=f"Engagement {engagement_id}"))
    console.print(f"Targets: {len(targets)} | Findings: {len(findings)}")


@engagement_app.command("set-credential")
def engagement_set_credential(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    secret_ref: Annotated[str, typer.Option("--secret-ref", help="Vault key identifier (e.g. pg-admin)")] = "",
    username: Annotated[str, typer.Option("--username", "-u")] = "",
    password: Annotated[str, typer.Option("--password", "-p", prompt=True, hide_input=True)] = "",
) -> None:
    """Store a database credential securely in the encrypted TIRdb secret vault."""
    vault = EncryptedSecretVault()
    ref = vault.store_credential(engagement_id, secret_ref, username=username, password=password)
    console.print(f"[green]Stored encrypted credential reference '{ref}' for engagement '{engagement_id}'.[/green]")


@engagement_app.command("stop")
def engagement_stop(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    reason: Annotated[str, typer.Option("--reason")] = "Emergency stop triggered via CLI",
) -> None:
    """Trigger immediate emergency stop for a running engagement."""
    storage = TIRdbStorage()
    eng = storage.get_engagement(engagement_id)
    ev_dir = Path(eng.evidence_directory) if (eng and eng.evidence_directory) else (storage.db_path.parent / "evidence" / engagement_id)
    ev_dir.mkdir(parents=True, exist_ok=True)
    stop_file = ev_dir / ".emergency_stop"
    stop_file.write_text(json.dumps({"reason": reason}), encoding="utf-8")
    console.print(f"[bold red]Emergency stop signal written for '{engagement_id}': {reason}[/bold red]")


@engagement_app.command("add-target")
def engagement_add_target(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    host: Annotated[str, typer.Option("--host", "-t")],
    database: Annotated[str, typer.Option("--database", "-d")] = "mysql",
    port: Annotated[int | None, typer.Option("--port", "-p")] = None,
    database_name: Annotated[str, typer.Option("--db-name")] = "",
) -> None:
    """Add an authorized database target to an existing engagement."""
    storage = TIRdbStorage()
    eng = storage.get_engagement(engagement_id)
    if eng is None:
        console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
        raise typer.Exit(code=1)
    if host not in eng.authorized_targets:
        eng.authorized_targets.append(host)
        storage.save_engagement(eng)
    tgt = TargetAsset(
        engagement_id=engagement_id,
        host=host,
        port=port,
        database_type=database.lower(),
        database_name=database_name,
        sqlite_path=host if database.lower() in ("sqlite", "sqlite3") else "",
    )
    storage.save_target(tgt)
    console.print(f"[green]Added target {tgt.target_id} ({tgt.database_type} @ {host}) to {engagement_id}.[/green]")


@engagement_app.command("resume")
def engagement_resume(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    modules: Annotated[str, typer.Option("--modules", "-m")] = "all",
) -> None:
    """Resume an interrupted assessment engagement from its latest SQLite checkpoint."""
    storage = TIRdbStorage()
    vault = EncryptedSecretVault()
    eng = storage.get_engagement(engagement_id)
    if eng is None:
        console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
        raise typer.Exit(code=1)
    targets = storage.list_targets(engagement_id)
    if not targets:
        console.print(f"[yellow]No saved targets on '{engagement_id}' to resume.[/yellow]")
        raise typer.Exit(code=1)
    last_run = storage.get_latest_execution(engagement_id)
    checkpoint = last_run.get("checkpoint") if last_run else None
    orch = AssessmentOrchestrator(storage=storage, vault=vault)
    summary = orch.run_assessment(
        engagement=eng,
        targets=targets,
        module_names=_split_csv(modules),
        progress_callback=_render_module_status,
        resume_checkpoint=checkpoint,
    )
    console.print(f"[green]Resumed {engagement_id} -> {summary.status}[/green] ({len(summary.findings)} total finding(s)).")


def _render_module_status(res: ModuleExecutionResult, idx: int, total: int) -> None:
    """Display all 11 SOW Section 10 per-module progress fields cleanly."""
    pct = int((idx / max(1, total)) * 100)
    table = Table(show_header=False, box=None, padding=(0, 1))
    table.add_row("[cyan]Module Name[/cyan]", f"{res.module_id}: {res.module_name}")
    table.add_row("[cyan]Target[/cyan]", res.target)
    table.add_row("[cyan]Test Description[/cyan]", res.test_description)
    table.add_row("[cyan]Execution Status[/cyan]", res.status)
    table.add_row("[cyan]Progress[/cyan]", f"{idx}/{total} ({pct}%)")
    table.add_row("[cyan]Tests Passed[/cyan]", str(res.tests_passed))
    table.add_row("[cyan]Findings Identified[/cyan]", str(res.findings_count))
    table.add_row("[cyan]Tests Skipped[/cyan]", str(res.tests_skipped))
    table.add_row("[cyan]Errors Encountered[/cyan]", str(res.errors_count))
    table.add_row("[cyan]Evidence Location[/cyan]", res.evidence_location)
    table.add_row("[cyan]Summary[/cyan]", res.summary)
    if res.skip_reasons:
        table.add_row("[yellow]Skip Explanation[/yellow]", "; ".join(res.skip_reasons))
    if res.error_messages:
        table.add_row("[red]Error Details[/red]", "; ".join(res.error_messages))
    console.print(Panel(table, title=f"[{res.module_id}] {res.module_name}", border_style="blue"))


@app.command("assess")
def assess_command(
    target: Annotated[str, typer.Option("--target", "-t", help="Target IP, hostname, host:port, or SQLite path")],
    database: Annotated[str, typer.Option("--database", "-d", help="Database engine (mysql, mariadb, postgresql, mssql, oracle, mongodb, sqlite, ...)")],
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")] = "ENG-LOCAL-001",
    port: Annotated[int | None, typer.Option("--port", "-p")] = None,
    database_name: Annotated[str, typer.Option("--db-name")] = "",
    profile: Annotated[AuthProfile, typer.Option("--profile")] = AuthProfile.UNAUTHENTICATED,
    assessment_type: Annotated[AssessmentType, typer.Option("--assessment-type")] = AssessmentType.BLACK_BOX,
    modules: Annotated[str, typer.Option("--modules", "-m", help="Comma-separated module names/IDs or 'all'")] = "all",
    username: Annotated[str, typer.Option("--username", "-u")] = "",
    password: Annotated[str | None, typer.Option("--password")] = None,
    password_stdin: Annotated[bool, typer.Option("--password-stdin", help="Read DB password securely from stdin (avoids process listing exposure)")] = False,
    password_file: Annotated[Path | None, typer.Option("--password-file", help="Read DB password from protected file path")] = None,
    secret_ref: Annotated[str, typer.Option("--secret-ref")] = "",
    config_file: Annotated[list[str] | None, typer.Option("--config-file")] = None,
    app_endpoint: Annotated[list[str] | None, typer.Option("--app-endpoint")] = None,
    source_path: Annotated[list[str] | None, typer.Option("--source-path")] = None,
    backup_path: Annotated[list[str] | None, typer.Option("--backup-path")] = None,
    log_path: Annotated[list[str] | None, typer.Option("--log-path")] = None,
    sqli_categories: Annotated[str | None, typer.Option("--sqli-categories")] = None,
    oob_callback_host: Annotated[str, typer.Option("--oob-callback-host", help="Approved OOB HTTP/DNS callback host for SQLi")] = "",
    custom_payload: Annotated[list[str] | None, typer.Option("--custom-payload", help="Custom safe test payload(s)")] = None,
    max_requests: Annotated[int, typer.Option("--max-requests")] = 500,
    rate_limit: Annotated[float, typer.Option("--rate-limit", help="Max requests per second")] = 20.0,
    timeout: Annotated[float, typer.Option("--timeout", help="Connection/query timeout in seconds")] = 4.0,
    auth_header_a: Annotated[str, typer.Option("--auth-header-a", help="Tenant/Role A header (Key:Value) for BOLA testing")] = "",
    auth_header_b: Annotated[str, typer.Option("--auth-header-b", help="Tenant/Role B header (Key:Value) for BOLA testing")] = "",
    allow_intrusive: Annotated[bool, typer.Option("--allow-intrusive")] = False,
    allow_spray: Annotated[bool, typer.Option("--allow-spray")] = False,
    allow_isolated_restore: Annotated[bool, typer.Option("--allow-isolated-restore", help="Audit backup schemas in isolated in-memory sandbox")] = False,
    confirm_authorized: Annotated[bool, typer.Option("--confirm-authorized")] = False,
    report_format: Annotated[str | None, typer.Option("--report-format", help="Optional immediate report output (e.g. pdf,html,json)")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("./reports"),
    client: Annotated[str, typer.Option("--client")] = "Internal Assessment Client",
    resume: Annotated[bool, typer.Option("--resume", help="Resume from latest interrupted checkpoint")] = False,
) -> None:
    """Execute a full or modular security assessment against a database target."""
    storage = TIRdbStorage()
    vault = EncryptedSecretVault()

    host_val = target
    port_val = port
    sqlite_path = ""
    if database.lower() in ("sqlite", "sqlite3"):
        sqlite_path = target
        host_val = "localhost"
        port_val = 0
    elif ":" in target and target.count(":") == 1 and "://" not in target:
        h, ps = target.split(":", 1)
        if ps.isdigit():
            host_val = h
            port_val = port_val or int(ps)

    eng = storage.get_engagement(engagement_id)
    if eng is None:
        scope_list = [target, host_val] + list(app_endpoint or []) + list(backup_path or []) + list(log_path or []) + list(source_path or [])
        eng = EngagementRecord(
            engagement_id=engagement_id,
            client_name=client,
            authorized_targets=sorted(set(s for s in scope_list if s)),
            approved_database_types=[database.lower()],
            assessment_type=assessment_type,
            authorization_confirmed=confirm_authorized,
        )
        storage.save_engagement(eng)

    effective_password = password
    if password is not None:
        console.print(
            "[yellow]SECURITY WARNING: Passing --password on the CLI exposes credentials in OS process listings. "
            "Prefer --password-stdin, --password-file, or --secret-ref.[/yellow]"
        )
    elif password_stdin:
        effective_password = sys.stdin.read().rstrip("\r\n")
    elif password_file is not None:
        effective_password = Path(password_file).read_text(encoding="utf-8").rstrip("\r\n")

    effective_secret_ref = secret_ref
    if username and effective_password is not None:
        effective_secret_ref = vault.store_credential(
            engagement_id,
            secret_ref,
            username=username,
            password=effective_password,
        )
        effective_password = None

    auth_contexts: dict[str, dict[str, str]] = {}
    if ":" in auth_header_a:
        k, v = auth_header_a.split(":", 1)
        auth_contexts["role_a"] = {k.strip(): v.strip()}
    if ":" in auth_header_b:
        k, v = auth_header_b.split(":", 1)
        auth_contexts["role_b"] = {k.strip(): v.strip()}

    tgt = TargetAsset(
        engagement_id=engagement_id,
        host=host_val,
        port=port_val,
        database_type=database.lower(),
        database_name=database_name,
        secret_ref=effective_secret_ref,
        username=username,
        auth_profile=profile,
        config_files=list(config_file or []),
        application_endpoints=list(app_endpoint or []),
        source_code_paths=list(source_path or []),
        backup_paths=list(backup_path or []),
        log_paths=list(log_path or []),
        sqlite_path=sqlite_path,
        auth_contexts=auth_contexts,
    )

    safety_opts = SafetyOptions(
        read_only=True,
        authorization_confirmed=confirm_authorized or eng.authorization_confirmed,
        allow_intrusive=allow_intrusive,
        allow_password_spray=allow_spray,
        allow_isolated_restore_test=allow_isolated_restore,
        max_requests=max_requests,
        rate_limit_rps=rate_limit,
        connect_timeout_sec=timeout,
        query_timeout_sec=timeout,
        oob_callback_host=oob_callback_host,
        custom_payloads=list(custom_payload or []),
        sqli_categories=_split_csv(sqli_categories),
    )

    resume_cp = None
    if resume:
        last_run = storage.get_latest_execution(engagement_id)
        if last_run:
            resume_cp = last_run.get("checkpoint")

    orchestrator = AssessmentOrchestrator(storage=storage, vault=vault)
    try:
        summary = orchestrator.run_assessment(
            engagement=eng,
            targets=[tgt],
            module_names=_split_csv(modules),
            safety_options=safety_opts,
            progress_callback=_render_module_status,
            resume_checkpoint=resume_cp,
        )
    except (ScopeViolationError, AuthorizationError, EmergencyStopError) as exc:
        console.print(f"[bold red]Blocked by Safety Guard: {exc}[/bold red]")
        raise typer.Exit(code=2) from exc

    console.print(
        Panel.fit(
            f"Run ID: {summary.run_id}\n"
            f"Engagement: {summary.engagement_id} | Status: {summary.status}\n"
            f"Tests Passed: {summary.tests_passed} | Skipped: {summary.tests_skipped} | Errors: {summary.errors_count}\n"
            f"Total Engagement Findings: {len(summary.findings)}\n"
            f"Evidence Directory: {summary.evidence_directory}",
            title="TIRdb Final Execution Summary",
            border_style="green" if summary.errors_count == 0 else "yellow",
        )
    )

    if report_format:
        gen = ReportGenerator(storage=storage)
        files = gen.generate(
            engagement_id=engagement_id,
            output_dir=output_dir,
            formats=_split_csv(report_format),
        )
        for fp in files:
            console.print(f"[green]Generated report:[/green] {fp}")


@app.command("cve")
def cve_check_compat(
    action: Annotated[str, typer.Argument(help="Action (e.g. 'check')")] = "check",
    target: Annotated[str, typer.Option("--target", "-t")] = "",
    database: Annotated[str, typer.Option("--database", "-d")] = "",
    version: Annotated[str, typer.Option("--version")] = "",
    port: Annotated[int | None, typer.Option("--port", "-p")] = None,
) -> None:
    """Check a database target or engine/version against local offline CVE & EOL intelligence."""
    if action.lower() != "check":
        raise typer.BadParameter("Supported action: 'check'")
    storage = TIRdbStorage()
    intel = CVEIntelManager(storage)
    eng_name = database.lower()
    ver = version
    banner = ""

    if target and (not eng_name or not ver):
        scanner = DatabaseDiscoveryScanner(timeout=2.0)
        assets = scanner.discover([target], port_spec=str(port) if port else None)
        if assets:
            eng_name = eng_name or assets[0].database_type
            ver = ver or assets[0].version
            banner = assets[0].banner

    if not eng_name or not ver or ver == "Unknown":
        console.print("[yellow]Could not determine database engine/version. Pass --database and --version explicitly.[/yellow]")
        raise typer.Exit(code=1)

    res = intel.evaluate_version(eng_name, ver, banner=banner)
    if res["eol"]:
        console.print(
            f"[bold red]EOL ALERT:[/bold red] {eng_name} {ver} (branch {res['eol']['branch']}) reached EOL on {res['eol']['eol_date']}."
        )
    table = Table(title=f"CVE Intelligence Evaluation — {eng_name} {ver}")
    table.add_column("CVE ID", style="cyan")
    table.add_column("Severity")
    table.add_column("CVSS")
    table.add_column("Applicability")
    table.add_column("Title")
    for c in res["cves"]:
        table.add_row(
            c["cve_id"],
            str(c["severity"]),
            str(c["cvss_score"]),
            c["validation_status"].value,
            c["title"],
        )
    console.print(table)


@intel_app.command("stats")
def intel_stats() -> None:
    """Show local CVE & EOL database statistics."""
    intel = CVEIntelManager(TIRdbStorage())
    console.print(intel.stats())


@intel_app.command("export")
def intel_export(output: Annotated[Path, typer.Option("--output", "-o")]) -> None:
    """Export checksummed offline vulnerability intelligence bundle."""
    intel = CVEIntelManager(TIRdbStorage())
    out = intel.export_offline_bundle(output)
    console.print(f"[green]Exported SHA-256 verified offline bundle to {out}[/green]")


@intel_app.command("import")
def intel_import(file: Annotated[Path, typer.Option("--file", "-f")]) -> None:
    """Import and verify an offline vulnerability intelligence bundle."""
    intel = CVEIntelManager(TIRdbStorage())
    res = intel.import_offline_bundle(file)
    console.print(f"[green]Imported offline intel:[/green] {res}")


@intel_app.command("update")
def intel_update(keyword: Annotated[str, typer.Option("--keyword", "-k")] = "mysql") -> None:
    """Sync latest CVEs from NVD online feed (gracefully skips if offline)."""
    intel = CVEIntelManager(TIRdbStorage())
    res = intel.sync_online_nvd(keyword=keyword)
    console.print(res)


@intel_app.command("sync-kev-epss")
def intel_sync_kev_epss() -> None:
    """Sync CISA KEV & FIRST EPSS exploitation intelligence feeds when online."""
    intel = CVEIntelManager(TIRdbStorage())
    console.print(intel.sync_online_kev_epss())


@intel_app.command("history")
def intel_history() -> None:
    """Display vulnerability intelligence update & signature verification history."""
    rows = TIRdbStorage().list_intel_updates()
    if not rows:
        console.print("[dim]No vulnerability intelligence updates recorded yet.[/dim]")
        return
    table = Table(title="Vulnerability Intelligence Update History")
    table.add_column("Update ID", style="cyan")
    table.add_column("Source")
    table.add_column("Version")
    table.add_column("Records")
    table.add_column("Signed")
    table.add_column("Imported At")
    for r in rows:
        table.add_row(
            r["update_id"],
            r["source"],
            r["bundle_version"],
            str(r["records_added"]),
            "Verified" if r["signature_verified"] else "Unverified",
            r["imported_at"],
        )
    console.print(table)


@vault_app.command("rotate-key")
def vault_rotate_key(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    old_passphrase: Annotated[str, typer.Option("--old-passphrase", prompt=True, hide_input=True)],
    new_passphrase: Annotated[str, typer.Option("--new-passphrase", prompt=True, hide_input=True)],
) -> None:
    """Rotate master passphrase and re-encrypt an engagement's vault secrets with a fresh salt."""
    vault = EncryptedSecretVault(passphrase=old_passphrase)
    vault.rotate_key(engagement_id, new_passphrase)
    console.print(f"[green]Rotated vault encryption key for '{engagement_id}'.[/green]")


@vault_app.command("export-recovery")
def vault_export_recovery(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
) -> None:
    """Generate and save an offline break-glass recovery key for the engagement vault."""
    vault = EncryptedSecretVault()
    rk, rk_path = vault.export_recovery_key(engagement_id)
    console.print(Panel.fit(f"{rk}\n\nSaved to: {rk_path}", title="Emergency Vault Recovery Key (Store Offline Safely)"))


@vault_app.command("recover")
def vault_recover(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    recovery_key: Annotated[str, typer.Option("--recovery-key", prompt=True, hide_input=True)],
    new_passphrase: Annotated[str, typer.Option("--new-passphrase", prompt=True, hide_input=True)],
) -> None:
    """Recover engagement vault access with an emergency recovery key and set a new passphrase."""
    vault = EncryptedSecretVault()
    count = vault.recover_vault(engagement_id, recovery_key, new_passphrase)
    console.print(f"[green]Vault recovered and re-encrypted cleanly ({count} credential(s)).[/green]")


@report_app.command("generate")
def report_generate(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    format: Annotated[str, typer.Option("--format", "-f", help="Comma-separated formats: pdf,html,json,csv,md")] = "html,json",
    report_type: Annotated[str, typer.Option("--type", help="Report template: complete, executive, technical, inventory, authentication, privilege_escalation, encryption_backup, cve_patch, compliance, remediation, retest")] = "complete",
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("./reports"),
    org: Annotated[str, typer.Option("--org")] = "Staarken Security Research & VAPT",
    logo: Annotated[str, typer.Option("--logo")] = "",
) -> None:
    """Generate client-ready and technical reports in PDF, HTML, JSON, CSV, or Markdown."""
    storage = TIRdbStorage()
    branding = BrandingConfig(organization_name=org, logo_path=logo)
    gen = ReportGenerator(storage=storage, branding=branding)
    paths = gen.generate(
        engagement_id=engagement_id,
        output_dir=output_dir,
        formats=_split_csv(format),
        report_type=report_type,
    )
    for p in paths:
        console.print(f"[green]Report generated:[/green] {p}")


@app.command("retest")
def retest_command(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    finding_id: Annotated[str | None, typer.Option("--finding-id")] = None,
) -> None:
    """Re-test one or all open findings after remediation and update retest status."""
    engine = RetestEngine(storage=TIRdbStorage(), vault=EncryptedSecretVault())
    results = engine.retest(engagement_id=engagement_id, finding_id=finding_id)
    table = Table(title=f"Retest Results — {engagement_id}")
    table.add_column("Finding ID", style="cyan")
    table.add_column("Previous Status")
    table.add_column("New Status", style="bold")
    table.add_column("Summary")
    for r in results:
        table.add_row(r["finding_id"], r["previous_status"], r["new_status"], r["summary"])
    console.print(table)


@finding_app.command("list")
def finding_list(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """List findings for an engagement."""
    storage = TIRdbStorage()
    findings = storage.list_findings(engagement_id)
    table = Table(title=f"Findings — {engagement_id} ({len(findings)})")
    table.add_column("ID", style="cyan")
    table.add_column("Severity")
    table.add_column("Validation")
    table.add_column("Retest")
    table.add_column("Target")
    table.add_column("Title")
    for f in findings:
        table.add_row(
            f.finding_id,
            f.severity.value,
            f.validation_status.value,
            f.retest_status.value,
            f"{f.host}:{f.port}",
            f.title,
        )
    console.print(table)


@finding_app.command("update")
def finding_update(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    finding_id: Annotated[str, typer.Option("--finding-id")],
    status: Annotated[RetestStatus, typer.Option("--status")],
    notes: Annotated[str, typer.Option("--notes")] = "",
) -> None:
    """Update remediation/retest status (Open, Fixed, Partially Fixed, Risk Accepted)."""
    storage = TIRdbStorage()
    updated = storage.update_finding_status(engagement_id, finding_id, status, notes=notes)
    console.print(f"[green]Updated {updated.finding_id} -> {updated.retest_status.value}[/green]")


@app.command("export")
def export_command(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    format: Annotated[str, typer.Option("--format", "-f")] = "json",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Export engagement findings and evidence in standard TIR JSON or CSV format."""
    storage = TIRdbStorage()
    fmt = format.strip().lower()
    out_dir = output.parent if output else Path("./reports")
    prefix = output.stem if output else f"tirdb_{engagement_id}_export"
    gen = ReportGenerator(storage=storage)
    paths = gen.generate(
        engagement_id=engagement_id,
        output_dir=out_dir,
        formats=[fmt],
        report_type="complete",
        filename_prefix=prefix,
    )
    console.print(f"[green]Exported {fmt.upper()} to {paths[0]}[/green]")


@integrate_app.command("import")
def integrate_import(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    source: Annotated[str, typer.Option("--source", "-s", help="tirtcp | tirweb | tirapi | tircloud | tirdb")],
    file: Annotated[Path, typer.Option("--file", "-f")],
) -> None:
    """Import and correlate JSON findings from other TIR ecosystem tools."""
    storage = TIRdbStorage()
    if storage.get_engagement(engagement_id) is None:
        storage.save_engagement(EngagementRecord(engagement_id=engagement_id))
    next_num = storage.next_finding_number(engagement_id)
    discovered, imported = TIREcosystemIntegrator.import_external_report(
        source_tool=source,
        file_path=file,
        engagement_id=engagement_id,
        starting_finding_number=next_num,
    )
    if discovered:
        storage.save_discovered_databases(engagement_id, discovered)
    if imported:
        storage.save_findings(engagement_id, imported)
    console.print(
        f"[green]Imported from {source.upper()}:[/green] {len(discovered)} discovered DB(s), {len(imported)} correlated finding(s)."
    )


@manual_app.command("record")
def manual_record(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    check_id: Annotated[str, typer.Option("--check-id")],
    module_id: Annotated[str, typer.Option("--module")] = "M05",
    title: Annotated[str, typer.Option("--title")] = "Manual Penetration Test Check",
    verdict: Annotated[str, typer.Option("--verdict")] = "PASS",
    notes: Annotated[str, typer.Option("--notes")] = "",
    tester: Annotated[str, typer.Option("--tester")] = "Security Assessment Team",
) -> None:
    """Record a manual tester-driven check outcome in the engagement database."""
    storage = TIRdbStorage()
    storage.save_manual_check(
        engagement_id=engagement_id,
        check_id=check_id,
        module_id=module_id,
        title=title,
        steps=["Manual verification executed per tester worksheet."],
        verdict=verdict.upper(),
        tester_name=tester,
        notes=SecretRedactor.redact_text(notes),
    )
    console.print(f"[green]Recorded manual check {check_id} ({verdict.upper()}) for {engagement_id}.[/green]")


@evidence_app.command("attach-screenshot")
def attach_screenshot(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    finding_id: Annotated[str, typer.Option("--finding-id")],
    file: Annotated[Path, typer.Option("--file", "-f")],
) -> None:
    """Attach a screenshot image file to an engagement finding for HTML/PDF/Markdown reports."""
    if not file.exists() or not file.is_file():
        console.print(f"[red]Screenshot file not found: {file}[/red]")
        raise typer.Exit(code=1)
    storage = TIRdbStorage()
    f = storage.get_finding(engagement_id, finding_id)
    if f is None:
        console.print(f"[red]Finding '{finding_id}' not found in '{engagement_id}'.[/red]")
        raise typer.Exit(code=1)
    resolved = str(file.resolve())
    if resolved not in f.screenshots:
        f.screenshots.append(resolved)
        storage.save_findings(engagement_id, [f])
    console.print(f"[green]Attached screenshot {file.name} to {finding_id}.[/green]")


@app.command("sbom")
def sbom_command(
    output: Annotated[Path, typer.Option("--output", "-o")] = Path("./reports/tirdb_sbom.cdx.json"),
) -> None:
    """Generate a CycloneDX v1.5 Software Bill of Materials (SBOM) for dependency security review."""
    sbom = generate_cyclonedx_sbom(output_path=output)
    console.print(f"[green]Generated CycloneDX SBOM ({len(sbom['components'])} components) at {output}[/green]")


@app.command("ui")
def ui_command(
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", "-p")] = 8765,
) -> None:
    """Launch the interactive TIRdb local web dashboard for viewing engagements, findings, and reports."""
    storage = TIRdbStorage()
    server = TIRdbWebDashboard(storage=storage, host=host, port=port)
    console.print(f"[green]TIRdb Web Dashboard running at http://{host}:{port} (Ctrl+C to stop)[/green]")
    server.start(blocking=True)


if __name__ == "__main__":
    app()
