import asyncio
import json
import platform
import shutil
import sys
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

import typer
from rich.console import Console
from rich.table import Table

from . import APP_NAME, RELEASE_TYPE, __version__
from .core.identities import IdentityPool
from .core.safety import AuditLogger, EngagementMetadata, EnvironmentTier, SafetyGuard
from .discovery.traffic import build_consolidated_inventory
from .dispatcher import ToolDispatcher, summarize_tooling_gaps
from .exporters import export_csv, export_json, export_sarif, should_fail_gate
from .models import (
    ApiInventory,
    AppProfile,
    AssessmentMode,
    AuthContext,
    ExecutionMode,
    TIRWebChecklist,
)
from .orchestrator import preflight_reachability, run_audit_pipeline
from .platform import (
    TIRwebDatabase,
    TirwebPlatformServer,
    analyze_attack_surface,
    compare_environments,
    diff_inventories,
    execute_manual_assist,
    render_dashboard_html,
    run_due_schedules,
    run_regression_retest,
)
from .platform.db import DEFAULT_DB_PATH
from .probes import ScanContext
from .reporter import generate_html_report, generate_pdf_report

app = typer.Typer(
    name="tirweb",
    help=f"{APP_NAME} v{__version__} ({RELEASE_TYPE}): Unified Web Application & API Security Assessment Platform",
    no_args_is_help=True,
)
console = Console()
DEFAULT_PROFILES_DIR = Path.home() / ".tirweb" / "profiles"


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"{APP_NAME}\nVersion: {__version__}\nRelease Type: {RELEASE_TYPE}")
        raise typer.Exit()


@app.callback()
def _main_options(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", callback=_version_callback, is_eager=True, help="Show TIRweb version and release identity"),
    ] = False,
) -> None:
    """TIRweb CLI entrypoint."""
    _ = version


@app.command("version")
def show_version() -> None:
    """Display official TIRweb version and release metadata."""
    console.print(f"{APP_NAME}\nVersion: {__version__}\nRelease Type: {RELEASE_TYPE}")


@app.command("doctor")
def run_doctor() -> None:
    """Run preflight diagnostics for Python runtime, native HTTPx probes, and external scanners."""
    table = Table(title=f"{APP_NAME} v{__version__} ({RELEASE_TYPE}) — Environment & Tooling Preflight (doctor)")
    table.add_column("Component", style="cyan", no_wrap=True)
    table.add_column("Type", style="magenta")
    table.add_column("Status", style="bold")
    table.add_column("Notes / Remediation")

    table.add_row(
        f"Python {sys.version.split()[0]} ({platform.system()})",
        "Runtime",
        "[green]READY[/green]",
        "Core async probe engine available.",
    )
    table.add_row(
        "Native HTTPx Probe Suite (24 probes + fallbacks)",
        "Built-in",
        "[green]READY[/green]",
        "TLS, Headers, Cookies, Methods, Discovery, Errors, Auth, Cache, CSRF, Assets/SRI, CVE, Canary Inj, CORS, IDOR, JWT, Metafiles, Path Confusion, Redirect, GraphQL, API Auth, Artifacts, Source Metadata, HPP, Arch/DNS.",
    )

    try:
        import weasyprint  # noqa: F401

        table.add_row(
            "WeasyPrint PDF Engine",
            "Optional",
            "[green]READY[/green]",
            "Native PDF export available (HTML report always available).",
        )
    except (ImportError, OSError) as exc:
        table.add_row(
            "WeasyPrint PDF Engine",
            "Optional",
            "[yellow]HTML-ONLY[/yellow]",
            f"GTK3/Pango runtime missing ({exc}); HTML output unaffected.",
        )

    external_tools = [
        ("nuclei", "Template DAST scanner (nuclei_bola, nuclei_bfla, nuclei_injection, nuclei_ssrf)"),
        ("trivy", "Dependency SCA & SBOM vulnerability scanner (trivy_sca)"),
        ("testssl.sh", "Deep TLS cipher/protocol analyzer (testssl)"),
    ]
    for binary, desc in external_tools:
        path = shutil.which(binary)
        if path:
            table.add_row(binary, "External CLI", "[green]INSTALLED[/green]", f"{path} — {desc}")
        else:
            table.add_row(
                binary,
                "External CLI",
                "[yellow]MISSING[/yellow]",
                f"Not in PATH ({desc}). Install locally or use the TIRweb Docker image.",
            )

    console.print(table)


@app.command("validate")
def validate_checklist(
    checklist: Annotated[
        Path,
        typer.Option("--checklist", "-c", exists=True, help="Path to TIRweb YAML checklist"),
    ],
) -> None:
    """Validate YAML checklist syntax, regex patterns, and compliance mappings."""
    loaded = TIRWebChecklist.from_yaml(checklist)
    total_checks = sum(len(m.checks) for m in loaded.modules)
    console.print(
        f"[bold green]Valid TIRweb Checklist[/bold green] v{loaded.schema_version} "
        f"({len(loaded.modules)} modules, {total_checks} checks)"
    )


@app.command("scan")
def run_scan(
    target: Annotated[str, typer.Option("--target", "-t", help="Target base URL (e.g. https://staging.example.in)")],
    checklist: Annotated[
        Path,
        typer.Option("--checklist", "-c", exists=True, help="Path to TIRweb YAML checklist"),
    ],
    client: Annotated[
        str,
        typer.Option("--client", help="Client or entity name for the report header (required)"),
    ],
    profile: Annotated[
        AppProfile,
        typer.Option("--profile", "-p", help="Application domain profile"),
    ] = AppProfile.CORE,
    auditor: Annotated[
        str,
        typer.Option("--auditor", help="Assessing team or organization name"),
    ] = "Security Assessment Team",
    header: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="Custom header in 'Name: Value' format (repeatable)"),
    ] = None,
    bearer_token: Annotated[
        str | None,
        typer.Option(
            "--bearer-token",
            envvar="TIRWEB_BEARER_TOKEN",
            help="Bearer token for Authorization header (or set TIRWEB_BEARER_TOKEN)",
        ),
    ] = None,
    cookie: Annotated[
        list[str] | None,
        typer.Option("--cookie", "-b", help="Session cookie in 'name=value' format (repeatable)"),
    ] = None,
    auth_file: Annotated[
        Path | None,
        typer.Option("--auth-file", exists=True, help="JSON/YAML file with headers, bearer_token, and cookies"),
    ] = None,
    secondary_auth_file: Annotated[
        Path | None,
        typer.Option(
            "--secondary-auth-file",
            exists=True,
            help="Secondary user JSON/YAML auth file for differential IDOR/BOLA comparison",
        ),
    ] = None,
    endpoint: Annotated[
        list[str] | None,
        typer.Option(
            "--endpoint",
            "-e",
            help="Specific resource path/URL to test for differential access (repeatable)",
        ),
    ] = None,
    scan_timeout: Annotated[
        int,
        typer.Option("--scan-timeout", min=1, max=7200, help="Max total scan duration in seconds (1-7200)"),
    ] = 900,
    max_requests: Annotated[
        int,
        typer.Option("--max-requests", min=1, max=10000, help="Max outbound HTTP requests across native probes (1-10000)"),
    ] = 500,
    allow_default_creds: Annotated[
        bool,
        typer.Option("--allow-default-creds", help="Opt-in to active differential default-credential testing"),
    ] = False,
    automated_only: Annotated[
        bool,
        typer.Option("--automated-only", help="Run only fully automated checks"),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview selected checks and bindings without executing"),
    ] = False,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-j", min=1, max=16, help="Max parallel tool executions"),
    ] = 4,
    out: Annotated[
        Path | None,
        typer.Option(
            "--out",
            "-o",
            help="Report output path (.html, .pdf, .json, .sarif, or .csv)",
        ),
    ] = Path("tirweb_report.html"),
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json-out",
            help="Optional additional JSON report output path",
        ),
    ] = None,
    sarif_out: Annotated[
        Path | None,
        typer.Option(
            "--sarif-out",
            help="Optional SARIF v2.1.0 output path for CI/CD integration",
        ),
    ] = None,
    csv_out: Annotated[
        Path | None,
        typer.Option(
            "--csv-out",
            help="Optional CSV findings export path",
        ),
    ] = None,
    spec: Annotated[
        list[str] | None,
        typer.Option(
            "--spec",
            help="OpenAPI 2.0/3.0/3.1 file path or URL for automated API ingestion (repeatable)",
        ),
    ] = None,
    har: Annotated[
        list[Path] | None,
        typer.Option(
            "--har",
            exists=True,
            help="HAR traffic archive file for endpoint discovery (repeatable)",
        ),
    ] = None,
    graphql_schema: Annotated[
        list[Path] | None,
        typer.Option(
            "--graphql-schema",
            exists=True,
            help="GraphQL SDL (.graphql/.gql) or introspection JSON file (repeatable)",
        ),
    ] = None,
    proto: Annotated[
        list[Path] | None,
        typer.Option(
            "--proto",
            exists=True,
            help="Protocol Buffers (.proto) definition file for gRPC assessment (repeatable)",
        ),
    ] = None,
    workflow: Annotated[
        list[Path] | None,
        typer.Option(
            "--workflow",
            exists=True,
            help="Business-logic workflow YAML/JSON file (see rules/workflows/) (repeatable)",
        ),
    ] = None,
    ssrf_callback_url: Annotated[
        str | None,
        typer.Option(
            "--ssrf-callback-url",
            help="Optional controlled external OOB callback base URL for SSRF verification",
        ),
    ] = None,
    identities: Annotated[
        Path | None,
        typer.Option(
            "--identities",
            exists=True,
            help="Multi-role identities JSON/YAML file for BOLA/BFLA matrix testing",
        ),
    ] = None,
    mode: Annotated[
        AssessmentMode,
        typer.Option(
            "--mode",
            help="Assessment mode: passive, safe_active, comprehensive, or manual_assist",
        ),
    ] = AssessmentMode.SAFE_ACTIVE,
    engagement_id: Annotated[
        str,
        typer.Option("--engagement-id", help="Engagement or audit tracking ID"),
    ] = "LOCAL-ENGAGEMENT",
    env: Annotated[
        str,
        typer.Option("--env", help="Target environment: development, testing, staging, or production"),
    ] = "staging",
    confirm_authorized: Annotated[
        bool,
        typer.Option("--confirm-authorized", help="Explicitly confirm authorization for active/production testing"),
    ] = False,
    audit_log: Annotated[
        Path | None,
        typer.Option("--audit-log", help="Optional JSONL audit log path for engagement tracking"),
    ] = None,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Optional SQLite database path to persist assessment, deduplicate findings, and track trends"),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="CI/CD exit code threshold on FAIL findings: critical, high, medium, low, or none",
        ),
    ] = "none",
    source_path: Annotated[
        Path | None,
        typer.Option("--source-path", exists=True, help="Optional local repository path for SAST/SCA secret & weak-hash scanning"),
    ] = None,
    insecure: Annotated[
        bool,
        typer.Option("--insecure", "-k", help="Disable TLS certificate verification for staging/self-signed targets"),
    ] = False,
    ca_bundle: Annotated[
        Path | None,
        typer.Option("--ca-bundle", exists=True, help="Custom CA certificate bundle PEM for TLS verification"),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option("--proxy", help="HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)"),
    ] = None,
    rate_limit: Annotated[
        float | None,
        typer.Option("--rate-limit", min=0.1, max=1000.0, help="Max native HTTP requests per second"),
    ] = None,
    allow_host: Annotated[
        list[str] | None,
        typer.Option("--allow-host", help="Explicitly restrict native HTTP requests to allowed hostnames (repeatable)"),
    ] = None,
    strict_scope: Annotated[
        bool,
        typer.Option("--strict-scope", help="Automatically restrict native HTTP requests to the target hostname (plus --allow-host)"),
    ] = False,
    allow_active_injection: Annotated[
        bool,
        typer.Option("--allow-active-injection", help="Opt-in to bounded sleep timing probes for blind command injection"),
    ] = False,
    skip_preflight: Annotated[
        bool,
        typer.Option("--skip-preflight", help="Skip DNS/HTTP reachability preflight check (offline/unit-test only)"),
    ] = False,
    save_profile: Annotated[
        str | None,
        typer.Option("--save-profile", help="Save scan settings as a reusable named profile"),
    ] = None,
    load_profile: Annotated[
        str | None,
        typer.Option("--load-profile", help="Load target/checklist/mode/spec defaults from a saved profile"),
    ] = None,
) -> None:
    """Run security checks and export HTML, PDF, JSON, SARIF, or CSV compliance reports."""
    import yaml as _yaml

    if load_profile:
        prof_path = DEFAULT_PROFILES_DIR / f"{load_profile}.yaml"
        if not prof_path.exists():
            console.print(f"[bold red]Saved profile not found:[/bold red] {prof_path}")
            raise typer.Exit(code=2)
        loaded_prof = _yaml.safe_load(prof_path.read_text(encoding="utf-8")) or {}
        if not spec and loaded_prof.get("spec"):
            spec = list(loaded_prof["spec"])
        if not endpoint and loaded_prof.get("endpoint"):
            endpoint = list(loaded_prof["endpoint"])
        if loaded_prof.get("mode"):
            mode = AssessmentMode(str(loaded_prof["mode"]))

    if save_profile:
        DEFAULT_PROFILES_DIR.mkdir(parents=True, exist_ok=True)
        prof_file = DEFAULT_PROFILES_DIR / f"{save_profile}.yaml"
        prof_data = {
            "target": target,
            "checklist": str(checklist),
            "client": client,
            "profile": profile.value,
            "mode": mode.value,
            "environment": env,
            "spec": list(spec or []),
            "endpoint": list(endpoint or []),
        }
        prof_file.write_text(_yaml.safe_dump(prof_data, sort_keys=False), encoding="utf-8")
        console.print(f"[green]Saved reusable scan profile:[/green] {prof_file}")
    try:
        auth_ctx = AuthContext.from_inputs(
            raw_headers=header,
            bearer_token=bearer_token,
            raw_cookies=cookie,
            auth_file=auth_file,
        )
        secondary_ctx = (
            AuthContext.from_inputs(auth_file=secondary_auth_file)
            if secondary_auth_file
            else None
        )
        identity_pool = IdentityPool.from_file(identities) if identities else None
    except ValueError as exc:
        console.print(f"[bold red]Authentication configuration error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    allowed_hosts: set[str] | None = None
    if allow_host or strict_scope:
        allowed_hosts = {h.strip().lower() for h in (allow_host or []) if h.strip()}
        target_host = urlparse(target).hostname
        if strict_scope and target_host:
            allowed_hosts.add(target_host.lower())

    env_norm: EnvironmentTier = (
        env.lower() if env.lower() in {"development", "testing", "staging", "production"} else "staging"  # type: ignore[assignment]
    )
    engagement_meta = EngagementMetadata(
        engagement_id=engagement_id,
        authorized_operator=auditor,
        environment=env_norm,
        authorization_confirmed=confirm_authorized,
        target=target,
        assessment_mode=mode.value,
    )
    safety_guard = SafetyGuard(
        engagement=engagement_meta,
        audit_logger=AuditLogger(log_path=audit_log),
    )
    effective_mode, safety_warning = safety_guard.enforce_mode_policy(mode)
    if safety_warning:
        console.print(f"[bold yellow]{safety_warning}[/bold yellow]")
    safety_guard.audit.record(
        "scan_started",
        engagement_id=engagement_id,
        operator=auditor,
        environment=env_norm,
        target=target,
        mode=effective_mode.value,
    )

    scan_ctx = ScanContext(
        primary_auth=auth_ctx,
        secondary_auth=secondary_ctx,
        probe_endpoints=endpoint,
        verify_tls=not insecure,
        ca_bundle=str(ca_bundle) if ca_bundle else None,
        proxy=proxy,
        max_requests=max_requests,
        rate_limit_rps=rate_limit,
        allowed_hosts=allowed_hosts,
        allow_default_creds=allow_default_creds,
        allow_active_injection=allow_active_injection,
        source_path=str(source_path) if source_path else None,
        assessment_mode=effective_mode,
        identity_pool=identity_pool,
        spec_sources=list(spec or []),
        har_files=[str(h) for h in (har or [])],
        graphql_schemas=[str(g) for g in (graphql_schema or [])],
        proto_files=[str(p) for p in (proto or [])],
        workflow_files=[str(w) for w in (workflow or [])],
        ssrf_callback_url=ssrf_callback_url,
        safety_guard=safety_guard,
    )

    loaded = TIRWebChecklist.from_yaml(checklist)
    modes = {ExecutionMode.AUTOMATED} if automated_only else None
    selected = loaded.filter_checks(profile=profile, include_core=True, modes=modes)
    selection_summary = loaded.explain_profile_selection(profile=profile, include_core=True, modes=modes)

    auth_badge = (
        "[green]Authenticated[/green]"
        if auth_ctx.is_authenticated
        else "[yellow]Unauthenticated[/yellow]"
    )
    console.print(
        f"[bold cyan]TIRweb Audit[/bold cyan] | Client: [bold]{client}[/bold] | Target: [bold]{target}[/bold] | "
        f"Profile: [bold]{profile.value}[/bold] ({selection_summary.selected_count}/{selection_summary.total_available} checks) | Mode: {auth_badge}"
    )

    import hashlib as _hashlib

    checklist_sha256 = _hashlib.sha256(checklist.read_bytes()).hexdigest()
    auth_state = (
        "dual_role"
        if (auth_ctx.is_authenticated and secondary_ctx and secondary_ctx.is_authenticated)
        else ("primary_only" if auth_ctx.is_authenticated else "unauthenticated")
    )
    external_tools_map = {
        tool: bool(shutil.which(tool)) for tool in ("nuclei", "trivy", "testssl.sh", "zap.sh", "zap-baseline.py")
    }
    preflight_info: dict[str, object] = {
        "reachable": True,
        "target": target,
        "resolved_ips": [],
        "status_code": None,
        "waf_hint": "",
        "error": "",
        "skipped": bool(dry_run or skip_preflight),
    }

    if not dry_run and not skip_preflight:
        preflight_info = asyncio.run(preflight_reachability(target, scan_ctx))
        if not preflight_info.get("reachable"):
            err_msg = str(preflight_info.get("error") or f"Target unreachable: {target}")
            console.print(f"[bold red]Preflight Reachability Failed:[/bold red] {err_msg}")
            fail_payload: dict[str, object] = {
                "tool": loaded.tool_suite,
                "schema_version": loaded.schema_version,
                "target": target,
                "profile": profile.value,
                "assessment_mode": effective_mode.value,
                "reachability": preflight_info,
                "run_fingerprint": {
                    "checklist_name": checklist.name,
                    "checklist_sha256": checklist_sha256,
                    "profile": profile.value,
                    "assessment_mode": effective_mode.value,
                    "auth_state": auth_state,
                    "allow_active_injection": bool(allow_active_injection),
                    "allow_default_creds": bool(allow_default_creds),
                    "resolved_ips": preflight_info.get("resolved_ips", []),
                    "waf_hint": str(preflight_info.get("waf_hint") or ""),
                    "reachable": False,
                    "source_path_provided": bool(source_path),
                    "api_specs_count": len(spec or []) + len(har or []) + len(graphql_schema or []) + len(proto or []),
                    "external_tools": external_tools_map,
                },
                "engagement": engagement_meta.model_dump(),
                "profile_selection": selection_summary.model_dump(),
                "auth_context": auth_ctx.redacted_summary(),
                "tooling_gaps": [],
                "summary": {
                    "total": 0,
                    "conclusively_assessed": 0,
                    "conclusive_label": "0 of 0 conclusively assessed (target unreachable)",
                    "atomic_findings_total": 0,
                    "fail": 0,
                    "no_issues_found": 0,
                    "hybrid_review": 0,
                    "manual_required": 0,
                    "inconclusive": 0,
                    "error": err_msg,
                },
                "results": [],
            }
            if json_out:
                export_json(fail_payload, json_out)
            if sarif_out:
                export_sarif(fail_payload, sarif_out)
            if csv_out:
                export_csv(fail_payload, csv_out)
            if out and out.suffix.lower() == ".json":
                export_json(fail_payload, out)
            elif out and out.suffix.lower() in {".html", ".htm"}:
                generate_html_report(payload=fail_payload, output_html_path=out, client_name=client, auditor_org=auditor)
            raise typer.Exit(code=2)

    async def _orchestrate():
        dispatcher = ToolDispatcher(concurrency=concurrency)
        await dispatcher.initialize_dynamic_bindings()
        return await asyncio.wait_for(
            run_audit_pipeline(
                dispatcher=dispatcher,
                target=target,
                selected=selected,
                scan_ctx=scan_ctx,
                dry_run=dry_run,
            ),
            timeout=scan_timeout,
        )

    results = asyncio.run(_orchestrate())

    conclusive_count = sum(1 for r in results if r.conclusive)
    total_atomic_findings = sum(len(r.findings) for r in results)
    tooling_gaps = summarize_tooling_gaps(results)

    table = Table(
        title=f"TIRweb Execution Summary ({profile.value}) — {conclusive_count} of {len(results)} conclusively assessed"
    )
    table.add_column("Check ID", style="cyan", no_wrap=True)
    table.add_column("Module", style="magenta")
    table.add_column("Severity")
    table.add_column("Coverage")
    table.add_column("Status", style="bold")
    table.add_column("Findings")

    for res in results:
        table.add_row(
            res.check_id,
            res.module_id,
            res.severity,
            res.coverage_label,
            res.status,
            str(len(res.findings)) if res.findings else "-",
        )
    console.print(table)

    if tooling_gaps:
        gap_names = ", ".join(f"{g['tool']} ({g['affected_checks_count']} checks)" for g in tooling_gaps)
        console.print(
            f"[bold yellow]Tooling Gaps:[/bold yellow] Optional external scanners unavailable: {gap_names}. "
            "Run [cyan]tirweb doctor[/cyan] for remediation."
        )

    if out or json_out or sarif_out or csv_out or db:
        from .code_routes import extract_routes_from_source
        from .posture import (
            build_wstg_traceability_matrix,
            compute_security_posture_score,
            detect_optional_sidecars,
        )

        serialized_results = [r.model_dump() for r in results]
        code_routes_info = extract_routes_from_source(source_path) if source_path else None
        posture_score = compute_security_posture_score(
            serialized_results, reachable=bool(preflight_info.get("reachable", True))
        )
        wstg_matrix = build_wstg_traceability_matrix(serialized_results)
        sidecars = detect_optional_sidecars()

        report_payload: dict[str, object] = {
            "tool": loaded.tool_suite,
            "schema_version": loaded.schema_version,
            "target": target,
            "profile": profile.value,
            "assessment_mode": effective_mode.value,
            "reachability": preflight_info,
            "posture_score": posture_score,
            "wstg_traceability": wstg_matrix,
            "optional_sidecars": sidecars,
            "run_fingerprint": {
                "checklist_name": checklist.name,
                "checklist_sha256": checklist_sha256,
                "profile": profile.value,
                "assessment_mode": effective_mode.value,
                "auth_state": auth_state,
                "allow_active_injection": bool(allow_active_injection),
                "allow_default_creds": bool(allow_default_creds),
                "resolved_ips": preflight_info.get("resolved_ips", []),
                "waf_hint": str(preflight_info.get("waf_hint") or ""),
                "reachable": bool(preflight_info.get("reachable", True)),
                "source_path_provided": bool(source_path),
                "api_specs_count": len(spec or []) + len(har or []) + len(graphql_schema or []) + len(proto or []),
                "external_tools": external_tools_map,
            },
            "engagement": engagement_meta.model_dump(),
            "profile_selection": selection_summary.model_dump(),
            "auth_context": auth_ctx.redacted_summary(),
            "tooling_gaps": tooling_gaps,
            "summary": {
                "total": len(results),
                "conclusively_assessed": conclusive_count,
                "conclusive_label": f"{conclusive_count} of {len(results)} conclusively assessed",
                "atomic_findings_total": total_atomic_findings,
                "fail": sum(1 for r in results if r.status == "FAIL"),
                "no_issues_found": sum(1 for r in results if r.status == "NO_ISSUES_FOUND"),
                "hybrid_review": sum(1 for r in results if r.status == "HYBRID_REVIEW"),
                "manual_required": sum(1 for r in results if r.status == "MANUAL_REQUIRED"),
                "inconclusive": sum(1 for r in results if r.status == "INCONCLUSIVE"),
            },
            "results": serialized_results,
        }
        if code_routes_info:
            report_payload["code_routes"] = code_routes_info
        if scan_ctx.identity_pool:
            report_payload["identities"] = scan_ctx.identity_pool.redacted_summary()
        if scan_ctx.api_inventory:
            report_payload["api_inventory"] = scan_ctx.api_inventory.model_dump()

        if db:
            store = TIRwebDatabase(db)
            try:
                saved_db = store.save_assessment(
                    report_payload,
                    client_name=client,
                    environment=env_norm,
                    operator=auditor,
                    engagement_id=engagement_id,
                )
                console.print(
                    f"\n[bold green]Persisted Assessment #{saved_db['assessment_id']}[/bold green] "
                    f"(deduplicated={saved_db['deduplicated_findings']}, new={saved_db['new_findings']}, "
                    f"fixed={saved_db['fixed_findings']}, reopened={saved_db['reopened_findings']})"
                )
            finally:
                store.close()

        if json_out:
            saved_json = export_json(report_payload, json_out)
            console.print(f"\n[bold green]JSON Audit Report exported to:[/bold green] {saved_json.resolve()}")

        if sarif_out:
            saved_sarif = export_sarif(report_payload, sarif_out)
            console.print(f"[bold green]SARIF Report exported to:[/bold green] {saved_sarif.resolve()}")

        if csv_out:
            saved_csv = export_csv(report_payload, csv_out)
            console.print(f"[bold green]CSV Findings exported to:[/bold green] {saved_csv.resolve()}")

        if out:
            suffix = out.suffix.lower()
            if suffix == ".json":
                saved_json = export_json(report_payload, out)
                console.print(f"\n[bold green]JSON Audit Report exported to:[/bold green] {saved_json.resolve()}")
            elif suffix == ".sarif":
                saved_sarif = export_sarif(report_payload, out)
                console.print(f"\n[bold green]SARIF Report exported to:[/bold green] {saved_sarif.resolve()}")
            elif suffix == ".csv":
                saved_csv = export_csv(report_payload, out)
                console.print(f"\n[bold green]CSV Findings exported to:[/bold green] {saved_csv.resolve()}")
            elif suffix == ".pdf":
                saved_path, fmt, note = generate_pdf_report(
                    payload=report_payload,
                    output_path=out,
                    client_name=client,
                    auditor_org=auditor,
                )
                if note:
                    console.print(f"[yellow]{note}[/yellow]")
                console.print(f"\n[bold green]{fmt.upper()} Compliance Report exported to:[/bold green] {saved_path.resolve()}")
            else:
                html_path = out if suffix in {".html", ".htm"} else out.with_suffix(".html")
                saved_html = generate_html_report(
                    payload=report_payload,
                    output_html_path=html_path,
                    client_name=client,
                    auditor_org=auditor,
                )
                console.print(f"\n[bold green]HTML Compliance Report exported to:[/bold green] {saved_html.resolve()}")

    if should_fail_gate(results, fail_on):
        console.print(
            f"[bold red]Security Gate Failed:[/bold red] Findings met or exceeded '--fail-on {fail_on}'."
        )
        raise typer.Exit(code=1)


@app.command("discover")
def run_discover(
    target: Annotated[str, typer.Option("--target", "-t", help="Target base URL")],
    spec: Annotated[
        list[str] | None,
        typer.Option("--spec", help="OpenAPI/Swagger file or URL (repeatable)"),
    ] = None,
    har: Annotated[
        list[Path] | None,
        typer.Option("--har", exists=True, help="HAR archive file (repeatable)"),
    ] = None,
    graphql_schema: Annotated[
        list[Path] | None,
        typer.Option("--graphql-schema", exists=True, help="GraphQL SDL or introspection JSON (repeatable)"),
    ] = None,
    proto: Annotated[
        list[Path] | None,
        typer.Option("--proto", exists=True, help="Protocol Buffers (.proto) definition file (repeatable)"),
    ] = None,
    auth_file: Annotated[
        Path | None,
        typer.Option("--auth-file", exists=True, help="Optional auth JSON/YAML for authenticated spec retrieval"),
    ] = None,
    insecure: Annotated[
        bool,
        typer.Option("--insecure", "-k", help="Disable TLS certificate verification"),
    ] = False,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Optional JSON inventory output path"),
    ] = None,
) -> None:
    """Ingest API specifications, HAR traffic, and JS bundles to build and validate an API inventory."""
    auth_ctx = AuthContext.from_inputs(auth_file=auth_file) if auth_file else AuthContext()
    scan_ctx = ScanContext(
        primary_auth=auth_ctx,
        verify_tls=not insecure,
        spec_sources=list(spec or []),
        har_files=[str(h) for h in (har or [])],
        graphql_schemas=[str(g) for g in (graphql_schema or [])],
        proto_files=[str(p) for p in (proto or [])],
    )
    inventory = asyncio.run(build_consolidated_inventory(target, scan_ctx))

    inv_table = Table(title=f"TIRweb API Inventory — {len(inventory.endpoints)} endpoint(s)")
    inv_table.add_column("Protocol", style="cyan")
    inv_table.add_column("Method", style="magenta")
    inv_table.add_column("Path")
    inv_table.add_column("Version")
    inv_table.add_column("Auth")
    inv_table.add_column("Sources")

    for ep in inventory.endpoints:
        auth_lbl = "Required" if ep.auth_required else ("None" if ep.auth_required is False else "Unknown")
        inv_table.add_row(
            ep.protocol,
            ep.method,
            ep.path,
            ep.version or "-",
            auth_lbl,
            ", ".join(ep.sources),
        )
    console.print(inv_table)

    if inventory.spec_issues:
        console.print(f"[yellow]Spec Validation Issues ({len(inventory.spec_issues)}):[/yellow]")
        for issue in inventory.spec_issues[:15]:
            console.print(f"  [{issue.severity}] {issue.code} ({issue.location}): {issue.message}")

    if out:
        saved = export_json(inventory.model_dump(), out)
        console.print(f"[bold green]API Inventory saved to:[/bold green] {saved.resolve()}")


@app.command("triage")
def run_triage(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    uid: Annotated[str | None, typer.Option("--uid", help="Finding UID to update")] = None,
    status: Annotated[str | None, typer.Option("--status", help="New status: OPEN, CONFIRMED, FALSE_POSITIVE, RISK_ACCEPTED, FIXED, REOPENED")] = None,
    analyst: Annotated[str, typer.Option("--analyst", help="Analyst name")] = "Lead Analyst",
    justification: Annotated[str, typer.Option("--justification", help="Reason for suppression or risk acceptance")] = "",
    severity: Annotated[str | None, typer.Option("--severity", help="Filter findings by severity")] = None,
) -> None:
    """List persisted findings or update finding triage/false-positive status."""
    store = TIRwebDatabase(db)
    try:
        if uid and status:
            updated = store.update_finding_triage(
                uid,
                status=status.upper(),  # type: ignore[arg-type]
                analyst=analyst,
                justification=justification,
            )
            console.print(f"[green]Updated[/green] {updated['finding_uid']} -> {updated['triage_status']}")
            return

        rows = store.list_findings(severity=severity)
        tbl = Table(title=f"Persisted Findings ({len(rows)})")
        tbl.add_column("UID", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Status")
        tbl.add_column("Check")
        tbl.add_column("Endpoint")
        tbl.add_column("Title")
        for r in rows:
            tbl.add_row(r["finding_uid"], r["severity"], r["triage_status"], r["check_id"], r["endpoint"] or r["target"], r["title"])
        console.print(tbl)
    finally:
        store.close()


@app.command("asm")
def run_asm(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    app_name: Annotated[str | None, typer.Option("--app", help="Business application name to register")] = None,
    api_name: Annotated[str | None, typer.Option("--api-name", help="API name to register")] = None,
    env: Annotated[str, typer.Option("--env", help="Environment (development, testing, staging, production)")] = "staging",
    owner: Annotated[str, typer.Option("--owner", help="API owner")] = "",
    team: Annotated[str, typer.Option("--team", help="Development team")] = "",
    exposure: Annotated[str, typer.Option("--exposure", help="Exposure level: public, internal, or partner")] = "internal",
    criticality: Annotated[str, typer.Option("--criticality", help="Business criticality: Critical, High, Medium, Low")] = "Medium",
    inventory_file: Annotated[Path | None, typer.Option("--inventory", exists=True, help="ApiInventory JSON to register or analyze for shadow APIs")] = None,
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Optional JSON output path for ASM report")] = None,
) -> None:
    """Register API ownership inventory and analyze shadow/deprecated/unauthenticated attack surface."""
    store = TIRwebDatabase(db)
    try:
        inv_obj = ApiInventory.model_validate(json.loads(inventory_file.read_text(encoding="utf-8"))) if inventory_file else None
        if app_name and api_name:
            saved = store.upsert_api_asset(
                application=app_name,
                api_name=api_name,
                environment=env,
                dev_team=team,
                api_owner=owner,
                exposure_level=exposure,
                criticality=criticality,
                base_url=inv_obj.target if inv_obj else "",
                versions=inv_obj.api_versions if inv_obj else [],
                inventory=inv_obj.model_dump() if inv_obj else {},
            )
            console.print(f"[green]Registered API Asset:[/green] {saved['application']} / {saved['api_name']} ({saved['environment']})")

        report = analyze_attack_surface(store, observed_inventory=inv_obj, environment=env if app_name else None)
        console.print(
            f"[cyan]ASM Summary:[/cyan] assets={report['registered_assets_count']}, "
            f"endpoints={report['registered_endpoints_count']}, shadow={len(report['shadow_apis'])}, "
            f"deprecated={len(report['deprecated_endpoints'])}, unauth={len(report['unauthenticated_endpoints'])}"
        )
        if out:
            export_json(report, out)
    finally:
        store.close()


@app.command("diff")
def run_diff(
    baseline: Annotated[Path, typer.Option("--baseline", exists=True, help="Baseline inventory or scan report JSON")],
    current: Annotated[Path, typer.Option("--current", exists=True, help="Current/comparison inventory or scan report JSON")],
    baseline_env: Annotated[str, typer.Option("--baseline-env", help="Baseline environment label")] = "staging",
    compare_env: Annotated[str, typer.Option("--compare-env", help="Comparison environment label")] = "production",
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Optional JSON diff output path")] = None,
) -> None:
    """Compare two API inventories (change detection) or two environment scan reports."""
    base_raw = json.loads(baseline.read_text(encoding="utf-8"))
    curr_raw = json.loads(current.read_text(encoding="utf-8"))

    if "endpoints" in base_raw and "endpoints" in curr_raw:
        result = diff_inventories(ApiInventory.model_validate(base_raw), ApiInventory.model_validate(curr_raw))
        console.print(
            f"[cyan]API Change Summary:[/cyan] new={len(result['new_endpoints'])}, "
            f"removed={len(result['removed_endpoints'])}, param_changes={len(result['modified_parameters'])}, "
            f"auth_changes={len(result['auth_changes'])}, new_sensitive_fields={len(result['new_sensitive_fields'])}"
        )
    else:
        result = compare_environments(base_raw, curr_raw, baseline_env=baseline_env, comparison_env=compare_env)
        console.print(
            f"[cyan]Multi-Env Comparison ({baseline_env} vs {compare_env}):[/cyan] "
            f"baseline={result['baseline_findings_count']}, comparison={result['comparison_findings_count']}, "
            f"drift_only_in_{compare_env}={len(result['only_in_comparison_env'])}"
        )
    if out:
        export_json(result, out)


@app.command("regression")
def run_regression_cmd(
    target: Annotated[str, typer.Option("--target", "-t", help="Target URL to retest")],
    checklist: Annotated[Path, typer.Option("--checklist", "-c", exists=True, help="TIRweb YAML checklist")],
    db: Annotated[Path | None, typer.Option("--db", help="Load unresolved findings from SQLite DB")] = None,
    baseline_report: Annotated[Path | None, typer.Option("--baseline-report", exists=True, help="Load prior findings from JSON report")] = None,
    auth_file: Annotated[Path | None, typer.Option("--auth-file", exists=True, help="Optional auth file")] = None,
    insecure: Annotated[bool, typer.Option("--insecure", "-k", help="Disable TLS verification")] = False,
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Optional JSON regression output path")] = None,
) -> None:
    """Replay previously identified findings against an updated target to confirm remediation."""
    prior: list[dict] = []
    if db:
        store = TIRwebDatabase(db)
        try:
            prior = [
                f for f in store.list_findings()
                if f["triage_status"] in {"OPEN", "CONFIRMED", "REOPENED"}
            ]
        finally:
            store.close()
    elif baseline_report:
        raw = json.loads(baseline_report.read_text(encoding="utf-8"))
        for res in raw.get("results") or []:
            for f in res.get("findings") or []:
                prior.append({"check_id": res["check_id"], **f})

    if not prior:
        console.print("[yellow]No prior findings found to retest.[/yellow]")
        return

    loaded = TIRWebChecklist.from_yaml(checklist)
    auth_ctx = AuthContext.from_inputs(auth_file=auth_file) if auth_file else AuthContext()
    ctx = ScanContext(primary_auth=auth_ctx, verify_tls=not insecure)
    retests = asyncio.run(run_regression_retest(target, loaded, prior, ctx=ctx))

    tbl = Table(title=f"API Security Regression Retest ({len(retests)} case(s))")
    tbl.add_column("Check")
    tbl.add_column("Rule")
    tbl.add_column("Retest Status", style="bold")
    tbl.add_column("Detail")
    for r in retests:
        tbl.add_row(r.check_id, r.rule_id, r.retest_status, r.detail)
    console.print(tbl)

    if out:
        export_json({"target": target, "retests": [r.__dict__ for r in retests]}, out)


@app.command("schedule")
def run_schedule_cmd(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    name: Annotated[str | None, typer.Option("--name", help="Schedule name to create/update")] = None,
    target: Annotated[str | None, typer.Option("--target", "-t", help="Target URL")] = None,
    checklist: Annotated[Path, typer.Option("--checklist", "-c", help="Checklist YAML path")] = Path("rules/tirweb_api_v1.yaml"),
    env: Annotated[str, typer.Option("--env", help="Environment")] = "staging",
    interval: Annotated[int, typer.Option("--interval", help="Interval in minutes")] = 1440,
    window_start: Annotated[str, typer.Option("--window-start", help="UTC start HH:MM")] = "00:00",
    window_end: Annotated[str, typer.Option("--window-end", help="UTC end HH:MM")] = "23:59",
    confirm_authorized: Annotated[bool, typer.Option("--confirm-authorized", help="Confirm authorization for production schedule")] = False,
    run_due: Annotated[bool, typer.Option("--run-due", help="Execute all due schedules now")] = False,
) -> None:
    """Create, inspect, or execute scheduled security assessments."""
    store = TIRwebDatabase(db)
    try:
        if name and target:
            saved = store.upsert_schedule(
                name=name,
                target=target,
                checklist=str(checklist),
                environment=env,
                interval_minutes=interval,
                window_start=window_start,
                window_end=window_end,
                confirm_authorized=confirm_authorized,
            )
            console.print(f"[green]Saved Schedule:[/green] {saved['name']} (env={saved['environment']}, window={saved['window_start']}-{saved['window_end']})")
        if run_due:
            outcomes = asyncio.run(run_due_schedules(store))
            console.print(f"[cyan]Executed due schedules:[/cyan] {outcomes}")
        for s in store.list_schedules():
            console.print(f" - {s['name']}: {s['target']} [{s['environment']}] status={s['last_status']}")
    finally:
        store.close()


@app.command("dashboard")
def export_dashboard(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    env: Annotated[str | None, typer.Option("--env", help="Optional environment filter")] = None,
    out: Annotated[Path, typer.Option("--out", "-o", help="Output standalone HTML Posture Dashboard path")] = Path("tirweb_dashboard.html"),
) -> None:
    """Export an interactive HTML Security Posture Dashboard & Trend Report from the database."""
    store = TIRwebDatabase(db)
    try:
        html = render_dashboard_html(store, environment=env, live_mode=False)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(html, encoding="utf-8")
        console.print(f"[bold green]Posture Dashboard exported to:[/bold green] {out.resolve()}")
    finally:
        store.close()


@app.command("serve")
def run_serve(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    host: Annotated[str, typer.Option("--host", help="Bind address")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="HTTP listen port")] = 8787,
    admin_user: Annotated[str | None, typer.Option("--admin-user", help="Bootstrap/update admin username")] = None,
    admin_token: Annotated[str | None, typer.Option("--admin-token", help="Bootstrap/update admin Bearer token")] = None,
) -> None:
    """Launch the local TIRweb Posture Dashboard, Guided Assessment UI & RBAC REST API."""
    store = TIRwebDatabase(db)
    if admin_user and admin_token:
        store.upsert_user(username=admin_user, role="admin", raw_token=admin_token)

    async def _serve_forever() -> None:
        srv = TirwebPlatformServer(store, host=host, port=port)
        bound_port = await srv.start()
        console.print(f"[bold green]TIRweb Platform UI & API listening on[/bold green] http://{host}:{bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            await srv.close()
    try:
        asyncio.run(_serve_forever())
    except KeyboardInterrupt:
        console.print("\n[yellow]TIRweb server stopped.[/yellow]")
    finally:
        store.close()


@app.command("manual-test")
def run_manual_test(
    target: Annotated[str, typer.Option("--target", "-t", help="Target base URL")],
    endpoint: Annotated[str, typer.Option("--endpoint", "-e", help="Endpoint path to test")] = "/",
    method: Annotated[str, typer.Option("--method", "-X", help="HTTP method")] = "GET",
    body: Annotated[str | None, typer.Option("--body", "-d", help="Optional request body")] = None,
    auth_file: Annotated[Path | None, typer.Option("--auth-file", exists=True, help="Optional auth JSON/YAML")] = None,
    insecure: Annotated[bool, typer.Option("--insecure", "-k", help="Disable TLS verification")] = False,
) -> None:
    """Mode 4: Execute a controlled single-endpoint analyst test with masked evidence and cURL repro."""
    auth_ctx = AuthContext.from_inputs(auth_file=auth_file) if auth_file else AuthContext()
    res = asyncio.run(
        execute_manual_assist(
            target=target,
            endpoint=endpoint,
            method=method,
            auth_ctx=auth_ctx,
            body=body,
            verify_tls=not insecure,
        )
    )
    console.print(f"[bold cyan]{res['method']} {res['url']}[/bold cyan] -> HTTP {res['status_code']}")
    console.print(f"\n[bold]Request (Masked):[/bold]\n{res['request_evidence']}")
    console.print(f"\n[bold]Response (Masked):[/bold]\n{res['response_evidence']}")
    console.print(f"\n[bold]Reproduction:[/bold]\n{res['reproduction_curl']}")
    if res["signals"]:
        console.print(f"\n[yellow]Signals:[/yellow] {', '.join(res['signals'])}")


@app.command("user")
def manage_users(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    username: Annotated[str | None, typer.Option("--add", help="Username to create or update")] = None,
    role: Annotated[str, typer.Option("--role", help="RBAC role: admin, analyst, or viewer")] = "analyst",
    token: Annotated[str | None, typer.Option("--token", help="API Bearer token for this user")] = None,
    list_users: Annotated[bool, typer.Option("--list", help="List provisioned RBAC users")] = False,
) -> None:
    """Create, update, or list RBAC users for the TIRweb Web UI and REST API."""
    store = TIRwebDatabase(db)
    try:
        if list_users:
            tbl = Table(title="TIRweb RBAC Users")
            tbl.add_column("Username", style="cyan")
            tbl.add_column("Role", style="magenta")
            tbl.add_column("Created")
            for u in store.list_users():
                tbl.add_row(u["username"], u["role"], u["created_at"])
            console.print(tbl)
            return
        if username and token:
            norm_role = role.lower()
            if norm_role not in {"admin", "analyst", "viewer"}:
                raise typer.BadParameter("Role must be admin, analyst, or viewer.")
            created = store.upsert_user(
                username=username,
                role=norm_role,  # type: ignore[arg-type]
                raw_token=token,
            )
            console.print(f"[green]Saved user[/green] '{created['username']}' with role '{created['role']}'.")
        else:
            console.print("Pass --add <username> --role <admin|analyst|viewer> --token <secret> or --list.")
    finally:
        store.close()


@app.command("db")
def manage_database(
    db: Annotated[Path, typer.Option("--db", help="TIRweb SQLite database path")] = DEFAULT_DB_PATH,
    stats: Annotated[bool, typer.Option("--stats", help="Display table record counts")] = False,
    backup: Annotated[Path | None, typer.Option("--backup", help="Create verified SQLite backup at path")] = None,
    restore: Annotated[Path | None, typer.Option("--restore", exists=True, help="Restore database from verified backup path")] = None,
) -> None:
    """Backup, restore, and inspect the TIRweb SQLite database."""
    store = TIRwebDatabase(db)
    try:
        if backup:
            saved = store.backup_to(backup)
            console.print(f"[bold green]Database backup verified and saved to:[/bold green] {saved.resolve()}")
        if restore:
            store.restore_from(restore)
            console.print(f"[bold green]Database restored from verified backup:[/bold green] {restore.resolve()}")
        if stats or (not backup and not restore):
            counts = store.get_stats()
            tbl = Table(title=f"TIRweb Database Stats ({db})")
            tbl.add_column("Table", style="cyan")
            tbl.add_column("Records", style="bold")
            for tbl_name, cnt in counts.items():
                tbl.add_row(tbl_name, str(cnt))
            console.print(tbl)
    finally:
        store.close()


@app.command("init-config")
def init_config_templates(
    out_dir: Annotated[Path, typer.Option("--out-dir", "-o", help="Directory to write starter YAML configuration templates")] = Path("./tirweb_configs"),
) -> None:
    """Generate ready-to-edit YAML templates (auth, identities, workflow) for analysts."""
    import shutil as _shutil

    out_dir.mkdir(parents=True, exist_ok=True)
    samples_root = Path(__file__).resolve().parent.parent / "samples"
    copied: list[str] = []
    for fname in ("auth_sample.yaml", "identities_sample.yaml", "openapi_sample.yaml"):
        src = samples_root / fname
        if src.exists():
            dest = out_dir / fname
            _shutil.copy2(src, dest)
            copied.append(str(dest))
    wf_src = Path(__file__).resolve().parent.parent / "rules" / "workflows" / "banking_transfer.yaml"
    if wf_src.exists():
        wf_dest = out_dir / "workflow_sample.yaml"
        _shutil.copy2(wf_src, wf_dest)
        copied.append(str(wf_dest))
    console.print(f"[bold green]Generated {len(copied)} starter configuration template(s) in {out_dir.resolve()}[/bold green]")


@app.command("profile")
def list_saved_profiles() -> None:
    """List reusable assessment profiles saved under ~/.tirweb/profiles."""
    if not DEFAULT_PROFILES_DIR.exists():
        console.print("No saved scan profiles found. Pass --save-profile <name> during 'tirweb scan'.")
        return
    files = sorted(DEFAULT_PROFILES_DIR.glob("*.yaml"))
    if not files:
        console.print("No saved scan profiles found.")
        return
    for pf in files:
        console.print(f" - {pf.stem}: {pf}")


@app.command("report")
def export_report(
    input_json: Annotated[
        Path,
        typer.Option("--input", "-i", exists=True, help="Path to TIRweb JSON report"),
    ],
    client: Annotated[
        str,
        typer.Option("--client", help="Client or entity name for cover header (required)"),
    ],
    output: Annotated[
        Path,
        typer.Option("--out", "-o", help="Output HTML or PDF path"),
    ] = Path("tirweb_compliance_report.html"),
    auditor: Annotated[
        str,
        typer.Option("--auditor", help="Assessing organization name"),
    ] = "Security Assessment Team",
) -> None:
    """Convert an existing JSON report into a standalone HTML or PDF compliance report."""
    from .reporter import generate_compliance_report

    actual_path, fmt, note = generate_compliance_report(
        report_json_path=input_json,
        output_path=output,
        client_name=client,
        auditor_org=auditor,
    )
    if note:
        console.print(f"[yellow]{note}[/yellow]")
    console.print(f"[bold green]Compliance {fmt.upper()} generated:[/bold green] {actual_path.resolve()}")


if __name__ == "__main__":
    app()