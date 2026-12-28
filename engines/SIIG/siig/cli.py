"""Command-line interface for SIIG (Staarken Infosec Information Gathering)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from siig import APP_FULL_NAME, __version__
from siig.config import get_settings
from siig.doctor import run_doctor
from siig.monitor import MonitorStore, create_monitor_config, run_monitor_check
from siig.normalizer import async_build_target_input
from siig.orchestrator import run_scan
from siig.schemas import DoctorReport, ScanReport


def _add_target_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--phone", help="Target phone number (defaults to IN/+91 if country code omitted).")
    parser.add_argument("--email", help="Target email ID.")
    parser.add_argument("--domain", help="Target domain (e.g. staarken.com).")
    parser.add_argument("--company", dest="company_name", help="Target company / organization name.")
    parser.add_argument("--cin", help="Indian MCA 21-char Corporate Identity Number (CIN).")
    parser.add_argument("--gstin", help="Indian 15-char GSTIN.")
    parser.add_argument(
        "--profile-url",
        action="append",
        default=[],
        help="Analyst profile/web seed URL (e.g. GitHub/LinkedIn URL; repeatable or comma-separated).",
    )
    parser.add_argument(
        "--username",
        action="append",
        default=[],
        help="Optional known handle/alias for pivoting (repeatable or comma-separated).",
    )
    parser.add_argument("--region", default="IN", help="Default ISO-3166 region code (default: IN).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="siig",
        description=f"{APP_FULL_NAME} (v{__version__}) — person & organization OSINT CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Run async OSINT collection on person/organization targets.")
    _add_target_arguments(scan_cmd)
    scan_cmd.add_argument("--output-dir", default=None, help="Directory for exported JSON/HTML reports.")
    scan_cmd.add_argument("--timeout", type=float, default=None, help="Per-collector timeout in seconds.")
    scan_cmd.add_argument("--no-mx", action="store_true", help="Skip DNS MX record validation.")
    scan_cmd.add_argument("--no-rdap", action="store_true", help="Skip public RDAP / CT recon.")
    scan_cmd.add_argument("--no-dns-bruteforce", action="store_true", help="Disable scoped DNS subdomain checks.")
    scan_cmd.add_argument("--no-lookalike", action="store_true", help="Disable lookalike domain checks.")
    scan_cmd.add_argument(
        "--max-pivot-hops",
        type=int,
        default=None,
        help="Max iterative lead-pivoting hops (0-3; defaults to SIIG_MAX_PIVOT_HOPS).",
    )
    scan_cmd.add_argument(
        "--skip-username-pivot",
        action="store_true",
        help="Disable username pivoting derived from email/company handles.",
    )
    scan_cmd.add_argument(
        "--offline",
        action="store_true",
        help="Run only local offline collectors (no DNS or HTTP calls).",
    )
    scan_cmd.add_argument(
        "--opsec-hash-only",
        action="store_true",
        help="Avoid transmitting plaintext phone/email to third-party APIs (Gravatar SHA-256 only).",
    )
    scan_cmd.add_argument(
        "--redact",
        action="store_true",
        help="Mask raw phone/email/handle identifiers in exported reports (for demos).",
    )
    scan_cmd.add_argument(
        "--format",
        choices=("both", "json", "html"),
        default="both",
        help="Report export format (default: both).",
    )
    scan_cmd.add_argument("--quiet", action="store_true", help="Suppress Rich summary tables.")

    mon_cmd = sub.add_parser("monitor", help="Manage scheduled target monitoring & diff alerts.")
    mon_sub = mon_cmd.add_subparsers(dest="monitor_action", required=True)

    mon_add = mon_sub.add_parser("add", help="Register a target for scheduled monitoring.")
    mon_add.add_argument("--name", required=True, help="Monitor label (e.g. 'Acme Brand Watch').")
    _add_target_arguments(mon_add)
    mon_add.add_argument("--interval-hours", type=int, default=24, help="Re-scan interval in hours (default: 24).")

    mon_sub.add_parser("list", help="List configured monitors.")

    mon_run = mon_sub.add_parser("run", help="Execute monitor re-scans and report new alerts.")
    mon_run.add_argument("--id", dest="monitor_id", help="Run a specific monitor ID.")
    mon_run.add_argument("--due", action="store_true", help="Run only monitors due by interval-hours.")
    mon_run.add_argument("--offline", action="store_true", help="Run monitor checks in offline mode.")

    mon_rm = mon_sub.add_parser("remove", help="Delete a configured monitor.")
    mon_rm.add_argument("--id", dest="monitor_id", required=True, help="Monitor ID to remove.")

    doctor_cmd = sub.add_parser("doctor", help="Verify Python runtime, dependencies, and isolation.")
    doctor_cmd.add_argument("--json", action="store_true", help="Emit preflight report as JSON.")

    serve_cmd = sub.add_parser("serve", help="Launch the lightweight FastAPI web UI.")
    serve_cmd.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    serve_cmd.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    serve_cmd.add_argument("--reload", action="store_true", help="Enable auto-reload for development.")

    dnssec_cmd = sub.add_parser("dnssec", help="Check DNSSEC via offline dig output file or opt-in live query.")
    dnssec_cmd.add_argument("--domain", required=True, help="Target domain.")
    dnssec_cmd.add_argument("--dig-file", help="Path to saved `dig +dnssec` text output (offline).")
    dnssec_cmd.add_argument("--live", action="store_true", help="Opt in to live `dig +dnssec` DNS query.")
    dnssec_cmd.add_argument("--output", help="Optional JSON output path.")

    return parser


def _render_doctor_table(report: DoctorReport, console: Console) -> None:
    title = f"SIIG Doctor v{report.siig_version} — {'READY' if report.ready else 'ISSUES FOUND'}"
    table = Table(title=title, show_lines=False)
    table.add_column("Check", style="bold")
    table.add_column("Category")
    table.add_column("Status")
    table.add_column("Detail")

    style_map = {"ok": "green", "warn": "yellow", "fail": "red"}
    for check in report.checks:
        color = style_map.get(check.status, "white")
        table.add_row(check.name, check.category, f"[{color}]{check.status.upper()}[/{color}]", check.detail)

    console.print(table)
    console.print(f"[dim]Interpreter:[/dim] {report.executable}")


def _render_scan_summary(
    report: ScanReport,
    output_dir: Path,
    export_format: str,
    console: Console,
) -> None:
    console.print(
        Panel.fit(
            f"[bold]{APP_FULL_NAME}[/bold]\n"
            f"Scan ID: [cyan]{report.scan_id}[/cyan]\n"
            f"Mode: {'Offline' if report.offline_mode else 'Live Public APIs'} | "
            f"Duration: {report.duration_ms:.0f} ms\n"
            f"Hits: [green]{report.summary.positive_findings}[/green] "
            f"(Corroborated: {report.summary.corroborated_findings}, "
            f"1-Signal: {report.summary.uncorroborated_findings}) | "
            f"Graph: {report.summary.graph_nodes_count}N/{report.summary.graph_edges_count}E | "
            f"Errors: {report.summary.error_findings}\n"
            f"SHA-256 (raw findings): [dim]{report.raw_findings_sha256}[/dim]",
            title="SIIG Scan Summary",
            border_style="cyan",
        )
    )

    table = Table(title="Collector Status")
    table.add_column("Collector", style="bold")
    table.add_column("Status")
    table.add_column("Duration", justify="right")
    table.add_column("Findings", justify="right")
    table.add_column("Hits", justify="right")
    table.add_column("Errors", justify="right")
    table.add_column("Message")

    status_styles = {
        "completed": "green",
        "partial": "yellow",
        "stub": "yellow",
        "skipped": "dim",
        "unavailable": "red",
        "timed_out": "red",
        "error": "red",
    }
    for st in report.tool_statuses:
        color = status_styles.get(st.status, "white")
        table.add_row(
            st.name,
            f"[{color}]{st.status}[/{color}]",
            f"{st.duration_ms:.0f} ms",
            str(st.findings_count),
            str(st.positive_count),
            str(st.error_count),
            st.message or "",
        )
    console.print(table)

    if report.candidate_names:
        names_table = Table(title="Ranked Candidate Identities")
        names_table.add_column("Candidate Name", style="bold cyan")
        names_table.add_column("Tier")
        names_table.add_column("Sources", justify="right")
        names_table.add_column("Platforms")
        for cn in report.candidate_names[:10]:
            t_color = "green" if cn.tier == "High" else ("yellow" if cn.tier == "Medium" else "dim")
            names_table.add_row(
                cn.canonical_name,
                f"[{t_color}]{cn.tier} ({cn.confidence * 100:.0f}%)[/{t_color}]",
                str(cn.source_count),
                ", ".join(cn.sources),
            )
        console.print(names_table)

    positive = [f for f in report.findings if f.exists is True]
    if positive:
        hits_table = Table(title="Positive Public Findings")
        hits_table.add_column("Platform", style="bold green")
        hits_table.add_column("Entity")
        hits_table.add_column("Source")
        hits_table.add_column("Match")
        hits_table.add_column("Conf", justify="right")
        hits_table.add_column("URL")
        for f in positive:
            hits_table.add_row(
                f.platform,
                f.entity_type,
                f.source_tool,
                "2+ Signals" if f.corroborated else "1-Signal",
                f"{f.confidence * 100:.0f}%",
                f.url or "-",
            )
        console.print(hits_table)

    if export_format in ("json", "both"):
        console.print(f"[bold]JSON Report:[/bold] {output_dir / f'{report.scan_id}.json'}")
    if export_format in ("html", "both"):
        console.print(f"[bold]HTML Report:[/bold] {output_dir / f'{report.scan_id}.html'}")


async def _run_scan_command(args: argparse.Namespace, console: Console) -> int:
    settings = get_settings()
    output_dir = Path(args.output_dir) if args.output_dir else settings.reports_dir
    if not any(
        (
            args.phone,
            args.email,
            args.domain,
            args.company_name,
            args.cin,
            args.gstin,
            args.profile_url,
            args.username,
        )
    ):
        console.print(
            "[red]Error:[/red] Provide at least one of --phone, --email, --domain, --company, --cin, --gstin, --profile-url, or --username."
        )
        return 2

    try:
        target = await async_build_target_input(
            phone=args.phone,
            email=args.email,
            domain=args.domain,
            company_name=args.company_name,
            cin=args.cin,
            gstin=args.gstin,
            profile_urls=args.profile_url,
            manual_usernames=args.username,
            default_region=args.region,
            check_mx=not (args.no_mx or args.offline),
            dns_timeout=settings.dns_timeout,
            pivot_username=not args.skip_username_pivot,
            lookalike_limit=settings.lookalike_max,
        )
    except ValueError as exc:
        console.print(f"[red]Invalid input:[/red] {exc}")
        return 2

    report = await run_scan(
        target,
        settings=settings,
        adapter_timeout=args.timeout,
        offline=args.offline,
        check_rdap=not (args.no_rdap or args.offline),
        opsec_hash_only=args.opsec_hash_only,
        enable_dns_bruteforce=not (args.no_dns_bruteforce or args.offline),
        enable_lookalike=not (args.no_lookalike or args.offline),
        max_pivot_hops=args.max_pivot_hops,
        redact=args.redact,
        mode="cli",
        output_dir=output_dir,
        export_json=args.format in ("json", "both"),
        export_html=args.format in ("html", "both"),
        write_audit=True,
    )

    if not args.quiet:
        _render_scan_summary(report, output_dir, args.format, console)
    else:
        print(json.dumps({"scan_id": report.scan_id, "sha256": report.raw_findings_sha256}))

    return 0


async def _run_monitor_command(args: argparse.Namespace, console: Console) -> int:
    settings = get_settings()
    store = MonitorStore(settings)

    if args.monitor_action == "add":
        try:
            # Validate inputs before saving monitor
            await async_build_target_input(
                phone=args.phone,
                email=args.email,
                domain=args.domain,
                company_name=args.company_name,
                cin=args.cin,
                gstin=args.gstin,
                manual_usernames=args.username,
                default_region=args.region,
                check_mx=False,
            )
            mon = create_monitor_config(
                name=args.name,
                phone=args.phone,
                email=args.email,
                domain=args.domain,
                company_name=args.company_name,
                cin=args.cin,
                gstin=args.gstin,
                usernames=args.username,
                region=args.region,
                interval_hours=args.interval_hours,
            )
        except ValueError as exc:
            console.print(f"[red]Invalid monitor target:[/red] {exc}")
            return 2
        store.add(mon)
        console.print(f"[green]Added monitor[/green] [bold]{mon.monitor_id}[/bold] ({mon.name})")
        return 0

    if args.monitor_action == "list":
        monitors = store.load_all()
        if not monitors:
            console.print("[dim]No monitors configured.[/dim]")
            return 0
        table = Table(title="SIIG Scheduled Monitors")
        table.add_column("ID", style="bold cyan")
        table.add_column("Name")
        table.add_column("Targets")
        table.add_column("Interval")
        table.add_column("Last Run")
        table.add_column("Last Alerts", justify="right")
        for m in monitors:
            targets = [v for v in (m.company_name, m.domain, m.cin, m.gstin, m.email, m.phone) if v]
            table.add_row(
                m.monitor_id,
                m.name,
                ", ".join(targets),
                f"{m.interval_hours}h",
                m.last_run_at.strftime("%Y-%m-%d %H:%M") if m.last_run_at else "never",
                str(m.last_alert_count),
            )
        console.print(table)
        return 0

    if args.monitor_action == "remove":
        removed = store.remove(args.monitor_id)
        if not removed:
            console.print(f"[red]Monitor {args.monitor_id} not found.[/red]")
            return 1
        console.print(f"[green]Removed monitor {args.monitor_id}.[/green]")
        return 0

    if args.monitor_action == "run":
        monitors = store.load_all()
        if args.monitor_id:
            targets = [m for m in monitors if m.monitor_id == args.monitor_id]
            if not targets:
                console.print(f"[red]Monitor {args.monitor_id} not found.[/red]")
                return 1
        elif args.due:
            targets = [m for m in monitors if store.is_due(m)]
        else:
            targets = [m for m in monitors if m.enabled]

        if not targets:
            console.print("[dim]No monitors matched or due to run.[/dim]")
            return 0

        for m in targets:
            res = await run_monitor_check(m.monitor_id, settings=settings, offline=args.offline)
            if res.is_baseline:
                console.print(f"[cyan]{m.monitor_id}[/cyan] ({m.name}): baseline snapshot saved (scan {res.scan_id[:8]}).")
            elif res.alerts:
                console.print(f"[yellow]{m.monitor_id}[/yellow] ({m.name}): [bold red]{len(res.alerts)} new alert(s)![/bold red]")
                for alert in res.alerts:
                    console.print(f"  [{alert.severity.upper()}] {alert.category}: {alert.title}")
            else:
                console.print(f"[green]{m.monitor_id}[/green] ({m.name}): no new changes detected.")
        return 0

    return 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()

    if args.command == "doctor":
        report = run_doctor()
        if args.json:
            print(json.dumps(report.model_dump(mode="json"), indent=2))
        else:
            _render_doctor_table(report, console)
        return 0 if report.ready else 1

    if args.command == "scan":
        return asyncio.run(_run_scan_command(args, console))

    if args.command == "monitor":
        return asyncio.run(_run_monitor_command(args, console))

    if args.command == "serve":
        import uvicorn

        uvicorn.run("siig.app:app", host=args.host, port=args.port, reload=args.reload)
        return 0

    if args.command == "dnssec":
        from siig.dnssec import check_dnssec_live, parse_dig_dnssec_output

        if args.dig_file:
            raw = Path(args.dig_file).read_text(encoding="utf-8", errors="ignore")
            res = parse_dig_dnssec_output(args.domain, raw)
            res["status"] = "completed"
        else:
            res = check_dnssec_live(args.domain, opt_in=bool(args.live))
        if args.output:
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(res, indent=2), encoding="utf-8")
        console.print_json(json.dumps(res))
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
