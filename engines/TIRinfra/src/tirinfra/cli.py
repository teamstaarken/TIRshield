"""TIRinfra Command-Line Interface — Staarken InfoSec."""

from __future__ import annotations

from pathlib import Path

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from tirinfra import __organization__, __version__
from tirinfra.analysis.drift import compare_snapshots, detect_shadow_infrastructure
from tirinfra.analysis.remediation import RemediationManager
from tirinfra.analysis.segmentation import analyze_segmentation
from tirinfra.api.app import create_app, provision_api_key
from tirinfra.classification.classifier import classify_asset
from tirinfra.configs.parsers import audit_config_file
from tirinfra.core.audit import AuditLogger
from tirinfra.core.config import RuntimePaths, get_runtime_paths
from tirinfra.core.db import Database
from tirinfra.core.enums import (
    EXIT_ERROR,
    EXIT_POLICY_THRESHOLD,
    EXIT_SAFETY_BLOCK,
    EXIT_SCOPE_ERROR,
    DeviceCategory,
    ExecutionProfile,
    FindingStatus,
    UserRole,
)
from tirinfra.core.models import EngagementRecord, utc_iso
from tirinfra.core.scope import load_scope_file, validate_scope
from tirinfra.core.security import validate_identifier
from tirinfra.core.vault import CredentialVault
from tirinfra.demo import DEMO_ENGAGEMENT_ID, build_demo_bundle, write_sample_inputs
from tirinfra.discovery.active_safe import expand_target_ips, probe_host_safely
from tirinfra.discovery.passive import merge_and_deduplicate_assets, read_local_arp_cache
from tirinfra.engine.orchestrator import run_assessment
from tirinfra.importers.inventory import export_assets, import_inventory
from tirinfra.importers.network_tables import import_arp_table, import_flows
from tirinfra.importers.nmap_xml import import_nmap_xml
from tirinfra.importers.segmentation_policy import load_segmentation_policy
from tirinfra.integrations.exporters import export_siem_cef, export_ticketing_bundle
from tirinfra.intel.store import IntelStore
from tirinfra.plugins.loader import PluginCatalog
from tirinfra.reporting.generator import SUPPORTED_FORMATS, generate_reports

console = Console()
app = typer.Typer(
    name="tirinfra",
    help="TIRinfra — Offline-first Infrastructure Security Assessment Platform (Staarken InfoSec).",
    no_args_is_help=True,
)

engagement_app = typer.Typer(help="Create and manage engagements.")
scope_app = typer.Typer(help="Validate Rules of Engagement scope files.")
assets_app = typer.Typer(help="List, import, classify, and export assets.")
findings_app = typer.Typer(help="Inspect and manage findings.")
update_app = typer.Typer(help="Manage signed offline intelligence packs.")
database_app = typer.Typer(help="Backup, verify, and restore TIRinfra SQLite DB.")
demo_app = typer.Typer(help="Seed synthetic offline demo engagements & sample files.")
export_app = typer.Typer(help="Export SIEM/CEF and ticketing bundles.")
config_app = typer.Typer(help="Offline device configuration export auditing.")
audit_app = typer.Typer(help="Verify tamper-evident hash-chained audit logs.")
apikey_app = typer.Typer(help="Provision RBAC API keys for REST API.")

app.add_typer(engagement_app, name="engagement")
app.add_typer(scope_app, name="scope")
app.add_typer(assets_app, name="assets")
app.add_typer(findings_app, name="findings")
app.add_typer(update_app, name="update")
app.add_typer(database_app, name="database")
app.add_typer(demo_app, name="demo")
app.add_typer(export_app, name="export")
app.add_typer(config_app, name="config")
app.add_typer(audit_app, name="audit")
app.add_typer(apikey_app, name="api-key")


def _ctx(home: Path | None = None) -> tuple[RuntimePaths, Database]:
    paths = get_runtime_paths(home)
    return paths, Database(paths.db_path)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"TIRinfra v{__version__} ({__organization__})")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """TIRinfra — Enterprise Infrastructure Security Assessment & Posture Tool."""


@app.command()
def doctor(home: Path | None = typer.Option(None, "--home", help="Override TIRINFRA_HOME directory.")) -> None:
    """Run offline health, integrity, plugin, baseline, and intelligence diagnostics."""
    paths, db = _ctx(home)
    intel = IntelStore(paths, db).status()
    catalog = PluginCatalog()
    ok_audit, ev_count, audit_msg = AuditLogger(db).verify_chain()

    tbl = Table(title=f"TIRinfra v{__version__} Diagnostics — {__organization__}")
    tbl.add_column("Check", style="cyan")
    tbl.add_column("Status", style="green")
    tbl.add_column("Detail")
    tbl.add_row("Runtime Home", "OK", str(paths.home))
    tbl.add_row("SQLite DB Integrity", "OK" if db.integrity_check() == "ok" else "FAIL", db.integrity_check())
    tbl.add_row("Audit Hash Chain", "OK" if ok_audit else "FAIL", f"{ev_count} events — {audit_msg}")
    tbl.add_row("Device Profile Plugins", "OK", f"{len(catalog.list_profiles())} profiles loaded")
    tbl.add_row(
        "Offline Intel Pack",
        "OK",
        f"{intel['active_package_id']} v{intel['active_version']} ({intel['cve_entries']} CVEs, {intel['eol_entries']} EOL)",
    )
    tbl.add_row("Offline Ready", "OK", "Zero internet dependency required")
    console.print(tbl)


@engagement_app.command("create")
def engagement_create(
    engagement_id: str = typer.Option(..., "--id", help="Unique ID (e.g. ENG-001)."),
    client: str = typer.Option(..., "--client", help="Client organization name."),
    name: str = typer.Option(..., "--name", help="Assessment name."),
    auth_ref: str = typer.Option("", "--auth-ref", help="Signed RoE / authorization ticket ID."),
    authorized_by: str = typer.Option("", "--authorized-by", help="Approving signatory."),
    profile: ExecutionProfile = typer.Option(ExecutionProfile.PASSIVE, "--profile"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Create a new engagement workspace and database record."""
    try:
        validate_identifier(engagement_id, "engagement_id")
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_SCOPE_ERROR) from exc
    paths, db = _ctx(home)
    eng = EngagementRecord(
        engagement_id=engagement_id,
        client_name=client,
        assessment_name=name,
        authorization_ref=auth_ref,
        authorized_by=authorized_by,
        profile=profile,
    )
    db.upsert_engagement(eng)
    eng_dir = paths.engagement_dir(engagement_id)
    AuditLogger(db).record("engagement.create", engagement_id=engagement_id, details={"client": client})
    console.print(f"[green]Created engagement[/green] {engagement_id} -> {eng_dir}")


@engagement_app.command("list")
def engagement_list(home: Path | None = typer.Option(None, "--home")) -> None:
    """List stored engagements."""
    _, db = _ctx(home)
    tbl = Table(title="Engagements")
    tbl.add_column("ID")
    tbl.add_column("Client")
    tbl.add_column("Assessment")
    tbl.add_column("Profile")
    for e in db.list_engagements():
        tbl.add_row(e.engagement_id, e.client_name, e.assessment_name, e.profile.value)
    console.print(tbl)


@scope_app.command("validate")
def scope_validate(
    file: Path = typer.Option(..., "--file", "-f", exists=True, help="Path to scope.yaml."),
    profile: ExecutionProfile | None = typer.Option(None, "--profile", help="Override profile to check."),
) -> None:
    """Validate RoE scope.yaml CIDRs, IPv6, exclusions, authorization window, and digest."""
    try:
        scope = load_scope_file(file)
    except Exception as exc:
        console.print(f"[red]Failed to parse scope file:[/red] {exc}")
        raise typer.Exit(EXIT_SCOPE_ERROR) from exc
    result = validate_scope(scope, requested_profile=profile)
    if result.warnings:
        for w in result.warnings:
            console.print(f"[yellow]WARNING:[/yellow] {w}")
    if not result.valid:
        for e in result.errors:
            console.print(f"[red]ERROR:[/red] {e}")
        raise typer.Exit(EXIT_SCOPE_ERROR)
    console.print(
        Panel(
            f"[green]VALID[/green] — Engagement: [bold]{scope.engagement_id}[/bold] | "
            f"Profile: {profile.value if profile else scope.profile.value}\n"
            f"Allowed networks: {len(result.allowed_networks)} | Exclusions: {len(result.excluded_networks)}\n"
            f"SHA-256 Digest: {result.digest}",
            title="Scope Validation Passed",
        )
    )


@app.command()
def discovery(
    scope_file: Path = typer.Option(..., "--scope", exists=True, help="Validated scope.yaml file."),
    inventory: Path | None = typer.Option(None, "--inventory", help="CSV/XLSX/JSON inventory to fuse."),
    nmap_xml: Path | None = typer.Option(None, "--nmap", help="XXE-safe Nmap -oX XML import."),
    arp_file: Path | None = typer.Option(None, "--arp", help="ARP/MAC/DHCP table CSV or JSON."),
    local_arp: bool = typer.Option(False, "--local-arp", help="Read local OS ARP cache (passive)."),
    active: bool = typer.Option(False, "--active", help="Enable bounded safe active TCP discovery (requires approved non-passive scope)."),
    max_hosts: int = typer.Option(64, "--max-hosts", help="Safety cap for active discovery."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Discover, fuse, deduplicate, and classify infrastructure assets (passive-first)."""
    paths, db = _ctx(home)
    scope = load_scope_file(scope_file)
    eff_profile = ExecutionProfile.DISCOVERY if (active and scope.profile == ExecutionProfile.PASSIVE) else scope.profile
    result = validate_scope(scope, requested_profile=eff_profile)
    if not result.valid:
        for e in result.errors:
            console.print(f"[red]Scope Error:[/red] {e}")
        raise typer.Exit(EXIT_SCOPE_ERROR)

    if active and eff_profile == ExecutionProfile.PASSIVE:
        console.print("[red]Blocked:[/red] Active discovery requires non-passive authorized profile.")
        raise typer.Exit(EXIT_SAFETY_BLOCK)

    eng = EngagementRecord(
        engagement_id=scope.engagement_id,
        client_name=scope.client_name,
        assessment_name=scope.assessment_name,
        authorization_ref=scope.authorization.ticket_id,
        authorized_by=scope.authorization.approved_by,
        profile=eff_profile,
        scope_digest=result.digest,
    )
    db.upsert_engagement(eng)
    paths.engagement_dir(scope.engagement_id)

    sources = []
    if inventory and inventory.exists():
        sources.extend(import_inventory(inventory, scope.engagement_id))
    if nmap_xml and nmap_xml.exists():
        sources.extend(import_nmap_xml(nmap_xml, scope.engagement_id))

    arp_entries = []
    if arp_file and arp_file.exists():
        arp_entries.extend(import_arp_table(arp_file))
    if local_arp:
        arp_entries.extend(read_local_arp_cache())

    if active:
        targets = expand_target_ips(result, max_hosts=max_hosts)
        console.print(f"Running bounded safe discovery on {len(targets)} authorized host(s)...")
        for ip in targets:
            found, _ = probe_host_safely(scope.engagement_id, ip, result, eff_profile)
            if found:
                sources.append(found)

    merged = merge_and_deduplicate_assets(
        scope.engagement_id, sources, arp_entries=arp_entries, scope_result=result
    )
    for asset in merged:
        db.upsert_asset(asset)
    AuditLogger(db).record(
        "discovery.complete",
        engagement_id=scope.engagement_id,
        details={"count": len(merged), "active": active},
    )
    console.print(f"[green]Discovery complete:[/green] {len(merged)} unique asset(s) saved for {scope.engagement_id}.")


@assets_app.command("list")
def assets_list(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    device_type: str | None = typer.Option(None, "--device-type"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """List assets in an engagement inventory."""
    _, db = _ctx(home)
    assets = db.list_assets(engagement, device_category=device_type)
    tbl = Table(title=f"Assets — {engagement} ({len(assets)})")
    tbl.add_column("IP")
    tbl.add_column("Hostname")
    tbl.add_column("Category (Conf.)")
    tbl.add_column("Vendor / Model")
    tbl.add_column("VLAN / Zone")
    tbl.add_column("Risk")
    for a in assets:
        ot_tag = " [OT]" if a.ot_protected else ""
        tbl.add_row(
            a.ip + ot_tag,
            a.hostname or "—",
            f"{a.device_category.value} ({int(a.classification_confidence * 100)}%)",
            f"{a.vendor} {a.model}".strip() or "—",
            f"{a.vlan or '—'} / {a.zone.value}",
            f"{a.risk_score} ({a.risk_rating.value})",
        )
    console.print(tbl)


@assets_app.command("import")
def assets_import(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    file: Path = typer.Option(..., "--file", "-f", exists=True),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Import CSV, XLSX, JSON, or Nmap XML assets into an engagement."""
    _, db = _ctx(home)
    if file.suffix.lower() == ".xml":
        imported = import_nmap_xml(file, engagement)
    else:
        imported = import_inventory(file, engagement)
    for asset in imported:
        db.upsert_asset(classify_asset(asset))
    console.print(f"[green]Imported and classified {len(imported)} asset(s)[/green] into {engagement}.")


@assets_app.command("export")
def assets_export(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    fmt: str = typer.Option("xlsx", "--format", help="xlsx, csv, or json"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Export asset inventory to XLSX, CSV, or JSON."""
    paths, db = _ctx(home)
    assets = db.list_assets(engagement)
    ext = "xlsx" if fmt.lower() == "excel" else fmt.lower()
    dest = output or (paths.engagement_dir(engagement) / "exports" / f"{engagement}_assets.{ext}")
    export_assets(assets, dest, fmt=fmt)
    console.print(f"[green]Exported {len(assets)} asset(s)[/green] -> {dest}")


@assets_app.command("classify")
def assets_classify(
    asset_id: str = typer.Option(..., "--asset-id"),
    category: DeviceCategory = typer.Option(..., "--category"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Manually override an asset's device category (M2 manual correction)."""
    _, db = _ctx(home)
    asset = db.get_asset(asset_id)
    if not asset:
        console.print(f"[red]Asset not found:[/red] {asset_id}")
        raise typer.Exit(EXIT_ERROR)
    updated = classify_asset(
        asset.model_copy(
            update={
                "device_category": category,
                "manual_category_override": True,
                "classification_confidence": 1.0,
            }
        )
    )
    db.upsert_asset(updated)
    console.print(f"[green]Updated[/green] {asset.ip} -> {category.value} (profile: {updated.profile_id})")


@config_app.command("audit")
def config_audit(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    asset_ip: str = typer.Option(..., "--asset"),
    file: Path = typer.Option(..., "--file", "-f", exists=True),
    fmt: str = typer.Option("auto", "--format", help="auto, cisco_ios, fortios, junos, json"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Audit an offline device configuration export (zero production packets)."""
    _, db = _ctx(home)
    matches = [a for a in db.list_assets(engagement) if a.ip == asset_ip or a.hostname == asset_ip]
    if not matches:
        console.print(f"[red]Asset not found in {engagement}:[/red] {asset_ip}")
        raise typer.Exit(EXIT_ERROR)
    findings = audit_config_file(matches[0], file, fmt=fmt)
    for f in findings:
        db.upsert_finding(f)
    console.print(f"[green]Config audit complete:[/green] {len(findings)} finding(s) recorded for {asset_ip}.")


@app.command("ad-audit")
def ad_audit(
    engagement: str = typer.Option(..., "--engagement", "-e", help="Engagement ID."),
    gpo: Path | None = typer.Option(None, "--gpo", help="Offline GPO export (.inf, .xml, or .json)."),
    netexec: Path | None = typer.Option(None, "--netexec", help="Offline NetExec/CrackMapExec log (.txt/.log)."),
    responder: Path | None = typer.Option(None, "--responder", help="Offline Responder log (.txt/.log)."),
    bloodhound: Path | None = typer.Option(None, "--bloodhound", help="Offline BloodHound JSON export."),
    ldap_host: str | None = typer.Option(None, "--ldap-host", help="Optional LDAP host for opt-in read-only anonymous bind check."),
    ldap_port: int = typer.Option(389, "--ldap-port"),
    ldap_opt_in: bool = typer.Option(False, "--ldap-opt-in", help="Explicitly opt in to read-only LDAP anonymous bind check."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Optional JSON output report path."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Offline Active Directory & GPO posture audit (TIRad) with opt-in read-only LDAP check."""
    import json

    from tirinfra.ad import (
        audit_ad_posture,
        check_ldap_anonymous_bind,
        parse_bloodhound_json,
        parse_gpo_file,
        parse_netexec_log,
        parse_responder_log,
    )

    try:
        validate_identifier(engagement, "engagement_id")
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(EXIT_SCOPE_ERROR) from exc

    if not any((gpo, netexec, responder, bloodhound, ldap_host)):
        console.print("[red]Error:[/red] Provide at least one of --gpo, --netexec, --responder, --bloodhound, or --ldap-host.")
        raise typer.Exit(EXIT_ERROR)

    paths, db = _ctx(home)
    if not db.get_engagement(engagement):
        db.upsert_engagement(
            EngagementRecord(
                engagement_id=engagement,
                client_name="Authorized Client",
                assessment_name=f"AD/GPO Audit {engagement}",
                profile=ExecutionProfile.PASSIVE,
            )
        )
        paths.engagement_dir(engagement)

    sources: dict[str, str] = {}
    gpo_policy = None
    netexec_data = None
    responder_data = None
    bloodhound_data = None
    ldap_data = None

    try:
        if gpo:
            if not gpo.is_file():
                raise FileNotFoundError(f"GPO file not found: {gpo}")
            gpo_policy = parse_gpo_file(gpo)
            sources["gpo"] = gpo.name
        if netexec:
            if not netexec.is_file():
                raise FileNotFoundError(f"NetExec log not found: {netexec}")
            netexec_data = parse_netexec_log(netexec)
            sources["netexec"] = netexec.name
        if responder:
            if not responder.is_file():
                raise FileNotFoundError(f"Responder log not found: {responder}")
            responder_data = parse_responder_log(responder)
            sources["responder"] = responder.name
        if bloodhound:
            if not bloodhound.is_file():
                raise FileNotFoundError(f"BloodHound JSON not found: {bloodhound}")
            bloodhound_data = parse_bloodhound_json(bloodhound)
            sources["bloodhound"] = bloodhound.name
        if ldap_host:
            ldap_data = check_ldap_anonymous_bind(ldap_host, ldap_port, opt_in=ldap_opt_in)
            sources["ldap"] = f"{ldap_host}:{ldap_port} ({ldap_data.get('status')})"
    except Exception as exc:
        console.print(f"[red]AD audit input error:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc

    findings = audit_ad_posture(
        engagement,
        gpo_policy=gpo_policy,
        netexec_data=netexec_data,
        responder_data=responder_data,
        bloodhound_data=bloodhound_data,
        ldap_data=ldap_data,
    )
    for finding in findings:
        db.upsert_finding(finding)
    AuditLogger(db).record(
        "ad.audit",
        engagement_id=engagement,
        details={"count": len(findings), "sources": sources, "ldap_opt_in": ldap_opt_in},
    )
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "tool": "tirinfra",
            "mode": "ad_audit",
            "engagement_id": engagement,
            "count": len(findings),
            "sources": sources,
            "ldap_check": ldap_data,
            "findings": [f.model_dump(mode="json") for f in findings],
        }
        output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    console.print(f"[green]AD/GPO audit complete:[/green] {len(findings)} finding(s) recorded for {engagement}.")


@app.command()
def assess(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    profile: ExecutionProfile = typer.Option(ExecutionProfile.PASSIVE, "--profile"),
    scope_file: Path | None = typer.Option(None, "--scope", help="Optional scope.yaml for active/approval gates."),
    device_type: str | None = typer.Option(None, "--device-type", help="Filter e.g. printer, ip_camera, biometric."),
    flows_file: Path | None = typer.Option(None, "--flows", help="Observed flow/firewall CSV/JSON for M11."),
    policy_file: Path | None = typer.Option(None, "--policy", help="Custom segmentation policy YAML."),
    run_id: str | None = typer.Option(None, "--run-id", help="Explicit run ID for resumable runs."),
    resume: bool = typer.Option(False, "--resume", help="Resume a previous checkpointed run."),
    fail_on_critical: bool = typer.Option(False, "--fail-on-critical", help="Exit 4 if critical findings exist (CI gate)."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Run the intelligent, safe-by-default infrastructure assessment workflow."""
    paths, db = _ctx(home)
    scope_result = None
    if scope_file and scope_file.exists():
        scope = load_scope_file(scope_file)
        scope_result = validate_scope(scope, requested_profile=profile)
        if not scope_result.valid:
            for e in scope_result.errors:
                console.print(f"[red]Scope Error:[/red] {e}")
            raise typer.Exit(EXIT_SCOPE_ERROR)

    flows = import_flows(flows_file) if flows_file and flows_file.exists() else None
    policy = load_segmentation_policy(policy_file) if policy_file else None
    vault = CredentialVault()
    if scope_result and scope_result.scope and scope_result.scope.credential_env_refs:
        vault.resolve_from_env(scope_result.scope.credential_env_refs)

    summary = run_assessment(
        db,
        paths,
        engagement,
        profile=profile,
        scope_result=scope_result,
        device_type_filter=device_type,
        flows=flows,
        policy_rules=policy,
        vault=vault,
        run_id=run_id,
        resume=resume,
    )
    seg_cnt = len(summary.segmentation.violations) if summary.segmentation else 0
    console.print(
        Panel(
            f"Run ID: [bold]{summary.run_id}[/bold] | Profile: {summary.profile.value}\n"
            f"Assets assessed: {summary.assets_assessed}/{summary.assets_total} (skipped: {summary.assets_skipped})\n"
            f"Findings: {summary.findings_total} — "
            f"Critical: [red]{summary.by_severity.get('critical', 0)}[/red], "
            f"High: [dark_orange]{summary.by_severity.get('high', 0)}[/dark_orange], "
            f"Medium: {summary.by_severity.get('medium', 0)}, "
            f"Low: {summary.by_severity.get('low', 0)}\n"
            f"Regressed: {summary.regressed_findings} | Seg. Violations: {seg_cnt} | "
            f"Attack Paths: {len(summary.attack_paths)} | Skipped checks: {len(summary.skipped_checks)}\n"
            f"Snapshot: {summary.snapshot_id}",
            title=f"Assessment {'ABORTED' if summary.aborted else 'Complete'} — {engagement}",
        )
    )
    if fail_on_critical and summary.by_severity.get("critical", 0) > 0:
        raise typer.Exit(EXIT_POLICY_THRESHOLD)


@findings_app.command("list")
def findings_list(
    engagement: str | None = typer.Option(None, "--engagement", "-e"),
    severity: str | None = typer.Option(None, "--severity", "-s"),
    status: str | None = typer.Option(None, "--status"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """List findings filtered by engagement, severity, or status."""
    _, db = _ctx(home)
    if not engagement:
        engs = db.list_engagements()
        if not engs:
            console.print("[yellow]No engagements found.[/yellow]")
            return
        engagement = engs[0].engagement_id
    items = db.list_findings(engagement, severity=severity, status=status)
    tbl = Table(title=f"Findings — {engagement} ({len(items)})")
    tbl.add_column("ID")
    tbl.add_column("Sev")
    tbl.add_column("Risk")
    tbl.add_column("Title")
    tbl.add_column("Asset")
    tbl.add_column("Confidence")
    tbl.add_column("Status")
    for f in items:
        tbl.add_row(
            f.finding_id,
            f.severity.value.upper(),
            str(f.risk_score),
            f.title[:60],
            f"{f.ip}:{f.port}" if f.port else f.ip,
            f.confidence_tier.value,
            f.status.value,
        )
    console.print(tbl)


@app.command("retest")
def retest_cmd(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    finding_id: str | None = typer.Option(None, "--finding-id"),
    new_status: FindingStatus | None = typer.Option(None, "--status"),
    actor: str = typer.Option("analyst", "--actor"),
    comment: str = typer.Option("", "--comment"),
    expires_at: str | None = typer.Option(None, "--expires-at", help="Required ISO date for Risk Accepted."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Update a finding's remediation/retest status or execute a passive retest pass."""
    paths, db = _ctx(home)
    rem = RemediationManager(db)
    if finding_id and new_status:
        try:
            updated = rem.transition(
                finding_id,
                new_status,
                actor=actor,
                comment=comment,
                exception_expires_at=expires_at,
            )
        except Exception as exc:
            console.print(f"[red]Retest transition failed:[/red] {exc}")
            raise typer.Exit(EXIT_ERROR) from exc
        console.print(f"[green]Updated[/green] {finding_id} -> {updated.status.value}")
        return

    reopened = rem.expire_exceptions(engagement)
    summary = run_assessment(db, paths, engagement, profile=ExecutionProfile.PASSIVE, snapshot_label="retest")
    console.print(
        f"[green]Retest pass complete:[/green] run={summary.run_id}, "
        f"regressed={summary.regressed_findings}, expired_exceptions_reopened={len(reopened)}, "
        f"snapshot={summary.snapshot_id}"
    )


@app.command("report")
def report_alias() -> None:
    """Use `tirinfra report generate`."""
    console.print("Usage: tirinfra report generate --engagement ENG-001 --format pdf|html|xlsx|csv|json|all")


report_app = typer.Typer(help="Generate PDF, HTML, XLSX, CSV, and JSON reports.")
app.add_typer(report_app, name="report")


@report_app.command("generate")
def report_generate(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    fmt: str = typer.Option("pdf", "--format", "-f", help="pdf, html, xlsx, csv, json, or all"),
    output_dir: Path | None = typer.Option(None, "--output-dir", "-o"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Generate assessment reports and SHA-256 evidence_manifest.json."""
    paths, db = _ctx(home)
    formats = list(SUPPORTED_FORMATS) if fmt.lower() == "all" else [f.strip() for f in fmt.split(",")]
    try:
        outputs = generate_reports(db, paths, engagement, formats, output_dir=output_dir)
    except Exception as exc:
        console.print(f"[red]Report generation failed:[/red] {exc}")
        raise typer.Exit(EXIT_ERROR) from exc
    for kind, path in outputs.items():
        console.print(f"[green]{kind.upper()}:[/green] {path}")


@export_app.command("siem")
def export_siem(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Export findings in ArcSight/SIEM Common Event Format (CEF)."""
    paths, db = _ctx(home)
    dest = output or (paths.engagement_dir(engagement) / "exports" / f"{engagement}.cef")
    export_siem_cef(db.list_findings(engagement), dest)
    console.print(f"[green]Exported CEF:[/green] {dest}")


@export_app.command("ticketing")
def export_tickets(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    output: Path | None = typer.Option(None, "--output", "-o"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Export normalized JSON ticketing payload (Jira / ServiceNow / DefectDojo)."""
    paths, db = _ctx(home)
    dest = output or (paths.engagement_dir(engagement) / "exports" / f"{engagement}_tickets.json")
    export_ticketing_bundle(db.list_findings(engagement), dest)
    console.print(f"[green]Exported ticketing bundle:[/green] {dest}")


@app.command("drift")
def drift_compare(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Compare the two latest snapshots and show drift / shadow infrastructure alerts."""
    _, db = _ctx(home)
    snaps = db.list_snapshots(engagement)
    shadows = detect_shadow_infrastructure(db.list_assets(engagement))
    if len(snaps) >= 2:
        prev = db.get_snapshot(snaps[1]["snapshot_id"])
        curr = db.get_snapshot(snaps[0]["snapshot_id"])
        if prev and curr:
            rep = compare_snapshots(prev, curr)
            console.print(Panel(str(rep.to_dict()), title="Snapshot Drift Comparison"))
    else:
        console.print("[yellow]Need at least 2 snapshots for diff; showing shadow infrastructure only.[/yellow]")
    console.print(f"Shadow infrastructure alerts: {len(shadows)}")


@app.command("segmentation")
def seg_summary(
    engagement: str = typer.Option(..., "--engagement", "-e"),
    policy_file: Path | None = typer.Option(None, "--policy"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Display VLAN segmentation analysis and recommended ACL rules."""
    _, db = _ctx(home)
    seg = analyze_segmentation(
        db.list_assets(engagement),
        db.list_flows(engagement),
        load_segmentation_policy(policy_file),
    )
    console.print(f"Violations: {len(seg.violations)} | Critical placements: {len(seg.critical_exposures)}")
    for acl in seg.recommended_acls:
        console.print(f"  [cyan]{acl}[/cyan]")


@update_app.command("status")
def update_status(home: Path | None = typer.Option(None, "--home")) -> None:
    """Show active offline intelligence pack version, counts, and signature mode."""
    paths, db = _ctx(home)
    st = IntelStore(paths, db).status()
    console.print(Panel("\n".join(f"{k}: {v}" for k, v in st.items() if k != "installed_packages"), title="Intelligence Status"))


@update_app.command("install")
def update_install(
    bundle: Path = typer.Option(..., "--bundle", exists=True),
    pubkey_hex: str = typer.Option(..., "--pubkey-hex", help="Trusted Ed25519 public key (hex)."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Verify Ed25519 signature & SHA-256 and install an offline intelligence bundle."""
    paths, db = _ctx(home)
    try:
        info = IntelStore(paths, db).install_signed_bundle(bundle, pubkey_hex)
    except Exception as exc:
        console.print(f"[red]Install rejected:[/red] {exc}")
        raise typer.Exit(EXIT_SAFETY_BLOCK) from exc
    AuditLogger(db).record("intel.install", details=info)
    console.print(f"[green]Installed[/green] {info['package_id']} v{info['version']} -> {info['path']}")


@update_app.command("rollback")
def update_rollback(
    package_id: str = typer.Option(..., "--package-id"),
    version: str = typer.Option(..., "--version"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Roll back active intelligence pack to a previously verified installed version."""
    paths, db = _ctx(home)
    ok = IntelStore(paths, db).rollback(package_id, version)
    if not ok:
        console.print(f"[red]Version not found:[/red] {package_id} v{version}")
        raise typer.Exit(EXIT_ERROR)
    console.print(f"[green]Rolled back[/green] {package_id} -> v{version}")


@database_app.command("backup")
def db_backup(
    output: Path | None = typer.Option(None, "--output", "-o"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Create a SHA-256 verified consistent SQLite backup."""
    paths, db = _ctx(home)
    stamp = utc_iso().replace(":", "-").split(".")[0]
    dest = output or (paths.backups_dir / f"tirinfra_{stamp}.db")
    info = db.backup(dest)
    console.print(f"[green]Backup created:[/green] {info['backup_path']} (SHA-256: {info['sha256']})")


@database_app.command("restore")
def db_restore(
    backup_file: Path = typer.Option(..., "--file", "-f", exists=True),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Verify SHA-256 sidecar and restore database backup."""
    _, db = _ctx(home)
    db.restore(backup_file)
    console.print(f"[green]Database restored and verified from[/green] {backup_file}")


@audit_app.command("verify")
def audit_verify(home: Path | None = typer.Option(None, "--home")) -> None:
    """Verify SHA-256 tamper-evident hash chain across all audit log events."""
    _, db = _ctx(home)
    ok, count, msg = AuditLogger(db).verify_chain()
    color = "green" if ok else "red"
    console.print(f"[{color}]{msg}[/{color}] ({count} events)")
    if not ok:
        raise typer.Exit(EXIT_SAFETY_BLOCK)


@apikey_app.command("create")
def apikey_create(
    role: UserRole = typer.Option(UserRole.ANALYST, "--role"),
    owner: str = typer.Option(..., "--owner"),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Provision a new RBAC API key (only its SHA-256 hash is stored)."""
    _, db = _ctx(home)
    res = provision_api_key(db, role, owner)
    AuditLogger(db).record("apikey.create", actor="cli", details={"key_id": res.key_id, "role": role.value, "owner": owner})
    console.print(
        Panel(
            f"Key ID: {res.key_id}\nRole: {res.role}\nOwner: {res.owner}\nAPI Key (shown once): [bold]{res.api_key}[/bold]",
            title="RBAC API Key Provisioned",
        )
    )


@demo_app.command("seed")
def demo_seed(
    write_inputs: Path | None = typer.Option(None, "--write-inputs", help="Also export demo scope/inventory/flows/config."),
    generate_all_reports: bool = typer.Option(False, "--reports", help="Generate HTML/PDF/XLSX/CSV/JSON reports."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Seed synthetic RFC 1918 demo engagement (ENG-DEMO-001) and run passive assessment."""
    paths, db = _ctx(home)
    eng, assets, flows, _ = build_demo_bundle(DEMO_ENGAGEMENT_ID)
    db.upsert_engagement(eng)
    for a in assets:
        db.upsert_asset(classify_asset(a))
    summary = run_assessment(db, paths, DEMO_ENGAGEMENT_ID, profile=ExecutionProfile.PASSIVE, flows=flows, snapshot_label="demo-seed")
    if write_inputs:
        written = write_sample_inputs(write_inputs)
        console.print(f"Sample inputs written: { {k: str(v) for k, v in written.items()} }")
    if generate_all_reports:
        outs = generate_reports(db, paths, DEMO_ENGAGEMENT_ID, list(SUPPORTED_FORMATS))
        for k, v in outs.items():
            console.print(f"  [green]{k.upper()}:[/green] {v}")
    console.print(
        f"[green]Demo seeded:[/green] {DEMO_ENGAGEMENT_ID} — "
        f"{summary.assets_assessed} assets, {summary.findings_total} findings, "
        f"{len(summary.attack_paths)} attack paths."
    )


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host (default loopback for safety)."),
    port: int = typer.Option(8420, "--port"),
    require_auth: bool = typer.Option(False, "--require-auth", help="Require API key on read endpoints too."),
    home: Path | None = typer.Option(None, "--home"),
) -> None:
    """Start the air-gapped TIRinfra REST API & operational Web Dashboard."""
    api_app = create_app(str(home) if home else None, require_auth_for_reads=require_auth)
    console.print(f"TIRinfra Dashboard & API serving at http://{host}:{port} (Ctrl+C to stop)")
    uvicorn.run(api_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    app()
