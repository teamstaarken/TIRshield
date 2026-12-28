"""TIRwifi Command-Line Interface (Typer + Rich) implementing M01..M44 and enterprise governance."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from . import APP_NAME, PRODUCT_SUBTITLE, RELEASE_TYPE, __version__, get_version_metadata
from .controllers.api_clients import LiveControllerAPIClient, LiveNACAPIClient
from .controllers.base import WirelessControllerClient
from .core.ecosystem import TIREcosystemBridge
from .core.evidence import EvidenceManifestSigner
from .core.models import (
    ApprovedAPEntry,
    AssessmentAccessMode,
    EngagementRecord,
    OperatorRole,
    RBACOperator,
    RetestStatus,
    ReviewerDecision,
    Severity,
)
from .core.rbac import (
    RBACPermissionError,
    authorize_operator_action,
    hash_operator_secret,
)
from .core.safety import (
    AuthorizationError,
    EmergencyStopError,
    ProhibitedTestError,
    ScopeViolationError,
    TestingWindowError,
)
from .core.secrets import EncryptedSecretVault
from .core.storage import TIRwifiStorage
from .core.updates import ReleaseUpdateVerifier
from .engine import (
    AssessmentOrchestrator,
    NetworkAutoDiscoveryEngine,
    ScheduledMonitorRunner,
    SecureNetworkProfileManager,
)
from .hardware.capabilities import CapabilityDetector
from .hardware.wifi_adapter import WiFiCollector
from .intel.cve_manager import CVEIntelManager
from .lab.simulator import provision_controlled_lab, run_controlled_lab_suite
from .modules.m01_discovery import WirelessDiscoveryModule
from .modules.m02_rogue_ap import RogueAPDetectionModule
from .modules.m03_wpa_security import WPASecurityModule
from .modules.m04_enterprise_eap import EnterpriseEAPModule
from .modules.m05_evil_twin import EvilTwinAssessmentModule
from .modules.m06_vlan_isolation import VLANIsolationModule
from .modules.m07_bluetooth_ble import BluetoothSecurityModule
from .modules.m08_infrastructure_cfg import InfrastructureConfigModule
from .modules.m09_vulnerability import WirelessVulnerabilityModule
from .modules.m10_client_security import ClientSecurityModule
from .modules.m12_mapping import WirelessMappingModule
from .modules.m15_engagement import EngagementManager
from .modules.m16_protocol_security import AdvancedProtocolModule
from .modules.m17_rf_spectrum import RFSpectrumModule
from .modules.m18_nac_assessment import NACAssessmentModule
from .modules.m19_network_services import NetworkServicesModule
from .modules.m20_iot_security import WirelessIoTSecurityModule
from .modules.m21_roaming_client import RoamingClientModule
from .modules.m22_benchmarking import InfrastructureBenchmarkModule
from .modules.m23_advanced_bluetooth import AdvancedBluetoothModule
from .modules.m24_threat_correlation import ThreatCorrelationModule
from .modules.m25_multisite_monitoring import MultiSiteMonitoringModule
from .modules.m26_attack_surface import WirelessAttackSurfaceModule
from .modules.m27_radius_auth import RADIUSAuthInfrastructureModule
from .modules.m28_resilience import WirelessResilienceModule
from .modules.m29_config_drift import ConfigurationDriftModule
from .modules.m30_credential_exposure import CredentialSecretExposureModule
from .modules.m31_segmentation import AdvancedSegmentationModule
from .modules.m32_asset_fingerprinting import AssetFingerprintingModule
from .modules.m33_compliance_benchmark import ComplianceBenchmarkModule
from .modules.m34_coverage import AssessmentCoverageModule
from .modules.m35_quality_verification import FindingQualityVerificationModule
from .modules.m36_network_autodiscovery import IntelligentAutoDiscoveryModule
from .modules.m37_credential_management import AutomatedCredentialManagementModule
from .modules.m38_controller_integration import WirelessControllerIntegrationModule
from .modules.m39_client_assessment import AutomatedClientAssessmentModule
from .modules.m40_radius_nac_assessment import AdvancedRADIUSNACModule
from .modules.m41_segmentation_reachability import SegmentationReachabilityModule
from .modules.m42_config_drift import WirelessConfigDriftModule
from .modules.m43_continuous_monitoring import ContinuousMonitoringAlertModule
from .modules.m44_evidence_qa import AutomatedEvidenceQAModule
from .plugins.registry import PluginManager
from .reporting.generator import ReportGenerator
from .reporting.sbom import generate_cyclonedx_sbom
from .web.server import serve_dashboard

app = typer.Typer(
    name="tirwifi",
    help=f"{APP_NAME} v{__version__} ({RELEASE_TYPE}) — {PRODUCT_SUBTITLE}",
    no_args_is_help=True,
)
engagement_app = typer.Typer(help="M15: Manage engagements, written authorization, approved APs, and audit trails.")
wifi_app = typer.Typer(help="M01-M05, M08, M10, M16-M18, M21-M22, M26-M30, M32-M33: Wi-Fi, RADIUS, Resilience, Drift, Secrets & Benchmarks.")
bluetooth_app = typer.Typer(help="M07, M23: Bluetooth & BLE discovery and contextual security assessment.")
network_app = typer.Typer(help="M06, M19, M20, M31: VLAN/multi-zone segmentation, wireless network services, and wireless IoT.")
vulnerability_app = typer.Typer(help="M09: Wireless firmware and protocol CVE vulnerability assessment.")
intel_app = typer.Typer(help="M24: Offline/online CVE/KEV intelligence, signed bundles & threat correlation.")
monitor_app = typer.Typer(help="M11: Wireless anomaly monitoring, baseline drift, and scheduled sweeps.")
map_app = typer.Typer(help="M12: Wireless network topology, channel distribution, and visualization.")
validate_app = typer.Typer(help="M13, M34, M35: Engagement-gated validation, coverage audit & finding quality QA.")
report_app = typer.Typer(help="M14: Generate PDF/HTML/JSON/CSV reports, dashboard, and historical diff.")
finding_app = typer.Typer(help="Track remediation, retesting, and reviewer false-positive/override decisions.")
integrate_app = typer.Typer(help="Staarken / TIR Ecosystem JSON & SARIF import/export.")
lab_app = typer.Typer(help="Reproducible controlled wireless laboratory provisioning and validation.")
manifest_app = typer.Typer(help="Sign and verify Ed25519 evidence & finding manifests.")
db_app = typer.Typer(help="Database integrity verification, backup/restore, and retention sanitization.")
sensor_app = typer.Typer(help="M25: Multi-site distributed wireless assessment sensors and push/offline sync.")
sbom_app = typer.Typer(help="Generate CycloneDX Software Bill of Materials (SBOM).")
operator_app = typer.Typer(help="Manage RBAC operator accounts and verify hashed credentials.")
plugin_app = typer.Typer(help="Discover and execute extensible TIRwifi plugins.")
update_app = typer.Typer(help="Verify Ed25519 signed software updates and check release feeds.")
dashboard_app = typer.Typer(help="Launch interactive local central dashboard & M25 sensor sync server.")
profile_app = typer.Typer(help="Secure Network Profile Manager (reusable network configs & vault credential refs).")

for sub_app, name in [
    (engagement_app, "engagement"),
    (wifi_app, "wifi"),
    (bluetooth_app, "bluetooth"),
    (network_app, "network"),
    (vulnerability_app, "vulnerability"),
    (intel_app, "intel"),
    (monitor_app, "monitor"),
    (map_app, "map"),
    (validate_app, "validate"),
    (report_app, "report"),
    (finding_app, "finding"),
    (integrate_app, "integrate"),
    (lab_app, "lab"),
    (manifest_app, "manifest"),
    (db_app, "db"),
    (sensor_app, "sensor"),
    (sbom_app, "sbom"),
    (operator_app, "operator"),
    (plugin_app, "plugin"),
    (update_app, "update"),
    (dashboard_app, "dashboard"),
    (profile_app, "profile"),
]:
    app.add_typer(sub_app, name=name)

console = Console()


def _split_csv(val: str | None) -> list[str]:
    if not val:
        return []
    return [p.strip() for p in val.split(",") if p.strip()]


def _load_controller_arg(
    controller_file: Path | None = None,
    controller_api_url: str | None = None,
    controller_vendor: str = "cisco",
    controller_token: str = "",
) -> dict[str, Any] | None:
    if controller_file is not None:
        return WirelessControllerClient.load_controller_snapshot(controller_file, vendor_hint=controller_vendor)
    if controller_api_url:
        tok = controller_token
        if not tok:
            secret_pair = EncryptedSecretVault().get_secret("controllers", f"{controller_vendor}_api_token")
            tok = secret_pair[1] if secret_pair else ""
        return LiveControllerAPIClient(vendor=controller_vendor, base_url=controller_api_url, api_token=tok).fetch_snapshot()
    return None


def _get_or_adhoc_engagement(storage: TIRwifiStorage, engagement_id: str | None) -> EngagementRecord:
    if engagement_id:
        eng = storage.get_engagement(engagement_id)
        if eng is None:
            console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
            raise typer.Exit(code=2)
        return eng
    adhoc = storage.get_engagement("ENG-ADHOC")
    if adhoc is None:
        adhoc = EngagementManager(storage).create_engagement(
            engagement_id="ENG-ADHOC",
            client_name="Ad-Hoc Local Assessment",
            authorization_confirmed=True,
            authorized_ssids=["*"],
        )
    return adhoc


def _resolve_engagement_for_report(storage: TIRwifiStorage, engagement_id: str | None) -> EngagementRecord:
    if engagement_id:
        eng = storage.get_engagement(engagement_id)
        if eng is None:
            console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
            raise typer.Exit(code=2)
        return eng
    all_engs = storage.list_engagements()
    if not all_engs:
        console.print("[red]No engagements found in database. Create one with 'tirwifi engagement create'.[/red]")
        raise typer.Exit(code=2)
    return all_engs[0]


def _format_version_banner() -> str:
    meta = get_version_metadata()
    return (
        f"{APP_NAME} v{meta['app_version']} ({RELEASE_TYPE}) — {PRODUCT_SUBTITLE}\n"
        f"Engine: v{meta['engine_version']} | Schema: v{meta['db_schema_version']} | "
        f"Template: v{meta['report_template_version']} | Build: {meta['build_id']}"
    )


def _version_callback(value: bool) -> None:
    if value:
        console.print(_format_version_banner())
        raise typer.Exit()


@app.callback()
def _main(
    version: Annotated[bool, typer.Option("--version", "-V", callback=_version_callback, is_eager=True)] = False,
) -> None:
    _ = version


@app.command("version")
def cmd_version() -> None:
    """Display synchronized TIRwifi application, engine, schema, template & build metadata."""
    console.print(_format_version_banner())


@app.command("doctor")
def cmd_doctor() -> None:
    """Diagnose OS, 5-state hardware capability matrix, SQLite integrity, vault backend, CVE database & TIR bridge."""
    caps = CapabilityDetector().detect_all()
    storage = TIRwifiStorage()
    integrity = storage.verify_integrity()
    intel = CVEIntelManager(storage)

    table = Table(title=f"{APP_NAME} v{__version__} — Environment & 5-State Capability Diagnostics (doctor)")
    table.add_column("Subsystem", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("Observed Capabilities & Limitations")

    table.add_row(f"Runtime ({caps['os']} {caps['machine']})", "SUPPORTED", f"Python {sys.version.split()[0]}")
    table.add_row(
        "SQLite Storage & Audit Chain",
        "SUPPORTED" if integrity["audit_chain_ok"] else "[red]TAMPERED[/red]",
        f"Schema v{integrity['schema_version']} ({len(storage.list_tables())} tables) | {integrity['audit_chain_message']}",
    )
    table.add_row("Secret Vault Protection", "SUPPORTED", EncryptedSecretVault.os_protection_backend())
    table.add_row(
        "Offline CVE Intelligence",
        "SUPPORTED",
        f"Bundle v{intel.bundle_version} ({len(intel.list_cves())} CVE/KEV/protocol records offline)",
    )
    table.add_row("Pure-Python PCAP/802.11 Parser", "SUPPORTED", "Radiotap, 802.11r/k/v/w/be/MLO, RSN/WPS, EAPOL offline")

    for feat, status in caps.get("global_feature_matrix", {}).items():
        table.add_row(f"Capability: {feat}", status.value, "Assessed hardware/driver capability state")

    for w in caps["wifi_adapters"]:
        bands = "/".join([b for b, ok in [("2.4G", w.supports_2_4ghz), ("5G", w.supports_5ghz), ("6G", w.supports_6ghz)] if ok]) or "Unknown"
        table.add_row(
            f"Wi-Fi: {w.adapter_name}",
            "SUPPORTED" if w.monitor_mode_supported else "PARTIAL",
            f"Bands={bands} | Monitor={w.monitor_mode_supported} | PMF={w.supports_80211w_pmf} | {'; '.join(w.limitations[:1])}",
        )
    if not caps["wifi_adapters"]:
        table.add_row("Wi-Fi Adapter", "REQUIRES_EXTERNAL_HARDWARE", "No live NIC enumerated; offline PCAP/JSON ready.")

    for b in caps["bluetooth_adapters"]:
        table.add_row(f"Bluetooth: {b.adapter_name}", "SUPPORTED", f"BLE={b.supports_ble} | GATT={b.supports_gatt_client}")

    pdf_note = "ReportLab ready"
    try:
        __import__("weasyprint")
        pdf_note = "WeasyPrint + ReportLab fallback ready"
    except Exception:
        pass
    table.add_row("PDF / HTML / SBOM Reporting", "SUPPORTED", pdf_note)

    try:
        __import__("tirdb")
        tir_status = "TIRdb detected (ecosystem interop active, zero hard dependency)"
    except ImportError:
        tir_status = "Standalone mode (JSON/SARIF TIR bundle interop active)"
    table.add_row("TIR Ecosystem Bridge", "SUPPORTED", tir_status)

    console.print(table)


# --- M15: Engagement Commands ---
@engagement_app.command("create")
def eng_create(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    client: Annotated[str, typer.Option("--client")] = "Client Organization",
    project: Annotated[str, typer.Option("--project")] = "Enterprise Wireless Security Assessment",
    assessor: Annotated[str, typer.Option("--assessor")] = "TIRwifi Assessment Team",
    role: Annotated[OperatorRole, typer.Option("--role")] = OperatorRole.LEAD_ASSESSOR,
    location: Annotated[str, typer.Option("--location")] = "Primary Campus",
    site_id: Annotated[str, typer.Option("--site-id")] = "SITE-PRIMARY",
    sensor_id: Annotated[str, typer.Option("--sensor-id")] = "",
    ssids: Annotated[str | None, typer.Option("--ssids", help="Comma-separated authorized SSIDs")] = None,
    corporate_ssids: Annotated[str | None, typer.Option("--corporate-ssids")] = None,
    guest_ssids: Annotated[str | None, typer.Option("--guest-ssids")] = None,
    cidrs: Annotated[str | None, typer.Option("--cidrs")] = None,
    corp_targets: Annotated[str | None, typer.Option("--corp-targets")] = None,
    auth_ref: Annotated[str, typer.Option("--auth-ref")] = "",
    auth_doc: Annotated[str, typer.Option("--auth-doc")] = "",
    window_start: Annotated[str, typer.Option("--window-start")] = "",
    window_end: Annotated[str, typer.Option("--window-end")] = "",
    evidence_dir: Annotated[str, typer.Option("--evidence-dir")] = "",
    region: Annotated[str, typer.Option("--region")] = "IN",
    retention_days: Annotated[int, typer.Option("--retention-days")] = 90,
    permitted_tests: Annotated[str | None, typer.Option("--permitted-tests", help="Comma-separated permitted tests (e.g. vlan_isolation)")] = None,
    confirm_authorized: Annotated[bool, typer.Option("--confirm-authorized")] = False,
) -> None:
    """Create a formal wireless assessment engagement."""
    try:
        mgr = EngagementManager()
        eng = mgr.create_engagement(
            engagement_id=engagement_id,
            client_name=client,
            project_name=project,
            assessor_name=assessor,
            operator_role=role,
            location=location,
            site_id=site_id,
            sensor_id=sensor_id,
            authorized_ssids=_split_csv(ssids),
            corporate_ssids=_split_csv(corporate_ssids),
            guest_ssids=_split_csv(guest_ssids),
            authorized_cidrs=_split_csv(cidrs),
            corporate_test_targets=_split_csv(corp_targets),
            client_authorization_ref=auth_ref,
            authorization_document_path=auth_doc,
            authorization_confirmed=confirm_authorized,
            testing_window_start=window_start,
            testing_window_end=window_end,
            evidence_directory=evidence_dir or str(Path("tirwifi_outputs") / engagement_id / "evidence"),
            regulatory_region=region,
            retention_days=retention_days,
            permitted_tests=_split_csv(permitted_tests) or None,
        )
    except RBACPermissionError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)
    console.print(f"[green]Created engagement {eng.engagement_id}[/green] (Authorized={eng.authorization_confirmed}, Status={eng.status})")
    if confirm_authorized and not (auth_ref or auth_doc):
        console.print("[yellow]Notice: CLI confirmation without '--auth-ref' or '--auth-doc' will not satisfy active validation checks.[/yellow]")


@engagement_app.command("authorize")
def eng_authorize(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    auth_ref: Annotated[str, typer.Option("--auth-ref")] = "",
    auth_doc: Annotated[str, typer.Option("--auth-doc")] = "",
    permit_active: Annotated[str | None, typer.Option("--permit-active", help="Comma-separated active tests to permit (e.g. vlan_isolation)")] = None,
) -> None:
    """Record explicit client authorization with a formal reference or document."""
    try:
        eng = EngagementManager().authorize(
            engagement_id,
            auth_ref,
            authorization_document_path=auth_doc,
            permit_active_tests=_split_csv(permit_active) or None,
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)
    console.print(f"[green]Engagement {eng.engagement_id} authorized[/green] (Ref={eng.client_authorization_ref})")


@engagement_app.command("approve-ap")
def eng_approve_ap(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    bssid: Annotated[str, typer.Option("--bssid")],
    ssid: Annotated[str, typer.Option("--ssid")],
    vendor: Annotated[str, typer.Option("--vendor")] = "",
    security: Annotated[str, typer.Option("--security")] = "",
    channel: Annotated[int | None, typer.Option("--channel")] = None,
) -> None:
    """Add an approved access point BSSID to the engagement baseline."""
    eng = EngagementManager().add_approved_ap(
        engagement_id,
        ApprovedAPEntry(bssid=bssid, ssid=ssid, vendor=vendor, expected_security=security, expected_channel=channel),
    )
    console.print(f"[green]Added approved AP {bssid} ('{ssid}') to {eng.engagement_id}.[/green]")


@engagement_app.command("list")
def eng_list() -> None:
    """List all engagements stored in the local database."""
    storage = TIRwifiStorage()
    t = Table(title="TIRwifi Engagements")
    t.add_column("ID")
    t.add_column("Client")
    t.add_column("Site")
    t.add_column("Status")
    t.add_column("Authorized")
    for e in storage.list_engagements():
        t.add_row(e.engagement_id, e.client_name, e.site_id, e.status, str(e.authorization_confirmed))
    console.print(t)


@engagement_app.command("show")
def eng_show(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """Display full engagement metadata."""
    storage = TIRwifiStorage()
    eng = storage.get_engagement(engagement_id)
    if not eng:
        console.print(f"[red]Engagement '{engagement_id}' not found.[/red]")
        raise typer.Exit(code=2)
    console.print_json(eng.model_dump_json())


@engagement_app.command("stop")
def eng_stop(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """Trigger emergency stop flag on an engagement."""
    eng = EngagementManager().set_stop(engagement_id, stop=True)
    console.print(f"[yellow]Stop flag activated for {eng.engagement_id}.[/yellow]")


@engagement_app.command("complete")
def eng_complete(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """Finalize engagement and emit completion summary."""
    summary = EngagementManager().completion_summary(engagement_id)
    console.print_json(json.dumps(summary))


# --- M01-M05, M08, M10, M16-M18, M21-M22: Wi-Fi Commands ---
@wifi_app.command("discover")
def wifi_discover(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    capture: Annotated[Path | None, typer.Option("--capture", help="Offline PCAP/PCAPNG/CSV/JSON file")] = None,
    interfaces: Annotated[str | None, typer.Option("--interfaces")] = None,
    live_capture_iface: Annotated[str | None, typer.Option("--live-capture-iface", help="Monitor-capable interface for passive capture")] = None,
    capture_duration: Annotated[int, typer.Option("--capture-duration")] = 10,
) -> None:
    """M01: Discover nearby Wi-Fi networks (concurrent OS scans, passive capture, or offline capture)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    if live_capture_iface:
        try:
            out_pcap, _ = WiFiCollector().run_passive_capture(
                interface=live_capture_iface, duration_sec=capture_duration
            )
            capture = out_pcap
        except RuntimeError as exc:
            console.print(f"[red]Hardware gate: {exc}[/red]")
            raise typer.Exit(code=2)
    res = WirelessDiscoveryModule(storage).run(
        eng,
        capture_path=capture,
        interfaces=_split_csv(interfaces) or None,
        live_scan=capture is None,
    )
    t = Table(title=f"Wi-Fi Discovery ({eng.engagement_id}) — {len(res.access_points)} AP Radio(s)")
    t.add_column("SSID")
    t.add_column("BSSID")
    t.add_column("Vendor")
    t.add_column("Band/Ch")
    t.add_column("Std")
    t.add_column("RSSI")
    t.add_column("Security")
    for ap in res.access_points:
        rssi_s = f"{ap.rssi_dbm} dBm" if ap.rssi_dbm is not None else (f"{ap.signal_percent}%" if ap.signal_percent else "N/A")
        t.add_row(ap.ssid, ap.bssid, ap.oui_vendor[:22], f"{ap.band.value}/{ap.channel}", ap.wifi_standard, rssi_s, ap.security_mode)
    console.print(t)
    console.print(res.summary)


@wifi_app.command("inventory")
def wifi_inventory(engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None) -> None:
    """M01: Display stored Wi-Fi network and AP inventory for an engagement."""
    storage = TIRwifiStorage()
    eng = _resolve_engagement_for_report(storage, engagement_id)
    aps = storage.list_access_points(eng.engagement_id)
    t = Table(title=f"Wireless AP Inventory ({eng.engagement_id})")
    t.add_column("SSID")
    t.add_column("BSSID")
    t.add_column("Band/Ch")
    t.add_column("Security")
    t.add_column("PMF")
    t.add_column("Classification")
    for ap in aps:
        t.add_row(ap.ssid, ap.bssid, f"{ap.band.value}/{ap.channel}", ap.security_mode, ap.pmf_status.value, ap.rogue_classification.value)
    console.print(t)


@wifi_app.command("rogue-ap")
def wifi_rogue_ap(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    controller_api_url: Annotated[str | None, typer.Option("--controller-api-url")] = None,
    controller_vendor: Annotated[str, typer.Option("--vendor")] = "cisco",
    controller_token: Annotated[str, typer.Option("--api-token")] = "",
    dhcp_nac_bssids: Annotated[str | None, typer.Option("--dhcp-nac-bssids")] = None,
) -> None:
    """M02: Assess discovered APs with corroboration-based confidence scoring."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = _load_controller_arg(controller_file, controller_api_url, controller_vendor, controller_token)
    res = RogueAPDetectionModule(storage).run(
        eng,
        controller_snapshot=snap,
        dhcp_nac_corroborated_bssids=_split_csv(dhcp_nac_bssids) or None,
    )
    console.print(res.summary)


@wifi_app.command("security")
def wifi_security(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    wordlist: Annotated[Path | None, typer.Option("--wordlist")] = None,
    include_neighbors: Annotated[bool, typer.Option("--include-neighbors")] = False,
) -> None:
    """M03: Assess WPA2/WPA3, 6 GHz mandates, PMF, WPS, and SAE security configurations."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = WPASecurityModule(storage).run(
        eng,
        approved_wordlist_path=wordlist,
        include_neighbors=include_neighbors,
    )
    console.print(res.summary)


@wifi_app.command("enterprise")
def wifi_enterprise(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    profile: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
) -> None:
    """M04: Assess WPA-Enterprise / 802.1X / EAP / client cert validation."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    res = EnterpriseEAPModule(storage).run(
        eng,
        client_profile_paths=profile,
        controller_snapshot=snap,
    )
    console.print(res.summary)


@wifi_app.command("evil-twin")
def wifi_evil_twin(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    profile: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    sim_host: Annotated[str | None, typer.Option("--sim-host")] = None,
    sim_port: Annotated[int, typer.Option("--sim-port")] = 8443,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M05: Assess Evil Twin impersonation indicators & isolated synthetic trust checks."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    try:
        if sim_host:
            from .core.safety import SafetyGuard

            SafetyGuard(eng).assert_authorized(
                active_test=True,
                active_confirmed=confirm_active_validation,
                require_formal_auth_record=True,
            )
        res = EvilTwinAssessmentModule(storage).run(
            eng,
            client_profile_paths=profile,
            isolated_sim_endpoint=(sim_host, sim_port) if sim_host else None,
            active_confirmed=confirm_active_validation,
        )
        console.print(res.summary)
    except (AuthorizationError, ScopeViolationError, TestingWindowError, ProhibitedTestError, EmergencyStopError) as exc:
        console.print(f"[red]Blocked by safety gate: {exc}[/red]")
        raise typer.Exit(code=3)


@wifi_app.command("infra-audit")
def wifi_infra_audit(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    controller_api_url: Annotated[str | None, typer.Option("--controller-api-url")] = None,
    vendor: Annotated[str, typer.Option("--vendor")] = "cisco",
    api_token: Annotated[str, typer.Option("--api-token")] = "",
) -> None:
    """M08: Audit wireless controller/AP infrastructure configuration (file export or live API)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = _load_controller_arg(controller_file, controller_api_url, vendor, api_token)
    res = InfrastructureConfigModule(storage).run(eng, controller_snapshot=snap)
    console.print(res.summary)


@wifi_app.command("client-audit")
def wifi_client_audit(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    profile: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    collect_local_profiles: Annotated[bool, typer.Option("--collect-local-profiles")] = False,
) -> None:
    """M10: Assess wireless client security & endpoint WLAN profiles (Win/Linux/macOS/Android)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = ClientSecurityModule(storage).run(eng, client_profile_paths=profile, collect_local_profiles=collect_local_profiles)
    console.print(res.summary)


@wifi_app.command("protocol")
def wifi_protocol(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
) -> None:
    """M16: Advanced 802.11 protocol security assessment (802.11w/r/k/v/be, MLO, AirSnitch MBSSID/GTK)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    anoms = None
    aps = None
    if capture:
        m01 = WirelessDiscoveryModule(storage).run(eng, capture_path=capture, live_scan=False)
        aps = m01.access_points
        anoms = m01.artifacts.get("beacon_anomalies")
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    res = AdvancedProtocolModule(storage).run(
        eng, access_points=aps, beacon_anomalies=anoms, controller_snapshot=snap, has_monitor_capture=bool(capture)
    )
    console.print(res.summary)


@wifi_app.command("rf")
def wifi_rf(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    spectrum_file: Annotated[Path | None, typer.Option("--spectrum-file", help="JSON or rtl_power CSV spectrum sweep")] = None,
    live_sdr: Annotated[bool, typer.Option("--live-sdr")] = False,
) -> None:
    """M17: RF spectrum, channel utilization, interference & coverage analysis."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = RFSpectrumModule(storage).run(eng, spectrum_capture_path=spectrum_file, has_spectrum_hardware=live_sdr)
    console.print(f"[{res.capability_status.value}] {res.summary}")


@wifi_app.command("nac")
def wifi_nac(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    nac_file: Annotated[Path | None, typer.Option("--nac-file")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    nac_api_url: Annotated[str | None, typer.Option("--nac-api-url")] = None,
    nac_vendor: Annotated[str, typer.Option("--nac-vendor")] = "cisco_ise",
    api_token: Annotated[str, typer.Option("--api-token")] = "",
    post_auth_targets: Annotated[str | None, typer.Option("--post-auth-targets")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M18: Wireless Network Access Control (NAC), MAB, Dynamic VLAN & Quarantine validation."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    nac_cli = LiveNACAPIClient(vendor=nac_vendor, base_url=nac_api_url, api_token=api_token) if nac_api_url else None
    res = NACAssessmentModule(storage).run(
        eng,
        nac_snapshot_path=nac_file,
        controller_snapshot=snap,
        nac_api_client=nac_cli,
        post_auth_corp_probe_targets=_split_csv(post_auth_targets) or None,
        active_confirmed=confirm_active_validation,
    )
    console.print(res.summary)


@wifi_app.command("roaming")
def wifi_roaming(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    profile: Annotated[list[Path] | None, typer.Option("--profile")] = None,
) -> None:
    """M21: Wireless roaming, 802.11r consistency & client transition behaviour assessment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = RoamingClientModule(storage).run(eng, client_profile_paths=profile)
    console.print(res.summary)


@wifi_app.command("benchmark")
def wifi_benchmark(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    controller_api_url: Annotated[str | None, typer.Option("--controller-api-url")] = None,
    vendor: Annotated[str, typer.Option("--vendor")] = "cisco",
    api_token: Annotated[str, typer.Option("--api-token")] = "",
    baseline_file: Annotated[Path | None, typer.Option("--baseline-file")] = None,
) -> None:
    """M22: Multi-vendor infrastructure hardening benchmark & drift check."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = _load_controller_arg(controller_file, controller_api_url, vendor, api_token)
    base = WirelessControllerClient.load_controller_snapshot(baseline_file) if baseline_file else None
    res = InfrastructureBenchmarkModule(storage).run(eng, controller_snapshot=snap, baseline_snapshot=base)
    console.print(res.summary)


@wifi_app.command("attack-surface")
def wifi_attack_surface(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
) -> None:
    """M26: Assess Wi-Fi Direct, unauthorized bridges, hotspots, portals & IPv4/IPv6 mgmt exposure."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    res = WirelessAttackSurfaceModule(storage).run(eng, controller_snapshot=snap)
    console.print(res.summary)


@wifi_app.command("radius")
def wifi_radius(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    radius_file: Annotated[Path | None, typer.Option("--radius-file")] = None,
) -> None:
    """M27: Deep RADIUS, NAS client, non-disclosing shared-secret, RadSec & EAP-TLS PKI assessment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    rad = json.loads(radius_file.read_text(encoding="utf-8")) if radius_file else None
    res = RADIUSAuthInfrastructureModule(storage).run(eng, radius_config=rad, controller_snapshot=snap)
    console.print(res.summary)


@wifi_app.command("resilience")
def wifi_resilience(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    ha_peers: Annotated[str | None, typer.Option("--ha-peers")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M28: Assess AP/WLC/RADIUS/DHCP/DNS redundancy, failover ACLs & backup readiness."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    res = WirelessResilienceModule(storage).run(
        eng,
        controller_snapshot=snap,
        ha_peer_targets=_split_csv(ha_peers) or None,
        active_confirmed=confirm_active_validation,
    )
    console.print(res.summary)


@wifi_app.command("drift")
def wifi_drift(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    baseline_file: Annotated[Path | None, typer.Option("--baseline-file")] = None,
    baseline_engagement: Annotated[str | None, typer.Option("--baseline-engagement")] = None,
    save_baseline: Annotated[bool, typer.Option("--save-baseline")] = False,
) -> None:
    """M29: Detect configuration, security downgrade, SSID, channel, VLAN & firmware drift."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    base = WirelessControllerClient.load_controller_snapshot(baseline_file) if baseline_file else None
    res = ConfigurationDriftModule(storage).run(
        eng,
        controller_snapshot=snap,
        baseline_snapshot=base,
        baseline_engagement_id=baseline_engagement,
        save_as_baseline=save_baseline,
    )
    console.print(res.summary)


@wifi_app.command("secrets")
def wifi_secrets(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    config_file: Annotated[list[Path] | None, typer.Option("--config-file")] = None,
    profile: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
) -> None:
    """M30: Non-disclosing audit of plaintext secrets, private keys, backups & credential rotation."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    res = CredentialSecretExposureModule(storage).run(
        eng, config_files=config_file, client_profile_paths=profile, controller_snapshot=snap
    )
    console.print(res.summary)


@wifi_app.command("fingerprint")
def wifi_fingerprint(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
) -> None:
    """M32: Multi-attribute wireless asset identification & randomized MAC handling."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = AssetFingerprintingModule(storage).run(eng)
    console.print(res.summary)


@wifi_app.command("compliance-benchmark")
def wifi_compliance_benchmark(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    custom_benchmark: Annotated[Path | None, typer.Option("--custom-benchmark")] = None,
) -> None:
    """M33: Benchmark wireless configuration against built-in and custom org baselines."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    res = ComplianceBenchmarkModule(storage).run(
        eng, controller_snapshot=snap, custom_benchmark_path=custom_benchmark
    )
    console.print(res.summary)


# --- M07, M23: Bluetooth & BLE ---
@bluetooth_app.command("discover")
def bt_discover(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
) -> None:
    """M07: Discover Bluetooth & BLE devices."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = BluetoothSecurityModule(storage).run(eng, capture_path=capture, live_scan=capture is None)
    t = Table(title=f"Bluetooth/BLE Devices ({eng.engagement_id})")
    t.add_column("Address")
    t.add_column("Type")
    t.add_column("Name")
    t.add_column("Protocol")
    t.add_column("Manufacturer")
    for d in res.bluetooth_devices:
        t.add_row(d.address, d.address_type, d.device_name or "Unnamed", d.protocol_type, d.manufacturer)
    console.print(t)


@bluetooth_app.command("assess")
def bt_assess(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
) -> None:
    """M07: Perform evidence-backed Bluetooth & BLE security assessment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = BluetoothSecurityModule(storage).run(eng, capture_path=capture, live_scan=capture is None)
    console.print(res.summary)


@bluetooth_app.command("advanced")
def bt_advanced(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
    live: Annotated[bool, typer.Option("--live")] = False,
    bleak: Annotated[bool, typer.Option("--bleak", help="Use optional bleak BLE GATT inspection")] = False,
    gatt_targets: Annotated[str | None, typer.Option("--gatt-targets")] = None,
) -> None:
    """M23: Contextual BLE pairing, LE Secure Connections, RPA privacy & GATT matrix assessment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = AdvancedBluetoothModule(storage).run(
        eng,
        capture_path=capture,
        live_scan=live,
        use_bleak=bleak,
        inspect_gatt_addresses=_split_csv(gatt_targets) or None,
    )
    console.print(res.summary)


# --- M06, M19, M20: Network Isolation, Services & IoT ---
@network_app.command("isolation")
def net_isolation(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    targets: Annotated[str | None, typer.Option("--targets", help="Comma-separated internal test hosts/CIDRs")] = None,
    gateway: Annotated[str | None, typer.Option("--gateway")] = None,
    internal_dns: Annotated[str | None, typer.Option("--internal-dns")] = None,
    peer_ip: Annotated[str | None, typer.Option("--peer-ip")] = None,
    cross_bssid_targets: Annotated[str | None, typer.Option("--cross-bssid-targets")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M06: Validate Guest-to-Corporate VLAN, AirSnitch multi-layer isolation, IPv6, DNS, gateway, and peer isolation."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    try:
        from .core.safety import SafetyGuard

        SafetyGuard(eng).assert_authorized(
            active_test=True,
            active_confirmed=confirm_active_validation,
            require_formal_auth_record=True,
        )
        snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
        res = VLANIsolationModule(storage).run(
            eng,
            target_hosts=_split_csv(targets) or None,
            gateway_ip=gateway,
            internal_dns_names=_split_csv(internal_dns) or None,
            peer_guest_ip=peer_ip,
            cross_bssid_targets=_split_csv(cross_bssid_targets) or None,
            controller_snapshot=snap,
            active_confirmed=confirm_active_validation,
        )
        console.print(res.summary)
    except (AuthorizationError, ScopeViolationError, TestingWindowError, ProhibitedTestError, EmergencyStopError) as exc:
        console.print(f"[red]Blocked by safety gate: {exc}[/red]")
        raise typer.Exit(code=3)


@network_app.command("airsnitch")
def net_airsnitch(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    isolation_file: Annotated[Path | None, typer.Option("--isolation-file", help="JSON client isolation policy fixture/export")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    controller_api_url: Annotated[str | None, typer.Option("--controller-api-url")] = None,
    vendor: Annotated[str, typer.Option("--vendor")] = "cisco",
    api_token: Annotated[str, typer.Option("--api-token")] = "",
    peer_ip: Annotated[str | None, typer.Option("--peer-ip")] = None,
    cross_bssid_targets: Annotated[str | None, typer.Option("--cross-bssid-targets")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """AirSnitch (NDSS): Audit shared GTK, L3 gateway bouncing, port stealing & cross-BSSID isolation bypass surfaces."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    try:
        if peer_ip or cross_bssid_targets:
            from .core.safety import SafetyGuard

            SafetyGuard(eng).assert_authorized(
                active_test=True,
                active_confirmed=confirm_active_validation,
                require_formal_auth_record=True,
            )
        policy = json.loads(isolation_file.read_text(encoding="utf-8")) if isolation_file else None
        snap = _load_controller_arg(controller_file, controller_api_url, vendor, api_token)
        res = VLANIsolationModule(storage).audit_airsnitch_posture(
            eng,
            isolation_policy=policy,
            controller_snapshot=snap,
            peer_guest_ip=peer_ip,
            cross_bssid_targets=_split_csv(cross_bssid_targets) or None,
            active_confirmed=confirm_active_validation,
        )
        console.print(res.summary)
    except (AuthorizationError, ScopeViolationError, TestingWindowError, ProhibitedTestError, EmergencyStopError) as exc:
        console.print(f"[red]Blocked by safety gate: {exc}[/red]")
        raise typer.Exit(code=3)


@network_app.command("services")
def net_services(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    services_file: Annotated[Path | None, typer.Option("--services-file")] = None,
    pcap: Annotated[Path | None, typer.Option("--pcap")] = None,
    inspect_local_host: Annotated[bool, typer.Option("--inspect-local-host")] = False,
    portal_url: Annotated[str | None, typer.Option("--portal-url")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M19: Assess DHCP, IPv6 RA, mDNS, LLMNR, SSDP & captive portal exposures."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = NetworkServicesModule(storage).run(
        eng,
        services_capture_path=services_file,
        pcap_path=pcap,
        inspect_local_host=inspect_local_host,
        captive_portal_url=portal_url,
        active_confirmed=confirm_active_validation,
    )
    console.print(res.summary)


@network_app.command("segmentation")
def net_segmentation(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    segmentation_file: Annotated[Path | None, typer.Option("--segmentation-file")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    zone_targets_json: Annotated[Path | None, typer.Option("--zone-targets-json")] = None,
    vpn_targets: Annotated[str | None, typer.Option("--vpn-targets")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M31: Multi-zone wireless segmentation validation (Corp/Guest/IoT/Mgmt/DNS-DHCP/IPv6/VPN)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    pol = json.loads(segmentation_file.read_text(encoding="utf-8")) if segmentation_file else None
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    zt = json.loads(zone_targets_json.read_text(encoding="utf-8")) if zone_targets_json else None
    res = AdvancedSegmentationModule(storage).run(
        eng,
        segmentation_policy=pol,
        controller_snapshot=snap,
        zone_targets=zt,
        vpn_targets=_split_csv(vpn_targets) or None,
        active_confirmed=confirm_active_validation,
    )
    console.print(res.summary)
    console.print(res.summary)


@network_app.command("iot")
def net_iot(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    iot_file: Annotated[Path | None, typer.Option("--iot-file")] = None,
    iot_targets: Annotated[str | None, typer.Option("--iot-targets")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
    zigbee_capture: Annotated[Path | None, typer.Option("--zigbee-capture")] = None,
) -> None:
    """M20: Assess wireless CCTV, smart printers, MQTT, and gated Zigbee/Thread devices."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = WirelessIoTSecurityModule(storage).run(
        eng,
        iot_inventory_path=iot_file,
        iot_target_hosts=_split_csv(iot_targets) or None,
        active_confirmed=confirm_active_validation,
        zigbee_capture_path=zigbee_capture,
    )
    console.print(f"[{res.capability_status.value}] {res.summary}")


# --- M09, M24: Vulnerability & Threat Intel ---
@vulnerability_app.command("assess")
def vuln_assess(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    vendor: Annotated[str | None, typer.Option("--vendor")] = None,
    product: Annotated[str | None, typer.Option("--product")] = None,
    firmware: Annotated[str | None, typer.Option("--firmware")] = None,
) -> None:
    """M09: Evaluate wireless firmware & protocol vulnerabilities with KEV/EPSS enrichment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    fw_inv = [{"vendor": vendor, "product": product, "firmware_version": firmware}] if (vendor and product and firmware) else None
    res = WirelessVulnerabilityModule(storage).run(eng, controller_snapshot=snap, firmware_inventory=fw_inv)
    console.print(res.summary)


@intel_app.command("list")
def intel_list() -> None:
    """List offline CVE/KEV/EPSS intelligence records."""
    mgr = CVEIntelManager(TIRwifiStorage())
    t = Table(title=f"TIRwifi CVE/KEV Intelligence (Bundle v{mgr.bundle_version})")
    t.add_column("CVE ID")
    t.add_column("Category")
    t.add_column("Vendor / Product")
    t.add_column("CVSS")
    t.add_column("KEV")
    t.add_column("Title")
    for c in mgr.list_cves():
        t.add_row(c["cve_id"], c.get("category", ""), f"{c.get('vendor')} {c.get('product')}", str(c.get("cvss_score")), str(bool(c.get("kev_listed"))), c.get("title", ""))
    console.print(t)


@intel_app.command("sync-nvd")
def intel_sync(keyword: Annotated[str, typer.Option("--keyword")] = "wireless access point") -> None:
    """Sync recent wireless CVEs from NVD API 2.0 (online mode)."""
    cnt = CVEIntelManager(TIRwifiStorage()).sync_nvd_online(keyword=keyword)
    console.print(f"[green]Synced {cnt} CVE record(s) from NVD.[/green]")


@intel_app.command("sync-kev")
def intel_sync_kev() -> None:
    """Enrich local CVE records with CISA KEV catalog (online mode)."""
    cnt = CVEIntelManager(TIRwifiStorage()).sync_kev_online()
    console.print(f"[green]Updated {cnt} CVE record(s) with CISA KEV status.[/green]")


@intel_app.command("sync-epss")
def intel_sync_epss() -> None:
    """Enrich local CVE records with FIRST.org EPSS probabilities (online mode)."""
    cnt = CVEIntelManager(TIRwifiStorage()).sync_epss_online()
    console.print(f"[green]Updated {cnt} CVE record(s) with EPSS scores.[/green]")


@intel_app.command("sync-advisories")
def intel_sync_advisories(
    feed_url: Annotated[str, typer.Option("--feed-url")],
    require_signature: Annotated[bool, typer.Option("--require-signature")] = True,
) -> None:
    """Sync signed vendor advisories or benchmark feeds via HTTPS."""
    res = CVEIntelManager(TIRwifiStorage()).sync_advisory_feed_online(feed_url, require_signature=require_signature)
    console.print_json(json.dumps(res))


@intel_app.command("import-bundle")
def intel_import(
    file: Annotated[Path, typer.Option("--file")],
    require_signature: Annotated[bool, typer.Option("--require-signature")] = False,
) -> None:
    """Import an offline CVE intelligence JSON bundle (with optional Ed25519 signature verification)."""
    cnt = CVEIntelManager(TIRwifiStorage()).import_bundle_file(file, require_signature=require_signature)
    console.print(f"[green]Imported {cnt} CVE record(s) offline.[/green]")


@intel_app.command("correlate")
def intel_correlate(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """M24: Correlate multi-module findings and alerts into threat patterns & MITRE ATT&CK chains."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = ThreatCorrelationModule(storage).run(eng)
    console.print(res.summary)


# --- M11, M12, M13 ---
@monitor_app.command("run")
def monitor_run(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    cycles: Annotated[int, typer.Option("--cycles")] = 1,
    interval_sec: Annotated[float, typer.Option("--interval")] = 0.0,
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
    deauth_threshold: Annotated[int, typer.Option("--deauth-threshold")] = 10,
    syslog_host: Annotated[str | None, typer.Option("--syslog-host")] = None,
    webhook_url: Annotated[str | None, typer.Option("--webhook-url")] = None,
) -> None:
    """M11: Execute scheduled authorized wireless anomaly monitoring with optional SIEM/Webhook alerts."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    alert_cfg: dict[str, Any] = {}
    if syslog_host:
        alert_cfg["syslog"] = {"host": syslog_host}
    if webhook_url:
        alert_cfg["webhook"] = {"url": webhook_url}
    out = ScheduledMonitorRunner(storage).run_cycles(
        eng,
        cycles=cycles,
        interval_sec=interval_sec,
        capture_path=capture,
        live_scan=capture is None,
        deauth_threshold=deauth_threshold,
        alert_config=alert_cfg or None,
    )
    console.print_json(json.dumps(out))


@monitor_app.command("service-template")
def monitor_service_template(
    target_os: Annotated[str, typer.Option("--target-os", help="linux or windows")] = "linux",
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")] = "ENG-001",
    interval_minutes: Annotated[int, typer.Option("--interval-minutes")] = 15,
) -> None:
    """Generate systemd timer or Windows Task Scheduler definition for background monitoring."""
    console.print(ScheduledMonitorRunner.generate_service_template(target_os=target_os, engagement_id=engagement_id, interval_minutes=interval_minutes))


@map_app.command("generate")
def map_generate(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    survey_file: Annotated[Path | None, typer.Option("--survey-file", help="Spatial RSSI survey JSON points")] = None,
    output: Annotated[Path, typer.Option("--output")] = Path("tirwifi_outputs/topology_map.json"),
) -> None:
    """M12: Generate wireless topology, channel distribution, and spatial RSSI heatmap map."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    pts = json.loads(survey_file.read_text(encoding="utf-8")).get("survey_points", []) if survey_file else None
    res = WirelessMappingModule(storage).run(eng, survey_points=pts)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(res.artifacts, indent=2), encoding="utf-8")
    console.print(f"[green]Topology & RF map written to {output}[/green]")


@validate_app.command("run")
def validate_run(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
    bt_capture: Annotated[Path | None, typer.Option("--bt-capture")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    baseline_file: Annotated[Path | None, typer.Option("--baseline-file")] = None,
    custom_benchmark: Annotated[Path | None, typer.Option("--custom-benchmark")] = None,
    profile: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    vlan_targets: Annotated[str | None, typer.Option("--vlan-targets")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir")] = Path("tirwifi_outputs/reports"),
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M13: Run complete engagement-gated validation (M01..M35), QA verification, coverage & signed manifest."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    base_snap = WirelessControllerClient.load_controller_snapshot(baseline_file) if baseline_file else None
    try:
        out = AssessmentOrchestrator(storage).run_full_assessment(
            eng,
            capture_path=capture,
            bt_capture_path=bt_capture,
            controller_path=controller_file,
            baseline_snapshot=base_snap,
            custom_benchmark_path=custom_benchmark,
            client_profile_paths=profile,
            vlan_targets=_split_csv(vlan_targets) or None,
            active_confirmed=confirm_active_validation,
            require_formal_auth_record=bool(vlan_targets),
            live_scan=capture is None,
            output_dir=output_dir,
        )
        console.print(out["validation"].summary)
        console.print_json(json.dumps(out["reports"]))
    except (AuthorizationError, ScopeViolationError, TestingWindowError, ProhibitedTestError, EmergencyStopError) as exc:
        console.print(f"[red]Blocked by safety gate: {exc}[/red]")
        raise typer.Exit(code=3)


@validate_app.command("coverage")
def validate_coverage(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
) -> None:
    """M34: Compute explicit denominator assessment coverage & capability gaps."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = AssessmentCoverageModule(storage).run(eng)
    console.print(res.summary)
    console.print_json(json.dumps(res.artifacts))


@validate_app.command("verify-quality")
def validate_verify_quality(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
) -> None:
    """M35: Run independent finding verification, deduplication & quality QA audit."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = FindingQualityVerificationModule(storage).run(eng)
    console.print(res.summary)


@validate_app.command("qa")
def validate_qa(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
) -> None:
    """M44: Automated Evidence & Report QA (completeness, summary/compliance reconciliation & invalid-claim blocking)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = AutomatedEvidenceQAModule(storage).run(eng)
    console.print(res.summary)
    console.print_json(json.dumps(res.artifacts))


@wifi_app.command("controller-sync")
def wifi_controller_sync(
    vendor: Annotated[str, typer.Option("--vendor", help="cisco, aruba, fortinet, juniper_mist, unifi, ruckus, omada, meraki")] = "cisco",
    url: Annotated[str, typer.Option("--url")] = "",
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    profile_id: Annotated[str, typer.Option("--profile-id")] = "",
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
) -> None:
    """M38: Collect & normalize multi-vendor controller APs, firmware, SSIDs, VLANs, clients, rogues & events."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = WirelessControllerIntegrationModule(storage).run(
        eng, vendor=vendor, controller_url=url, controller_file=controller_file, profile_id=profile_id
    )
    console.print(res.summary)


@wifi_app.command("client-auto")
def wifi_client_auto(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    profile_path: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    no_local_os: Annotated[bool, typer.Option("--no-local-os")] = False,
) -> None:
    """M39: Automated wireless client assessment (Windows/Linux WLAN profiles, EAP cert validation & roaming)."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = AutomatedClientAssessmentModule(storage).run(
        eng, client_profile_paths=profile_path, collect_local_os_profiles=not no_local_os
    )
    console.print(res.summary)


@wifi_app.command("radius-nac")
def wifi_radius_nac(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
) -> None:
    """M40: Unified Advanced RADIUS & NAC Assessment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    ctrl = _load_controller_arg(controller_file)
    res = AdvancedRADIUSNACModule(storage).run(eng, controller_snapshot=ctrl)
    console.print(res.summary)


@network_app.command("reachability")
def net_reachability(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    target: Annotated[list[str] | None, typer.Option("--target")] = None,
    gateway: Annotated[str, typer.Option("--gateway")] = "",
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    confirm_active: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """M41: Wireless Network Segmentation & Approved Service Reachability Assessment."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    ctrl = _load_controller_arg(controller_file)
    res = SegmentationReachabilityModule(storage).run(
        eng, target_hosts=target, gateway_ip=gateway, controller_snapshot=ctrl, active_confirmed=confirm_active
    )
    console.print(res.summary)


@wifi_app.command("drift-full")
def wifi_drift_full(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    baseline_file: Annotated[Path | None, typer.Option("--baseline-file")] = None,
    baseline_engagement_id: Annotated[str | None, typer.Option("--baseline-engagement-id")] = None,
) -> None:
    """M42: Comprehensive wireless configuration drift across SSIDs, APs, VLANs, auth, firmware & mgmt."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    ctrl = _load_controller_arg(controller_file)
    base = json.loads(baseline_file.read_text(encoding="utf-8")) if baseline_file and baseline_file.exists() else None
    res = WirelessConfigDriftModule(storage).run(
        eng, controller_snapshot=ctrl, baseline_snapshot=base, baseline_engagement_id=baseline_engagement_id
    )
    console.print(res.summary)


@monitor_app.command("alerting")
def monitor_alerting(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
) -> None:
    """M43: Continuous wireless monitoring, anomaly deltas, and historical alert correlation."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = ContinuousMonitoringAlertModule(storage).run(eng)
    console.print(res.summary)


# --- M14: Reporting, Dashboard, Diff, Findings & Review ---
@report_app.command("generate")
def report_generate(
    format: Annotated[str, typer.Option("--format", "-f", help="pdf, html, json, csv, or all")] = "pdf",
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("tirwifi_outputs/reports"),
    include_restricted_annex: Annotated[bool, typer.Option("--include-restricted-annex", help="Include unmasked BT identifiers in Restricted Technical Annexure (requires authorized RBAC role).")] = False,
    operator_role: Annotated[str | None, typer.Option("--operator-role", help="Operator RBAC role for restricted annexure access (Admin, Lead Assessor, Reviewer).")] = None,
) -> None:
    """M14: Generate professional wireless assessment reports (PDF, HTML, JSON, CSV)."""
    storage = TIRwifiStorage()
    eng = _resolve_engagement_for_report(storage, engagement_id)
    fmts = ["html", "json", "csv", "pdf"] if format.lower() == "all" else _split_csv(format)
    produced = ReportGenerator(storage).generate_all(
        engagement_id=eng.engagement_id,
        output_dir=output_dir,
        formats=fmts,
        include_restricted_annex=include_restricted_annex,
        operator_role=operator_role,
    )
    non_m12 = [r for r in storage.list_assessment_results(eng.engagement_id) if r.get("module_id") != "M12"]
    if not non_m12 and not storage.list_access_points(eng.engagement_id) and not storage.list_bluetooth_devices(eng.engagement_id):
        console.print(
            f"[yellow]Notice: No discovery/validation modules have run yet for {eng.engagement_id}. "
            f"Run 'tirwifi validate run -e {eng.engagement_id}' or 'tirwifi wifi discover -e {eng.engagement_id}' before final reporting.[/yellow]"
        )
    console.print(f"[green]Report(s) generated for {eng.engagement_id}:[/green]")
    for k, v in produced.items():
        console.print(f"  {k.upper()}: {v}")


@report_app.command("dashboard")
def report_dashboard(output: Annotated[Path, typer.Option("--output")] = Path("tirwifi_outputs/dashboard.html")) -> None:
    """Generate consolidated multi-engagement central HTML dashboard."""
    p = ReportGenerator().generate_dashboard(output)
    console.print(f"[green]Dashboard written to {p}[/green]")


@report_app.command("diff")
def report_diff(
    baseline: Annotated[str, typer.Option("--baseline")],
    current: Annotated[str, typer.Option("--current")],
) -> None:
    """Compare historical wireless posture between two engagements."""
    diff = ReportGenerator().compare_engagements(baseline, current)
    console.print_json(json.dumps(diff))


@finding_app.command("list")
def finding_list(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """List findings with risk, confidence, and evidence level for an engagement."""
    findings = TIRwifiStorage().list_findings(engagement_id)
    t = Table(title=f"Findings ({engagement_id})")
    t.add_column("ID")
    t.add_column("Sev / Risk")
    t.add_column("EvLvl / Conf")
    t.add_column("Title")
    t.add_column("Validation")
    t.add_column("Retest")
    for f in findings:
        t.add_row(
            f.finding_id,
            f"{f.severity.value} ({f.risk_score})",
            f"{f.evidence_level.value} / {int(f.confidence_score * 100)}%",
            f.title[:42],
            f.validation_status.value,
            f.retest_status.value,
        )
    console.print(t)


@finding_app.command("retest")
def finding_retest(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    finding_id: Annotated[str, typer.Option("--finding-id")],
    status: Annotated[RetestStatus, typer.Option("--status")],
    notes: Annotated[str, typer.Option("--notes")] = "",
    retested_by: Annotated[str, typer.Option("--retested-by")] = "TIRwifi Assessor",
) -> None:
    """Update remediation/retest status of a finding."""
    rec = TIRwifiStorage().update_remediation(
        engagement_id,
        finding_id,
        status,
        notes=notes,
        retested_by=retested_by,
    )
    console.print(f"[green]Updated {rec.finding_id} -> {rec.status.value}[/green]")


@finding_app.command("review")
def finding_review(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    finding_id: Annotated[str, typer.Option("--finding-id")],
    decision: Annotated[str, typer.Option("--decision", help="false_positive|confirm|severity_override|risk_accepted")],
    reviewer: Annotated[str, typer.Option("--reviewer")] = "Lead Reviewer",
    operator: Annotated[str | None, typer.Option("--operator")] = None,
    token: Annotated[str | None, typer.Option("--token")] = None,
    role: Annotated[OperatorRole, typer.Option("--role")] = OperatorRole.REVIEWER,
    new_severity: Annotated[Severity | None, typer.Option("--new-severity")] = None,
    reason: Annotated[str, typer.Option("--reason")] = "Reviewer validation",
) -> None:
    """Record reviewer approval for false-positive marking or severity override."""
    storage = TIRwifiStorage()
    try:
        authorize_operator_action(
            storage,
            action="reviewer_override",
            username=operator,
            secret=token,
            fallback_role=role,
            require_registered_operator=True,
        )
    except RBACPermissionError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)
    updated = storage.apply_reviewer_decision(
        ReviewerDecision(
            engagement_id=engagement_id,
            finding_id=finding_id,
            reviewer=reviewer,
            decision=decision,  # type: ignore[arg-type]
            new_severity=new_severity,
            reason=reason,
        )
    )
    console.print(f"[green]Reviewer decision applied on {updated.finding_id}: validation={updated.validation_status.value}, severity={updated.severity.value}[/green]")


# --- Signed Manifest, Database Integrity, Multi-Site Sensors & SBOM ---
@manifest_app.command("sign")
def manifest_sign(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    signer: Annotated[str, typer.Option("--signer")] = "Lead Assessor",
) -> None:
    """Create an Ed25519 cryptographically signed evidence & findings manifest."""
    storage = TIRwifiStorage()
    manifest = EvidenceManifestSigner().create_signed_manifest(
        engagement_id=engagement_id,
        signer=signer,
        evidence_items=storage.list_evidence(engagement_id),
        findings=storage.list_findings(engagement_id),
    )
    storage.save_signed_manifest(manifest)
    console.print(f"[green]Signed manifest {manifest.manifest_id} created (SHA-256: {manifest.canonical_payload_sha256})[/green]")


@manifest_app.command("verify")
def manifest_verify(engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")]) -> None:
    """Verify Ed25519 signed evidence & findings manifest against live database state."""
    storage = TIRwifiStorage()
    manifest = storage.get_latest_manifest(engagement_id)
    if manifest is None:
        console.print(f"[red]No signed manifest found for {engagement_id}.[/red]")
        raise typer.Exit(code=2)
    ok, msg = EvidenceManifestSigner.verify_manifest(
        manifest,
        evidence_items=storage.list_evidence(engagement_id),
        findings=storage.list_findings(engagement_id),
    )
    if ok:
        console.print(f"[green]{msg}[/green]")
    else:
        console.print(f"[red]VERIFICATION FAILED: {msg}[/red]")
        raise typer.Exit(code=4)


@db_app.command("integrity")
def db_integrity() -> None:
    """Verify SQLite database integrity and tamper-evident audit log SHA-256 hash chain."""
    res = TIRwifiStorage().verify_integrity()
    console.print_json(json.dumps(res))
    if not (res["sqlite_integrity_ok"] and res["audit_chain_ok"]):
        raise typer.Exit(code=4)


@db_app.command("backup")
def db_backup(
    output: Annotated[Path, typer.Option("--output")],
    operator: Annotated[str | None, typer.Option("--operator")] = None,
    token: Annotated[str | None, typer.Option("--token")] = None,
    role: Annotated[OperatorRole, typer.Option("--role")] = OperatorRole.LEAD_ASSESSOR,
) -> None:
    """Create an atomic WAL-safe SQLite backup with SHA-256 checksum."""
    storage = TIRwifiStorage()
    try:
        authorize_operator_action(storage, action="db_backup_restore", username=operator, secret=token, fallback_role=role, require_registered_operator=True)
    except RBACPermissionError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)
    path, digest = storage.backup_database(output)
    console.print(f"[green]Backed up database to {path}[/green] (SHA-256: {digest})")


@db_app.command("restore")
def db_restore(
    input_file: Annotated[Path, typer.Option("--input")],
    operator: Annotated[str | None, typer.Option("--operator")] = None,
    token: Annotated[str | None, typer.Option("--token")] = None,
    role: Annotated[OperatorRole, typer.Option("--role")] = OperatorRole.ADMIN,
) -> None:
    """Restore SQLite database after validating backup integrity."""
    storage = TIRwifiStorage()
    try:
        authorize_operator_action(storage, action="db_backup_restore", username=operator, secret=token, fallback_role=role, require_registered_operator=True)
    except RBACPermissionError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)
    storage.restore_database(input_file)
    console.print(f"[green]Restored database from {input_file}[/green]")


@db_app.command("sanitize")
def db_sanitize(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    operator: Annotated[str | None, typer.Option("--operator")] = None,
    token: Annotated[str | None, typer.Option("--token")] = None,
    role: Annotated[OperatorRole, typer.Option("--role")] = OperatorRole.ADMIN,
) -> None:
    """Sanitize raw client/evidence/RF telemetry for an engagement (RBAC admin)."""
    storage = TIRwifiStorage()
    try:
        authorize_operator_action(storage, action="db_sanitize", username=operator, secret=token, fallback_role=role, require_registered_operator=True)
    except RBACPermissionError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)
    counts = storage.sanitize_engagement_data(engagement_id)
    console.print_json(json.dumps(counts))


@db_app.command("enforce-retention")
def db_enforce_retention(
    operator: Annotated[str | None, typer.Option("--operator")] = None,
    token: Annotated[str | None, typer.Option("--token")] = None,
    role: Annotated[OperatorRole, typer.Option("--role")] = OperatorRole.ADMIN,
) -> None:
    """Sanitize all engagements whose retention_days policy has expired."""
    storage = TIRwifiStorage()
    try:
        authorize_operator_action(storage, action="db_sanitize", username=operator, secret=token, fallback_role=role, require_registered_operator=True)
    except RBACPermissionError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)
    purged = storage.enforce_retention()
    console.print_json(json.dumps({"purged_engagements": purged}))


@sensor_app.command("register")
def sensor_register(
    sensor_id: Annotated[str, typer.Option("--sensor-id")],
    site_id: Annotated[str, typer.Option("--site-id")],
    site_name: Annotated[str, typer.Option("--site-name")],
    endpoint_url: Annotated[str, typer.Option("--endpoint-url")] = "",
    api_token: Annotated[str, typer.Option("--api-token")] = "",
    status: Annotated[str, typer.Option("--status")] = "online",
) -> None:
    """M25: Register or update a distributed wireless monitoring sensor."""
    rec = MultiSiteMonitoringModule(TIRwifiStorage()).register_sensor(
        sensor_id=sensor_id, site_id=site_id, site_name=site_name, endpoint_url=endpoint_url, api_token=api_token, status=status
    )
    console.print(f"[green]Registered sensor {rec.sensor_id} at {rec.site_name} ({rec.site_id})[/green]")


@sensor_app.command("push")
def sensor_push(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    sensor_id: Annotated[str, typer.Option("--sensor-id")],
    server_url: Annotated[str, typer.Option("--server-url")] = "http://127.0.0.1:8450",
    api_token: Annotated[str, typer.Option("--api-token")] = "",
    target_engagement_id: Annotated[str | None, typer.Option("--target-engagement-id")] = None,
) -> None:
    """M25: Push engagement findings & sensor heartbeat to central dashboard server."""
    res = MultiSiteMonitoringModule(TIRwifiStorage()).push_sensor_bundle(
        engagement_id=engagement_id,
        sensor_id=sensor_id,
        server_url=server_url,
        sensor_token=api_token,
        target_engagement_id=target_engagement_id,
    )
    console.print_json(json.dumps(res))


@sensor_app.command("sync")
def sensor_sync(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    bundle: Annotated[list[Path], typer.Option("--bundle")],
) -> None:
    """M25: Sync offline sensor assessment bundles into centralized multi-site view."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = MultiSiteMonitoringModule(storage).run(eng, sync_bundles=bundle)
    console.print(res.summary)


@sbom_app.command("generate")
def sbom_generate(output: Annotated[Path, typer.Option("--output")] = Path("tirwifi_outputs/tirwifi_sbom.cdx.json")) -> None:
    """Generate CycloneDX 1.5 JSON SBOM for TIRwifi."""
    p = generate_cyclonedx_sbom(output)
    console.print(f"[green]Generated CycloneDX SBOM at {p}[/green]")


# --- RBAC Operators, Plugins, Signed App Updates & Central Dashboard Server ---
@operator_app.command("create")
def operator_create(
    username: Annotated[str, typer.Option("--username")],
    role: Annotated[OperatorRole, typer.Option("--role")],
    display_name: Annotated[str, typer.Option("--display-name")] = "",
    secret: Annotated[str, typer.Option("--secret", help="Operator credential/token (>=8 chars)")] = "",
) -> None:
    """Create or update an RBAC operator with PBKDF2-SHA256 hashed credentials."""
    storage = TIRwifiStorage()
    cred_hash = hash_operator_secret(secret) if secret else ""
    op = RBACOperator(username=username, role=role, display_name=display_name or username, credential_hash=cred_hash)
    storage.save_rbac_operator(op)
    console.print(f"[green]Saved RBAC operator '{op.username}' (role={op.role.value}, auth={'enabled' if cred_hash else 'role-only'})[/green]")


@operator_app.command("list")
def operator_list() -> None:
    """List registered RBAC operators."""
    ops = TIRwifiStorage().list_rbac_operators()
    t = Table(title="RBAC Operators")
    t.add_column("Username")
    t.add_column("Role")
    t.add_column("Display Name")
    t.add_column("Credential Auth")
    for op in ops:
        t.add_row(op.username, op.role.value, op.display_name, "PBKDF2-SHA256" if op.credential_hash else "None")
    console.print(t)


@plugin_app.command("list")
def plugin_list(plugin_dir: Annotated[Path | None, typer.Option("--plugin-dir")] = None) -> None:
    """Discover registered entry-point and directory plugins."""
    found = PluginManager(plugin_dir).discover()
    console.print_json(json.dumps({"plugins": found}))


@plugin_app.command("run")
def plugin_run(
    plugin_id: Annotated[str, typer.Option("--plugin-id")],
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    plugin_dir: Annotated[Path | None, typer.Option("--plugin-dir")] = None,
) -> None:
    """Execute a discovered custom plugin check for an engagement."""
    mgr = PluginManager(plugin_dir)
    mgr.discover()
    findings = mgr.execute_plugin(plugin_id, engagement_id, {})
    console.print_json(json.dumps({"plugin_id": plugin_id, "findings": findings}))


@update_app.command("verify")
def update_verify(
    manifest: Annotated[Path, typer.Option("--manifest")],
    artifact: Annotated[Path, typer.Option("--artifact")],
    min_version: Annotated[str | None, typer.Option("--min-version")] = None,
) -> None:
    """Verify Ed25519 signature and SHA-256 digest of a TIRwifi application update artifact."""
    ok, msg = ReleaseUpdateVerifier.verify_release_artifact(manifest, artifact, min_version=min_version)
    if ok:
        console.print(f"[green]{msg}[/green]")
    else:
        console.print(f"[red]UPDATE REJECTED: {msg}[/red]")
        raise typer.Exit(code=4)


@update_app.command("check")
def update_check(feed_url: Annotated[str, typer.Option("--feed-url")]) -> None:
    """Query a release feed URL for signed TIRwifi application updates."""
    res = ReleaseUpdateVerifier.check_updates_online(feed_url, current_version=__version__)
    console.print_json(json.dumps(res))


@dashboard_app.command("serve")
def dashboard_serve(
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port")] = 8450,
) -> None:
    """Start local interactive central web dashboard & authenticated M25 sensor sync server."""
    console.print(f"[green]Starting TIRwifi v{__version__} Central Dashboard on http://{host}:{port}/[/green]")
    serve_dashboard(TIRwifiStorage(), host=host, port=port)


# --- TIR Ecosystem Integration ---
@integrate_app.command("export")
def integrate_export(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    output: Annotated[Path, typer.Option("--output")] = Path("tirwifi_outputs/tirwifi_bundle.json"),
) -> None:
    """Export canonical TIR Ecosystem JSON bundle."""
    path = ReportGenerator().generate_json(engagement_id, output)
    console.print(f"[green]Exported TIR Ecosystem bundle to {path}[/green]")


@integrate_app.command("import")
def integrate_import(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")],
    source: Annotated[str, typer.Option("--source", help="tirtcp|tirweb|tirapi|tircloud|tirdb|tirwifi|sarif")],
    file: Annotated[Path, typer.Option("--file")],
) -> None:
    """Import and correlate findings from another TIR suite tool or SARIF."""
    storage = TIRwifiStorage()
    existing = storage.list_findings(engagement_id)
    imported = TIREcosystemBridge.import_external_bundle(
        source_tool=source,
        file_path=file,
        engagement_id=engagement_id,
        starting_finding_number=len(existing) + 1,
    )
    storage.save_findings(engagement_id, imported)
    console.print(f"[green]Imported {len(imported)} finding(s) from {source.upper()} into {engagement_id}.[/green]")


# --- Controlled Lab ---
@lab_app.command("provision")
def lab_provision(output_dir: Annotated[Path, typer.Option("--output-dir")] = Path("tirwifi_outputs/lab_fixtures")) -> None:
    """Provision reproducible controlled wireless lab fixtures (PCAP, controller, BT, IoT, client profiles)."""
    info = provision_controlled_lab(output_dir)
    console.print(f"[green]Provisioned controlled wireless lab fixtures in {info['lab_dir']}[/green]")


@lab_app.command("run")
def lab_run(
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")] = "ENG-LAB-001",
    output_dir: Annotated[Path, typer.Option("--output-dir")] = Path("tirwifi_outputs/lab_reports"),
) -> None:
    """Run full end-to-end controlled wireless laboratory validation and produce reports."""
    res = run_controlled_lab_suite(engagement_id=engagement_id, output_dir=output_dir)
    console.print(f"[green]{res['validation'].summary}[/green]")
    for fmt, p in res["reports"].items():
        console.print(f"  {fmt.upper()}: {p}")


# --- Network Auto-Discovery, Secure Profiles, Preflight & Autonomous Execution ---
@profile_app.command("detect")
def profile_detect(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    save_provisional: Annotated[bool, typer.Option("--save-provisional/--no-save")] = True,
) -> None:
    """Detect current network identity, IP/DNS/DHCP/interfaces, adapters & matching profile."""
    storage = TIRwifiStorage()
    eng = storage.get_engagement(engagement_id) if engagement_id else None
    plan, prof = NetworkAutoDiscoveryEngine(storage).run_preflight(
        engagement=eng,
        live_wifi_scan=True,
        create_provisional_profile=save_provisional,
    )
    console.print_json(json.dumps({"preflight": plan.model_dump(mode="json"), "profile": prof.model_dump(mode="json")}, indent=2))


@profile_app.command("save")
def profile_save(
    name: Annotated[str, typer.Option("--name", help="Profile label, e.g. 'Office Network' or 'Client A'")],
    ssid: Annotated[str, typer.Option("--ssid")] = "",
    scope_type: Annotated[str, typer.Option("--scope-type")] = "corporate",
    engagement_id: Annotated[str, typer.Option("--engagement-id", "-e")] = "",
    vlan_cidrs: Annotated[str | None, typer.Option("--vlan-cidrs")] = None,
    vlan_targets: Annotated[str | None, typer.Option("--vlan-targets")] = None,
    controller_vendor: Annotated[str, typer.Option("--controller-vendor")] = "",
    controller_url: Annotated[str, typer.Option("--controller-url")] = "",
    auth_ref: Annotated[str, typer.Option("--auth-ref")] = "",
    confirm_authorized: Annotated[bool, typer.Option("--confirm-authorized")] = False,
) -> None:
    """Save a reusable network profile (zero plaintext credentials stored)."""
    mgr = SecureNetworkProfileManager()
    prof = mgr.save_profile(
        profile_name=name,
        ssid=ssid,
        scope_type=scope_type,
        engagement_id=engagement_id,
        vlan_cidrs=_split_csv(vlan_cidrs),
        vlan_targets=_split_csv(vlan_targets),
        controller_vendor=controller_vendor,
        controller_url=controller_url,
        authorization_ref=auth_ref,
        authorization_verified=confirm_authorized,
    )
    console.print(f"[green]Saved profile '{prof.profile_name}' ({prof.profile_id}) | AuthVerified={prof.authorization_verified}[/green]")


@profile_app.command("authorize")
def profile_authorize(
    profile_id: Annotated[str, typer.Option("--profile-id")],
    auth_ref: Annotated[str, typer.Option("--auth-ref")],
    mode: Annotated[str | None, typer.Option("--mode", help="passive|authenticated|advanced")] = None,
) -> None:
    """Upgrade a network profile with explicit written authorization reference."""
    mode_map = {
        "passive": AssessmentAccessMode.MODE_1_PASSIVE,
        "authenticated": AssessmentAccessMode.MODE_2_AUTHENTICATED,
        "advanced": AssessmentAccessMode.MODE_3_ADVANCED,
    }
    try:
        prof = SecureNetworkProfileManager().authorize_profile(
            profile_id,
            authorization_ref=auth_ref,
            preferred_mode=mode_map.get(mode.lower()) if mode else None,
        )
        console.print(f"[green]Authorized profile {prof.profile_id} ({prof.profile_name}) under {prof.authorization_ref}.[/green]")
    except AuthorizationError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=3)


@profile_app.command("set-credential")
def profile_set_credential(
    profile_id: Annotated[str, typer.Option("--profile-id")],
    secret_ref: Annotated[str, typer.Option("--secret-ref", help="e.g. controller_api_token, wifi_eap, radius_secret")],
    username: Annotated[str, typer.Option("--username")] = "api",
    secret: Annotated[str | None, typer.Option("--secret", help="If omitted, prompted securely without echo")] = None,
) -> None:
    """Store credential securely inside OS-backed EncryptedSecretVault for a profile (never plaintext SQLite)."""
    val = secret if secret is not None else typer.prompt("Enter credential/token value", hide_input=True)
    prof = SecureNetworkProfileManager().store_credential(profile_id, secret_ref, username, val)
    console.print(f"[green]Stored vault credential ref '{secret_ref}' securely for profile {prof.profile_id}.[/green]")


@profile_app.command("list")
def profile_list() -> None:
    """List saved network profiles & authorization states."""
    profs = TIRwifiStorage().list_network_profiles()
    t = Table(title="Secure Network Profiles")
    t.add_column("Profile ID")
    t.add_column("Name")
    t.add_column("SSID")
    t.add_column("Scope")
    t.add_column("Auth Verified")
    t.add_column("Vault Refs")
    for p in profs:
        t.add_row(p.profile_id, p.profile_name, p.ssid or "—", p.scope_type, str(p.authorization_verified), ", ".join(p.vault_secret_refs) or "None")
    console.print(t)


@profile_app.command("show")
def profile_show(profile_id: Annotated[str, typer.Option("--profile-id")]) -> None:
    """Display non-secret configuration details of a saved network profile."""
    prof = TIRwifiStorage().get_network_profile(profile_id)
    if prof is None:
        console.print(f"[red]Profile '{profile_id}' not found.[/red]")
        raise typer.Exit(code=2)
    console.print_json(prof.model_dump_json(indent=2))


@profile_app.command("vault-health")
def profile_vault_health(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    profile_id: Annotated[str | None, typer.Option("--profile-id")] = None,
    warn_days: Annotated[int, typer.Option("--warn-days")] = 14,
) -> None:
    """M37: Audit vault keystore protections, credential validity, expiry alerts & access log."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = AutomatedCredentialManagementModule(storage).run(eng, profile_id=profile_id, warn_expiry_days=warn_days)
    console.print(res.summary)
    console.print_json(json.dumps(res.artifacts))


@wifi_app.command("auto-discovery-module")
def wifi_auto_discovery_module(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
) -> None:
    """M36: Run Intelligent Network Auto-Discovery & Configuration as a formal assessment module."""
    storage = TIRwifiStorage()
    eng = _get_or_adhoc_engagement(storage, engagement_id)
    res = IntelligentAutoDiscoveryModule(storage).run(eng, live_wifi_scan=True)
    console.print(res.summary)


@app.command("preflight")
def cmd_preflight(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """Execute 6-stage startup network discovery, profile match, capability & dynamic M01-M35 planning."""
    storage = TIRwifiStorage()
    eng = storage.get_engagement(engagement_id) if engagement_id else None
    snap = WirelessControllerClient.load_controller_snapshot(controller_file) if controller_file else None
    plan, _ = NetworkAutoDiscoveryEngine(storage).run_preflight(
        engagement=eng,
        capture_path=capture,
        controller_snapshot=snap,
        live_wifi_scan=capture is None,
        active_confirmed=confirm_active_validation,
    )
    for step in plan.startup_sequence:
        console.print(f"[cyan]{step}[/cyan]")
    console.print(f"[bold]Access Mode:[/bold] {plan.selected_access_mode.value} — {plan.access_mode_reason}")
    for w in plan.warnings:
        console.print(f"[yellow]Warning:[/yellow] {w}")
    t = Table(title="Dynamic Assessment Plan (M01..M35)")
    t.add_column("Module")
    t.add_column("Selected")
    t.add_column("Predicted State")
    t.add_column("Required Mode")
    t.add_column("Reason / Missing Conditions")
    for m in [*plan.selected_modules, *plan.skipped_or_blocked_modules]:
        t.add_row(
            f"{m.module_id} {m.module_name}",
            "YES" if m.selected else "NO",
            m.predicted_status.value,
            m.required_access_mode.value,
            m.reason,
        )
    console.print(t)


@app.command("auto")
def cmd_auto(
    engagement_id: Annotated[str | None, typer.Option("--engagement-id", "-e")] = None,
    capture: Annotated[Path | None, typer.Option("--capture")] = None,
    bt_capture: Annotated[Path | None, typer.Option("--bt-capture")] = None,
    controller_file: Annotated[Path | None, typer.Option("--controller-file")] = None,
    profile_xml: Annotated[list[Path] | None, typer.Option("--profile")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("tirwifi_outputs/reports"),
    confirm_active_validation: Annotated[bool, typer.Option("--confirm-active-validation")] = False,
) -> None:
    """Zero-reconfig network-aware workflow: Auto-discover -> Profile -> Mode -> Assess -> Report."""
    res = AssessmentOrchestrator().run_auto_assessment(
        engagement_id=engagement_id,
        capture_path=capture,
        bt_capture_path=bt_capture,
        controller_path=controller_file,
        client_profile_paths=profile_xml,
        output_dir=output_dir,
        active_confirmed=confirm_active_validation,
        live_scan=capture is None,
    )
    console.print(f"[green]Mode: {res['preflight'].selected_access_mode.value} | Profile: {res['profile'].profile_id}[/green]")
    console.print(res["validation"].summary)
    if res["continuity"].changed:
        console.print(f"[yellow]Continuity Notice: {', '.join(res['continuity'].changes)} -> {res['continuity'].action_taken}[/yellow]")
    console.print_json(json.dumps(res["reports"]))


@app.command("profile-drift")
def cmd_profile_drift(
    profile_file: Annotated[Path, typer.Option("--file", "-f", exists=True, help="Controller wireless profile JSON (e.g. nuclias_profiles.json).")],
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Optional JSON output path.")] = None,
) -> None:
    """Offline wireless controller & AP profile drift audit (Open SSID, VLAN 1, WPA2/WPA3, FW drift, syslog, email)."""
    from .controllers.profile_drift import audit_wireless_controller_profiles

    snap = json.loads(profile_file.read_text(encoding="utf-8"))
    findings = audit_wireless_controller_profiles(snap)
    payload = {"tool": "tirwifi", "mode": "profile_drift", "findings": findings, "count": len(findings)}
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        console.print(f"[green]Profile drift report written:[/green] {output} ({len(findings)} finding(s))")
    else:
        console.print_json(json.dumps(payload))


if __name__ == "__main__":
    app()
