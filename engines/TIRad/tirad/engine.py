from __future__ import annotations

"""
TIRad v1.0.0 End-to-End Standalone Assessment Orchestrator (M1–M30).

Pipeline order:
  1. Guardrail AST self-audit (GR-001..GR-007, fail closed)
  2. Centralized Scope Validation Engine (deny overrides allow, DNS re-check)
  3. Optional external imports (Nmap XML, Masscan, SharpHound v4/v5)
  4. Read-only AD & Internal Network packs (M21–M26)
  5. Secret redaction + 13-field catalog + Compliance (ISO/CERT-In/DPDP)
  6. Category-specific Freshness (M29 D1) & Evidence Validation
  7. Cross-module Identity Exposure Correlation (M27 B4)
  8. TIRAD-M19 Attack Path Correlation + Feasibility (B1) + Blast Radius (B3)
  9. Remediation Simulator (M28 B2) — pure in-memory what-if analysis
 10. Business-aware 7-factor Risk Scoring (zone, hop, chokepoint, controls)
 11. Coverage & Blind-Spot Score (D3), Benchmarks (D4), Historical Diff (D2)
 12. Strict 13-field DoD & zero-secret-leak gates
 13. SHA-256 Evidence Repository (+ optional ZIP)
 14. Reports (HTML/JSON/CSV/SARIF/CEF/optional PDF), Narratives & 4-Horizon Roadmap (E3), optional SIEM bundle (E1)
 15. SQLite WAL DB persistence (+ Migration v2 indexes & tables)
 16. Optional cryptographic workspace seal (pre-seal redaction check + WAL checkpoint)
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tirad import __version__
from tirad.core.baseline import compare_assessments, load_report_json
from tirad.core.benchmarks import evaluate_benchmarks
from tirad.core.catalog import enrich_findings, validate_finding_dod
from tirad.core.compliance import enrich_findings_with_compliance
from tirad.core.consistency import validate_assessment_consistency
from tirad.core.coverage import compute_detection_coverage
from tirad.core.database import connect_db, init_db, record_run
from tirad.core.evidence import EvidenceRepository
from tirad.core.freshness import apply_evidence_freshness_policies
from tirad.core.guardrails import verify_guardrails
from tirad.core.provenance import build_provenance_ledger
from tirad.core.recovery import atomic_write_text
from tirad.core.risk import score_findings_business_risk
from tirad.core.schema import Finding, ScanReport
from tirad.core.scope import ScopeEngine
from tirad.core.scope_assurance import run_scope_assurance_checks
from tirad.core.telemetry import CancellationToken, PerfTelemetry
from tirad.core.validation import (
    DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    propagate_validation_to_attack_paths,
    validate_findings,
)
from tirad.core.vault import redact_obj, verify_no_unredacted_secrets
from tirad.graph.attack_paths import (
    correlate_attack_paths,
    export_attack_path_artifacts,
    link_attack_paths_to_findings,
)
from tirad.graph.correlation import correlate_identity_exposure
from tirad.graph.feasibility import compute_enhanced_blast_radius, evaluate_path_feasibility
from tirad.graph.simulator import run_default_remediation_simulations
from tirad.importers.bloodhound import import_bloodhound
from tirad.importers.masscan import import_masscan
from tirad.importers.nmap import import_nmap_xml
from tirad.integrations.siem import export_siem_bundle
from tirad.modules.ad.auth_baseline import build_auth_security_baseline
from tirad.modules.ad.runner import run_ad_assessment
from tirad.modules.network.runner import run_network_assessment
from tirad.reporting.exporter import export_all_reports, seal_output_directory
from tirad.reporting.narrative import (
    build_attack_path_narratives,
    build_four_horizon_roadmap,
    build_manual_verification_checklist,
)


def _persist_m29_tables(db_path: Path, run_id: int, coverage: Dict[str, Any], drift: Dict[str, Any]) -> None:
    init_db(db_path)
    conn = connect_db(db_path)
    try:
        conn.execute(
            "INSERT INTO coverage_reports (run_id, coverage_score_pct, domains_assessed_count, blind_spots_json) VALUES (?, ?, ?, ?)",
            (run_id, float(coverage["coverage_score_pct"]), int(coverage["domains_assessed_count"]), json.dumps(coverage["blind_spots"])),
        )
        if drift:
            conn.execute(
                "INSERT INTO drift_reports (run_id, domain, newly_privileged_count, drift_json) VALUES (?, ?, ?, ?)",
                (run_id, str(drift.get("domain") or ""), len(drift.get("newly_privileged") or []), json.dumps(drift)),
            )
        conn.commit()
    finally:
        conn.close()


def run_assessment(
    *,
    engagement_id: str,
    out_dir: Path,
    snapshot_path: Optional[Path] = None,
    ad_bundle_path: Optional[Path] = None,
    baseline_ad_path: Optional[Path] = None,
    baseline_report_path: Optional[Path] = None,
    nmap_xml_path: Optional[Path] = None,
    masscan_path: Optional[Path] = None,
    bloodhound_path: Optional[Path] = None,
    target_specs: Optional[List[str]] = None,
    dc_host: Optional[str] = None,
    domain: Optional[str] = None,
    sysvol_dir: Optional[Path] = None,
    scope_file: Optional[Path] = None,
    allowlist: Optional[List[str]] = None,
    denylist: Optional[List[str]] = None,
    scope: Optional[ScopeEngine] = None,
    db_path: Optional[Path] = None,
    assessment_mode: str = "unauth",
    evidence_max_age_days: int = DEFAULT_MAX_EVIDENCE_AGE_DAYS,
    compensating_controls: Optional[List[str]] = None,
    export_evidence_zip: bool = False,
    export_siem: bool = False,
    seal_workspace: bool = False,
    seal_hmac_key: Optional[str] = None,
    enable_live_service_probes: bool = True,
    formats: Optional[List[str]] = None,
    user_inactive_days: int = 90,
    computer_stale_days: int = 90,
    service_unused_days: int = 180,
    cancel_token: Optional[CancellationToken] = None,
    timeout: float = 2.0,
    max_workers: int = 16,
    max_hosts: int = 1024,
) -> Tuple[ScanReport, Dict[str, Any]]:
    telemetry = PerfTelemetry()
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    if cancel_token:
        cancel_token.check()

    # 1. Fail-closed safety guardrail check
    guardrail_report = telemetry.measure("guardrails_audit", verify_guardrails, out_path=out_p / "guardrails_audit.json")
    if not guardrail_report["passed"]:
        raise RuntimeError(f"TIRad guardrail audit failed: {guardrail_report['violations']}")

    # 2. Centralized scope engine
    base_scope = scope if scope is not None else (ScopeEngine(scope_file) if scope_file else None)
    eff_scope = ScopeEngine.merged(base_scope, allowlist=allowlist or None, denylist=denylist or None, max_hosts=max_hosts)

    snap_data: Optional[Dict[str, Any]] = None
    if snapshot_path is not None and Path(snapshot_path).exists():
        snap_data = json.loads(Path(snapshot_path).read_text(encoding="utf-8-sig", errors="replace"))
    baseline_ad_data: Optional[Dict[str, Any]] = None
    if baseline_ad_path is not None and Path(baseline_ad_path).exists():
        baseline_ad_data = json.loads(Path(baseline_ad_path).read_text(encoding="utf-8-sig", errors="replace"))

    # 3. External importers
    ad_summary: Dict[str, Any] = {}
    net_summary: Dict[str, Any] = {}
    all_findings: List[Finding] = []
    imported_assets: List[Dict[str, Any]] = []
    extra_snmp: List[Dict[str, Any]] = []
    bh_ad_data: Optional[Dict[str, Any]] = None

    if nmap_xml_path is not None:
        nm_assets, nm_snmp, nm_fnds = telemetry.measure("import_nmap", import_nmap_xml, nmap_xml_path, scope=eff_scope)
        imported_assets.extend(nm_assets)
        extra_snmp.extend(nm_snmp)
        all_findings.extend(nm_fnds)

    if masscan_path is not None:
        mc_assets, mc_fnds = telemetry.measure("import_masscan", import_masscan, masscan_path, scope=eff_scope)
        imported_assets.extend(mc_assets)
        all_findings.extend(mc_fnds)

    if bloodhound_path is not None:
        bh_ad_data, bh_fnds = telemetry.measure("import_bloodhound", import_bloodhound, bloodhound_path)
        all_findings.extend(bh_fnds)

    if imported_assets:
        snap_data = dict(snap_data or {})
        merged_by_ip: Dict[str, Dict[str, Any]] = {}
        for a in list(snap_data.get("assets") or []) + imported_assets:
            key = str(a.get("ip") or a.get("hostname") or "")
            if not key:
                continue
            if key not in merged_by_ip:
                merged_by_ip[key] = dict(a)
            else:
                ex = merged_by_ip[key]
                ex["open_ports"] = sorted(set(ex.get("open_ports") or []) | set(a.get("open_ports") or []))
                ex["blocked_by_scope"] = bool(ex.get("blocked_by_scope") or a.get("blocked_by_scope"))
                if not ex.get("hostname") or ex["hostname"] == ex.get("ip"):
                    ex["hostname"] = a.get("hostname") or ex.get("hostname")
        snap_data["assets"] = list(merged_by_ip.values())

    effective_ad_data: Optional[Dict[str, Any]] = None
    if bh_ad_data is not None and snap_data is not None:
        effective_ad_data = dict(snap_data)
        for k in ("users", "computers", "acls", "trusts", "gpos"):
            effective_ad_data[k] = list(snap_data.get(k) or []) + list(bh_ad_data.get(k) or [])
        gm = dict(snap_data.get("group_memberships") or {})
        for gk, gvals in (bh_ad_data.get("group_memberships") or {}).items():
            gm[gk] = sorted(set(gm.get(gk) or []) | set(gvals or []))
        effective_ad_data["group_memberships"] = gm
        if not effective_ad_data.get("domain") or effective_ad_data["domain"] == "unknown.domain":
            effective_ad_data["domain"] = bh_ad_data.get("domain")
    elif bh_ad_data is not None:
        effective_ad_data = bh_ad_data
    elif snap_data is not None and ad_bundle_path is None:
        effective_ad_data = snap_data

    if cancel_token:
        cancel_token.check()

    # 4. Run AD (M21–M24) & Network (M22, M25–M26) packs
    if ad_bundle_path or effective_ad_data is not None or dc_host or domain or sysvol_dir:
        ad_summary, ad_findings = telemetry.measure(
            "ad_assessment",
            run_ad_assessment,
            dc_host=dc_host, domain=domain, ad_data=effective_ad_data,
            baseline_ad_data=baseline_ad_data, offline_bundle_path=ad_bundle_path,
            sysvol_dir=sysvol_dir, scope=eff_scope, timeout=timeout,
            user_inactive_days=user_inactive_days, computer_stale_days=computer_stale_days,
            service_unused_days=service_unused_days,
        )
        all_findings.extend(ad_findings)

    if snap_data is not None or target_specs or extra_snmp:
        net_summary, net_findings = telemetry.measure(
            "network_assessment",
            run_network_assessment,
            target_specs=list(target_specs or []), snapshot_data=snap_data, scope=eff_scope,
            ldap_records=ad_summary.get("ldap_records"), adcs_records=ad_summary.get("adcs_cas"),
            extra_snmp_records=extra_snmp, timeout=timeout, max_workers=max_workers,
            max_hosts=max_hosts, enable_live_service_probes=enable_live_service_probes,
        )
        all_findings.extend(net_findings)

    # Refresh auth baseline dashboard with SMB records once network assessment completes
    if effective_ad_data is not None and net_summary.get("smb_records"):
        auth_dash, _ = build_auth_security_baseline(
            effective_ad_data,
            smb_records=net_summary.get("smb_records"),
            ldap_records=ad_summary.get("ldap_records"),
        )
        ad_summary["auth_baseline_dashboard"] = auth_dash

    # B4: Cross-module identity exposure correlation
    id_corr_report, id_corr_findings = correlate_identity_exposure(ad_data=effective_ad_data or {}, findings=all_findings)
    all_findings.extend(id_corr_findings)

    # 5. Pre-validation redaction + 13-field catalog + compliance + PRE-GRAPH DoD gate
    for f in all_findings:
        f.evidence = redact_obj(f.evidence)
    enrich_findings(all_findings)
    enrich_findings_with_compliance(all_findings)
    for f in all_findings:
        ok_pre, missing_pre = validate_finding_dod(f)
        if not ok_pre:
            raise RuntimeError(f"Pre-graph DoD gate failed for '{f.finding_id}': missing {missing_pre}")

    # 6. Freshness (M29 D1) + E31 provenance + Evidence validation (`validated` / `observed` / `inferred`)
    all_findings, freshness_summary = apply_evidence_freshness_policies(all_findings, engagement_config_id=engagement_id)
    all_findings, val_summary = validate_findings(all_findings, max_evidence_age_days=evidence_max_age_days)
    provenance_ledger = build_provenance_ledger(all_findings, engagement_id=engagement_id)

    # 7. TIRAD-M19 Attack Path Correlation + Feasibility (B1) + Blast Radius (B3) + Remediation Simulator (M28 B2)
    assets = list(net_summary.get("assets") or [])
    attack_paths = telemetry.measure(
        "tirad_m19_correlation",
        correlate_attack_paths,
        acl_graph=ad_summary.get("acl_graph"),
        segmentation_edges=net_summary.get("segmentation_edges"),
        findings=all_findings,
        assets=assets,
    )
    attack_paths = propagate_validation_to_attack_paths(attack_paths, all_findings)
    attack_paths = evaluate_path_feasibility(
        attack_paths,
        findings=all_findings,
        compensating_controls=compensating_controls,
        segmentation_report=net_summary.get("segmentation_validation_report"),
    )
    compute_enhanced_blast_radius(attack_paths, ad_data=effective_ad_data, assets=assets)
    link_attack_paths_to_findings(all_findings, attack_paths)
    sim_report = telemetry.measure("remediation_simulator", run_default_remediation_simulations, attack_paths)

    # 8. Business-aware 7-factor risk scoring
    all_findings, risk_summary = score_findings_business_risk(
        all_findings, assets=assets, attack_paths=attack_paths, global_compensating_controls=compensating_controls,
    )

    # 9. Coverage (D3), Benchmarks (D4), Narratives & 4-Horizon Roadmap (E3)
    coverage_report = compute_detection_coverage(
        ad_data=effective_ad_data, snap_data=snap_data, ad_summary=ad_summary,
        net_summary=net_summary, bloodhound_loaded=(bloodhound_path is not None),
    )
    benchmark_report = evaluate_benchmarks(all_findings)
    narratives = build_attack_path_narratives(attack_paths)
    roadmap_4h = build_four_horizon_roadmap(all_findings)
    manual_checklist = build_manual_verification_checklist()

    # 10. Strict 13-field DoD & zero-secret-leak gates
    for f in all_findings:
        ok_dod, missing = validate_finding_dod(f)
        if not ok_dod:
            raise RuntimeError(f"Finding '{f.finding_id}' failed 13-field DoD check: missing {missing}")

    # 11. Content-addressed SHA-256 evidence repository
    ev_repo = EvidenceRepository(out_p / "evidence_repo")
    ev_stats = ev_repo.ingest_findings(all_findings, engagement_id=engagement_id, assessment_mode=assessment_mode)
    ev_manifest = ev_repo.export_manifest(
        out_p / "evidence_manifest.json",
        engagement_id=engagement_id,
        zip_path=(out_p / "evidence_bundle.zip") if export_evidence_zip else None,
    )

    clean_ok, leaks = verify_no_unredacted_secrets([f.to_dict() for f in all_findings])
    if not clean_ok:
        raise RuntimeError(f"Unredacted secret(s) detected prior to export: {leaks}")

    # 12. Write structured M21–M30 JSON & SVG artifacts
    ap_arts = export_attack_path_artifacts(out_p, attack_paths)
    extra_json_files = {
        "validation_summary.json": val_summary,
        "freshness_summary.json": freshness_summary,
        "provenance_ledger.json": provenance_ledger,
        "risk_summary.json": risk_summary,
        "identity_correlation.json": id_corr_report,
        "remediation_simulation.json": sim_report,
        "coverage_report.json": coverage_report,
        "benchmark_report.json": benchmark_report,
        "pentest_narratives.json": narratives,
        "four_horizon_roadmap.json": roadmap_4h,
        "privilege_drift_report.json": ad_summary.get("privilege_drift_report") or {},
        "auth_baseline_dashboard.json": ad_summary.get("auth_baseline_dashboard") or {},
        "segmentation_validation_report.json": net_summary.get("segmentation_validation_report") or {},
        "asset_relationship_model.json": net_summary.get("asset_relationship_model") or {},
    }
    for fname, obj in extra_json_files.items():
        atomic_write_text(out_p / fname, json.dumps(redact_obj(obj), indent=2, sort_keys=True), encoding="utf-8")

    scope_ev = eff_scope.export_audit_evidence(out_p / "scope_audit_evidence.json") if eff_scope is not None else None
    scope_assurance = run_scope_assurance_checks(eff_scope)
    atomic_write_text(out_p / "scope_assurance_report.json", json.dumps(scope_assurance, indent=2, sort_keys=True), encoding="utf-8")

    scope_parts: List[str] = []
    if snapshot_path:
        scope_parts.append(f"snapshot={snapshot_path}")
    if ad_bundle_path:
        scope_parts.append(f"ad_bundle={ad_bundle_path}")
    if nmap_xml_path:
        scope_parts.append(f"nmap={nmap_xml_path}")
    if masscan_path:
        scope_parts.append(f"masscan={masscan_path}")
    if bloodhound_path:
        scope_parts.append(f"bloodhound={bloodhound_path}")
    if target_specs:
        scope_parts.append("targets=" + ",".join(target_specs))
    if domain or dc_host:
        scope_parts.append(f"ad={domain or dc_host}")
    scope_summary = " | ".join(scope_parts) or "offline-assessment"

    report = ScanReport(
        engagement_id=engagement_id,
        scope_summary=scope_summary,
        assessment_mode=assessment_mode,
        tool_version=__version__,
        findings=all_findings,
        assets=redact_obj(assets),
        attack_paths=redact_obj(attack_paths),
        metadata={
            "guardrails_sha256": guardrail_report["sha256"],
            "validation_summary": {k: v for k, v in val_summary.items() if k != "records"},
            "freshness_summary": {k: v for k, v in freshness_summary.items() if k != "stale_items"},
            "risk_summary": risk_summary,
            "coverage_report": coverage_report,
            "benchmark_counts": benchmark_report["counts"],
            "benchmark_report": benchmark_report,
            "auth_baseline_dashboard": ad_summary.get("auth_baseline_dashboard") or {},
            "privilege_drift_report": ad_summary.get("privilege_drift_report") or {},
            "remediation_simulation": sim_report,
            "remediation_simulation_count": sim_report["scenario_count"],
            "pentest_narratives": narratives,
            "four_horizon_roadmap": roadmap_4h,
            "segmentation_validation_report": net_summary.get("segmentation_validation_report") or {},
            "asset_relationship_model": net_summary.get("asset_relationship_model") or {},
            "manual_checklist": manual_checklist,
            "evidence_repository": {**ev_stats, **ev_manifest},
            "provenance_summary": {
                "chain_head_sha256": provenance_ledger["chain_head_sha256"],
                "entry_count": provenance_ledger["entry_count"],
                "derived_findings_count": provenance_ledger["derived_findings_count"],
            },
            "scope_audit": scope_ev,
            "scope_assurance": scope_assurance,
            "secret_redaction_passed": clean_ok,
        },
    )

    # E33: Final internal mathematical & semantic consistency gate prior to report export
    consistency_report = validate_assessment_consistency(report)
    atomic_write_text(out_p / "consistency_report.json", json.dumps(consistency_report, indent=2, sort_keys=True), encoding="utf-8")
    report.metadata["consistency_report"] = consistency_report
    if not consistency_report["passed"]:
        raise RuntimeError(f"TIRad E33 consistency gate failed: {consistency_report['errors']}")

    # D2: Historical comparison vs baseline report
    improvement_report: Optional[Dict[str, Any]] = None
    if baseline_report_path is not None and Path(baseline_report_path).exists():
        base_rep = load_report_json(baseline_report_path)
        improvement_report = compare_assessments(
            report.to_dict(), base_rep, privilege_drift=ad_summary.get("privilege_drift_report")
        )
        (out_p / "posture_improvement_report.json").write_text(json.dumps(improvement_report, indent=2, sort_keys=True), encoding="utf-8")
        report.metadata["posture_improvement_summary"] = improvement_report["counts"]
        report.metadata["posture_improvement_report"] = improvement_report

    # 13. Export reports (HTML/JSON/CSV/SARIF/CEF/optional PDF) & optional SIEM bundle
    report_arts = export_all_reports(report, out_p, formats=formats)
    siem_arts = export_siem_bundle(all_findings, out_p / "siem", engagement_id=engagement_id, cursor_path=out_p / "siem" / "cursor.json") if export_siem else None

    # 14. Persist telemetry + standalone SQLite WAL DB
    perf_summary = telemetry.summary()
    (out_p / "perf_telemetry.json").write_text(json.dumps(perf_summary, indent=2), encoding="utf-8")

    eff_db = Path(db_path) if db_path is not None else (out_p / "tirad.db")
    run_id = record_run(
        eff_db,
        engagement_id=engagement_id,
        scope_summary=scope_summary,
        assessment_mode=assessment_mode,
        tool_version=__version__,
        findings=all_findings,
        assets=assets,
        attack_paths=attack_paths,
        report_sha256=report.content_sha256(),
    )
    _persist_m29_tables(eff_db, run_id, coverage_report, ad_summary.get("privilege_drift_report") or {})

    artifacts: Dict[str, Any] = {
        **report_arts,
        **ap_arts,
        "guardrails_audit": str(out_p / "guardrails_audit.json"),
        "validation_summary_json": str(out_p / "validation_summary.json"),
        "freshness_summary_json": str(out_p / "freshness_summary.json"),
        "risk_summary_json": str(out_p / "risk_summary.json"),
        "coverage_report_json": str(out_p / "coverage_report.json"),
        "benchmark_report_json": str(out_p / "benchmark_report.json"),
        "remediation_simulation_json": str(out_p / "remediation_simulation.json"),
        "privilege_drift_report_json": str(out_p / "privilege_drift_report.json"),
        "auth_baseline_dashboard_json": str(out_p / "auth_baseline_dashboard.json"),
        "pentest_narratives_json": str(out_p / "pentest_narratives.json"),
        "four_horizon_roadmap_json": str(out_p / "four_horizon_roadmap.json"),
        "perf_telemetry_json": str(out_p / "perf_telemetry.json"),
        "provenance_ledger_json": str(out_p / "provenance_ledger.json"),
        "scope_assurance_report_json": str(out_p / "scope_assurance_report.json"),
        "consistency_report_json": str(out_p / "consistency_report.json"),
        "scope_audit_evidence": scope_ev,
        "evidence_manifest": ev_manifest,
        "siem_bundle": siem_arts,
        "posture_improvement_report": str(out_p / "posture_improvement_report.json") if improvement_report else None,
        "db_path": str(eff_db),
        "db_run_id": run_id,
        "secret_redaction_passed": clean_ok,
    }

    if seal_workspace:
        artifacts["seal"] = seal_output_directory(out_p, engagement_id=engagement_id, hmac_key=seal_hmac_key)

    return report, artifacts
