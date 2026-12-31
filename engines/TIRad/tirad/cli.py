from __future__ import annotations

"""TIRad v1.0.0 Standalone CLI Entrypoint (M1–M30)."""

import argparse
import json
import os
from pathlib import Path
from typing import List, Optional

from tirad import __version__
from tirad.core.database import db_stats, init_db
from tirad.core.doctor import format_doctor_text, run_doctor
from tirad.core.guardrails import verify_guardrails
from tirad.core.plugins import build_default_plugin_registry
from tirad.core.scope import ScopeEngine
from tirad.core.validation import DEFAULT_MAX_EVIDENCE_AGE_DAYS
from tirad.engine import run_assessment
from tirad.reporting.exporter import verify_workspace_seal


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tirad",
        description=(
            "TIRad v1.0.0 — Standalone, read-only assumed-breach Internal Network "
            "& Active Directory Security Assessment tool (M1–M30)."
        ),
    )
    parser.add_argument("--version", action="store_true", help="Print TIRad version and exit")
    parser.add_argument("--doctor", action="store_true", help="Run comprehensive self-test & environment diagnostics")
    parser.add_argument("--json", action="store_true", help="Emit JSON output for --doctor / --list-plugins")
    parser.add_argument("--list-plugins", action="store_true", help="List registered M21–M30 logical plugins and capabilities")
    parser.add_argument("--check-guardrails", action="store_true", help="Run AST safety guardrail self-audit (GR-001..GR-007)")
    parser.add_argument("--scope-file", type=Path, default=None, help="Path to scope file (supports ! / exclude: / deny: rules)")
    parser.add_argument("--allow", action="append", default=[], help="Allowed CIDR, IP, IP range, or hostname wildcard (repeatable)")
    parser.add_argument("--deny", action="append", default=[], help="Excluded CIDR, IP, IP range, or hostname wildcard (always overrides allow)")
    parser.add_argument("--check-targets", nargs="+", default=[], help="Validate targets against configured scope without sending packets")
    parser.add_argument("--resolve-dns", action="store_true", help="Enable DNS resolution re-validation during --check-targets")
    parser.add_argument("--init-db", type=Path, default=None, help="Initialize standalone SQLite WAL database and print stats")
    parser.add_argument("--evidence-out", type=Path, default=None, help="Write SHA-256-hashed JSON evidence artifact for utility commands")

    # Assessment inputs & M21–M30 options
    parser.add_argument("--snapshot", type=Path, default=None, help="Combined offline AD + Internal Network JSON snapshot")
    parser.add_argument("--ad-bundle", type=Path, default=None, help="Offline AD snapshot JSON file or directory containing ad_snapshot.json")
    parser.add_argument("--baseline-ad", type=Path, default=None, help="Previous AD snapshot JSON for privilege drift & ADCS template diff")
    parser.add_argument("--baseline-report", type=Path, default=None, help="Previous tirad_report.json for Security Posture Improvement Report")
    parser.add_argument("--nmap-xml", type=Path, default=None, help="Import Nmap XML (-oX) discovery results")
    parser.add_argument("--masscan", type=Path, default=None, help="Import Masscan (-oJ JSON or -oL list) results")
    parser.add_argument("--bloodhound", type=Path, default=None, help="Import SharpHound v4/v5 JSON file, directory, or ZIP")
    parser.add_argument("--subnet", action="append", default=[], help="Target CIDR/IP/hostname for scope-gated discovery (repeatable)")
    parser.add_argument("--dc-host", default=None, help="Domain Controller host for scope-gated read-only LDAP check")
    parser.add_argument("--domain", default=None, help="Target AD domain name")
    parser.add_argument("--sysvol-dir", type=Path, default=None, help="Offline SYSVOL directory for read-only GPO/cpassword presence checks")
    parser.add_argument("--engagement-id", default="TIRAD-ENG-001", help="Engagement identifier")
    parser.add_argument("--output", type=Path, default=Path("tirad_out"), help="Output directory for reports, SVGs, evidence, and SQLite DB")
    parser.add_argument("--db", type=Path, default=None, help="SQLite WAL DB path (defaults to <output>/tirad.db)")
    parser.add_argument("--format", dest="formats", default="all", help="Comma-separated formats: all,html,json,csv,sarif,cef,pdf")
    parser.add_argument("--evidence-max-age-days", type=int, default=DEFAULT_MAX_EVIDENCE_AGE_DAYS, help="Max evidence age before staleness downgrade")
    parser.add_argument("--user-inactive-days", type=int, default=90, help="Configurable user inactivity threshold (days)")
    parser.add_argument("--computer-stale-days", type=int, default=90, help="Configurable computer staleness threshold (days)")
    parser.add_argument("--service-unused-days", type=int, default=180, help="Configurable service-account inactivity threshold (days)")
    parser.add_argument("--compensating-control", action="append", default=[], help="Compensating control applied globally (bounded 35%% max reduction)")
    parser.add_argument("--export-evidence-zip", action="store_true", help="Bundle hashed evidence repository as evidence_bundle.zip")
    parser.add_argument("--export-siem", action="store_true", help="Export Splunk HEC, Sentinel, Elastic ECS & Syslog RFC 5424 incremental SIEM bundle")
    parser.add_argument("--no-live-probes", action="store_true", help="Disable live service fallback probes (strict offline mode)")
    parser.add_argument("--seal", action="store_true", help="Seal output workspace with SHA-256 (and optional HMAC) seal_manifest.json")
    parser.add_argument("--seal-key-env", default=None, help="Environment variable holding optional HMAC key for sealing/verification")
    parser.add_argument("--verify-seal", type=Path, default=None, help="Verify cryptographic seal_manifest.json inside target directory")
    parser.add_argument("--require-hmac", action="store_true", help="Fail closed during --verify-seal if manifest lacks HMAC signature")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    hmac_key = os.environ.get(args.seal_key_env) if args.seal_key_env else None
    if args.seal_key_env and not hmac_key:
        print(json.dumps({"error": f"Environment variable '{args.seal_key_env}' is empty or unset."}, indent=2))
        return 2

    if args.version:
        print(f"TIRad v{__version__}")
        return 0

    if args.doctor:
        doc = run_doctor(output_dir=args.output if args.output != Path("tirad_out") else None, scope_file=args.scope_file, db_path=args.db)
        print(json.dumps(doc, indent=2) if args.json else format_doctor_text(doc))
        return 0 if doc["overall_healthy"] else 2

    if args.list_plugins:
        reg = build_default_plugin_registry()
        caps = reg.discover_capabilities()
        if args.json:
            print(json.dumps({"capabilities": caps, "health": reg.check_health()}, indent=2))
        else:
            for cap, pids in sorted(caps.items()):
                print(f"  {cap}: {', '.join(pids)}")
        return 0

    if args.check_guardrails:
        rep = verify_guardrails(out_path=args.evidence_out)
        print(json.dumps({
            "passed": rep["passed"],
            "violation_count": rep["violation_count"],
            "sha256": rep["sha256"],
            "evidence_path": str(args.evidence_out) if args.evidence_out else None,
        }, indent=2))
        return 0 if rep["passed"] else 2

    if args.init_db is not None:
        schema_ver = init_db(args.init_db)
        print(json.dumps({"schema_version": schema_ver, **db_stats(args.init_db)}, indent=2))
        return 0

    if args.verify_seal is not None:
        ok, errs = verify_workspace_seal(args.verify_seal, hmac_key=hmac_key, require_hmac=args.require_hmac)
        print(json.dumps({"directory": str(args.verify_seal), "verified": ok, "errors": errs}, indent=2))
        return 0 if ok else 2

    if args.check_targets:
        base = ScopeEngine(args.scope_file) if args.scope_file else None
        engine = ScopeEngine.merged(base, allowlist=args.allow or None, denylist=args.deny or None)
        if engine is None:
            print(json.dumps({"error": "No scope configured; failing closed.", "blocked": args.check_targets}, indent=2))
            return 2
        results = [engine.evaluate(t, resolve_dns=args.resolve_dns, caller="cli.check_targets").to_dict() for t in args.check_targets]
        ev_meta = engine.export_audit_evidence(args.evidence_out) if args.evidence_out else None
        print(json.dumps({"results": results, "summary": engine.audit_summary(), "evidence": ev_meta}, indent=2))
        return 0 if all(r["allowed"] for r in results) else 1

    has_assessment_input = bool(
        args.snapshot or args.ad_bundle or args.nmap_xml or args.masscan or args.bloodhound
        or args.subnet or args.dc_host or args.domain or args.sysvol_dir
    )
    if has_assessment_input:
        fmt_list = [x.strip().lower() for x in str(args.formats or "all").split(",") if x.strip()]
        report, artifacts = run_assessment(
            engagement_id=args.engagement_id,
            out_dir=args.output,
            snapshot_path=args.snapshot,
            ad_bundle_path=args.ad_bundle,
            baseline_ad_path=args.baseline_ad,
            baseline_report_path=args.baseline_report,
            nmap_xml_path=args.nmap_xml,
            masscan_path=args.masscan,
            bloodhound_path=args.bloodhound,
            target_specs=args.subnet,
            dc_host=args.dc_host,
            domain=args.domain,
            sysvol_dir=args.sysvol_dir,
            scope_file=args.scope_file,
            allowlist=args.allow or None,
            denylist=args.deny or None,
            db_path=args.db,
            evidence_max_age_days=args.evidence_max_age_days,
            compensating_controls=args.compensating_control or None,
            export_evidence_zip=args.export_evidence_zip,
            export_siem=args.export_siem,
            seal_workspace=args.seal,
            seal_hmac_key=hmac_key,
            enable_live_service_probes=not args.no_live_probes,
            formats=fmt_list,
            user_inactive_days=args.user_inactive_days,
            computer_stale_days=args.computer_stale_days,
            service_unused_days=args.service_unused_days,
        )
        print(json.dumps({
            "engagement_id": report.engagement_id,
            "summary": report.summary_counts(),
            "tier0_attack_path_count": report.attack_paths.get("tier0_path_count", 0),
            "feasibility_summary": report.attack_paths.get("feasibility_summary"),
            "coverage_score_pct": (report.metadata.get("coverage_report") or {}).get("coverage_score_pct"),
            "max_risk_10": (report.metadata.get("risk_summary") or {}).get("max_risk_10", 0.0),
            "secret_redaction_passed": artifacts["secret_redaction_passed"],
            "artifacts": {
                k: artifacts.get(k)
                for k in (
                    "report_html", "report_json", "report_csv", "report_sarif", "report_cef",
                    "report_pdf", "pdf_status", "attack_paths_json", "coverage_report_json",
                    "remediation_simulation_json", "siem_bundle", "posture_improvement_report",
                    "db_path", "seal",
                )
                if artifacts.get(k) is not None
            },
        }, indent=2))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
