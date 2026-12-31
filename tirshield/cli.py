"""CLI entry point for TIRshield (`tirshield serve`, `tirshield doctor`, `tirshield route`, `tirshield run`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from tirshield import APP_NAME, APP_VERSION
from tirshield.adapters.registry import create_default_registry
from tirshield.config import Settings
from tirshield.models import ArtifactRecord
from tirshield.orchestrator import OrchestrationEngine
from tirshield.reporting import (
    build_report_bundle,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    render_sarif_report,
    write_pdf_report,
)
from tirshield.router import build_routing_plan, detect_artifact_kind
from tirshield.security import sha256_file
from tirshield.storage import TIRshieldStorage


def _build_artifact_records(paths: list[str], engagement_id: str) -> list[ArtifactRecord]:
    out: list[ArtifactRecord] = []
    for idx, raw in enumerate(paths, start=1):
        p = Path(raw).expanduser().resolve()
        if not p.exists() or not p.is_file():
            raise FileNotFoundError(f"Artifact not found: {p}")
        out.append(
            ArtifactRecord(
                id=f"CLI-ART-{idx}",
                engagement_id=engagement_id,
                original_name=p.name,
                stored_path=str(p),
                extension=p.suffix.lower(),
                size_bytes=p.stat().st_size,
                sha256=sha256_file(p),
                detected_kind=detect_artifact_kind(p),
            )
        )
    return out


def cmd_doctor(args: argparse.Namespace) -> int:
    settings = Settings()
    registry = create_default_registry(settings)
    health = registry.doctor_all()
    if args.json:
        print(json.dumps([h.model_dump() for h in health], indent=2))
        return 0
    ready = sum(1 for h in health if h.available)
    print(f"{APP_NAME} v{APP_VERSION} — Engine Health ({ready}/{len(health)} available)")
    print("-" * 92)
    for h in health:
        flag = "OK  " if h.available else "WARN"
        print(f"[{flag}] {h.engine_id:<12} | {h.status.value:<16} | {h.display_name:<32} | {h.details}")
        if h.remediation:
            print(f"       -> {h.remediation}")
    return 0


def cmd_route(args: argparse.Namespace) -> int:
    arts = _build_artifact_records(args.artifact, "PREVIEW")
    plan = build_routing_plan(args.prompt, arts, offline_mode=not args.online, authorized=args.authorized)
    if args.json:
        print(json.dumps(plan.model_dump(), indent=2))
        return 0
    print(f"{APP_NAME} Routing Plan ({len(plan.decisions)} engine(s))")
    print(f"Note: {plan.planner_note}")
    for d in plan.decisions:
        print(f"  - {d.engine_id:<12} ({d.confidence:.2f}) {d.display_name}: {'; '.join(d.reasons)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    settings = Settings()
    settings.ensure_dirs()
    storage = TIRshieldStorage(settings.db_path, settings.audit_log_path)
    registry = create_default_registry(settings)
    orchestrator = OrchestrationEngine(settings, storage, registry)

    eng = storage.create_engagement(
        name=args.name,
        client=args.client,
        authorized=args.authorized,
        offline_mode=not args.online,
    )
    arts = _build_artifact_records(args.artifact, eng.id)
    for a in arts:
        storage.add_artifact(a)
    engine_ids = [e.strip() for e in args.engines.split(",") if e.strip()] if args.engines else None
    run, jobs, plan = orchestrator.prepare_run(
        engagement_id=eng.id,
        prompt=args.prompt,
        artifacts=arts,
        engine_ids=engine_ids,
        offline_mode=not args.online,
        authorized=args.authorized,
    )
    final_run = asyncio.run(orchestrator.execute_run(run, jobs, plan, arts))
    final_jobs = storage.list_jobs(final_run.id)
    findings = storage.list_findings(eng.id)
    bundle = build_report_bundle(eng, [final_run], final_jobs, findings)

    if args.out:
        out_path = Path(args.out).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fmt = args.format
        if fmt == "json":
            out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        elif fmt == "sarif":
            out_path.write_text(json.dumps(render_sarif_report(bundle), indent=2), encoding="utf-8")
        elif fmt == "csv":
            out_path.write_text(render_csv_report(bundle), encoding="utf-8")
        elif fmt == "md":
            out_path.write_text(render_markdown_report(bundle), encoding="utf-8")
        elif fmt == "pdf":
            write_pdf_report(render_html_report(bundle), out_path)
        else:
            out_path.write_text(render_html_report(bundle), encoding="utf-8")
        print(f"Report written: {out_path}")

    print(f"Run {final_run.id} status={final_run.status.value} findings={final_run.total_findings} seal={bundle['provenance_sha256'][:16]}...")
    return 0 if final_run.status.value in {"completed", "partial"} else 1


def cmd_show(args: argparse.Namespace) -> int:
    settings = Settings()
    storage = TIRshieldStorage(settings.db_path, settings.audit_log_path)
    target_uid = args.finding_id.strip()
    matches = []
    for eng in storage.list_engagements():
        for f in storage.list_findings(eng["id"]):
            if f.uid == target_uid or f.engine_finding_id == target_uid:
                matches.append(f)
    if not matches:
        print(f"Finding not found: {target_uid}", file=sys.stderr)
        return 1
    f = matches[0]
    if args.json:
        print(json.dumps(f.model_dump(mode="json"), indent=2))
        return 0
    print(f"[{f.severity.value}] {f.title} ({f.uid})")
    print(f"Engine: {f.engine_id} | Rule: {f.engine_finding_id} | Status: {f.status.value} | Confidence: {f.confidence or 'N/A'}")
    print(f"Asset: {f.asset} | Location: {f.location}")
    if f.evidence:
        print("\n--- Evidence (Redacted) ---")
        print(f.evidence)
    if f.remediation:
        print("\n--- Remediation ---")
        print(f.remediation)
    if f.remediation_example:
        print("\n--- Secure Code Example ---")
        print(f.remediation_example)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings = Settings(host=args.host, port=args.port)
    from tirshield.app import create_app

    fastapi_app = create_app(settings)
    print(f"{APP_NAME} v{APP_VERSION} running at http://{args.host}:{args.port} (offline-first, local-only)")
    uvicorn.run(fastapi_app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="tirshield", description=f"{APP_NAME} v{APP_VERSION} CLI")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} v{APP_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="Inspect health of all 11 isolated engines.")
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=cmd_doctor)

    p_route = sub.add_parser("route", help="Preview smart routing without executing scans.")
    p_route.add_argument("prompt", nargs="?", default="")
    p_route.add_argument("--artifact", action="append", default=[])
    p_route.add_argument("--online", action="store_true")
    p_route.add_argument("--authorized", action="store_true")
    p_route.add_argument("--json", action="store_true")
    p_route.set_defaults(func=cmd_route)

    p_run = sub.add_parser("run", help="Create an engagement, route, execute engines, and export a report.")
    p_run.add_argument("prompt", nargs="?", default="")
    p_run.add_argument("--name", default="CLI Engagement")
    p_run.add_argument("--client", default="Authorized Client")
    p_run.add_argument("--artifact", action="append", default=[])
    p_run.add_argument("--engines", default="", help="Comma-separated engine IDs to override routing.")
    p_run.add_argument("--online", action="store_true")
    p_run.add_argument("--authorized", action="store_true")
    p_run.add_argument("--format", choices=("html", "pdf", "json", "sarif", "csv", "md"), default="html")
    p_run.add_argument("--out", default="")
    p_run.set_defaults(func=cmd_run)

    p_show = sub.add_parser("show", help="Safely display a stored finding by UID without shell execution.")
    p_show.add_argument("finding_id", help="Finding UID (or rule ID) to inspect.")
    p_show.add_argument("--json", action="store_true")
    p_show.set_defaults(func=cmd_show)

    p_srv = sub.add_parser("serve", help="Start the unified TIRshield single-input web portal.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8800)
    p_srv.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
