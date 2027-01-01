"""FastAPI backend for TIRshield — REST API, SSE live stream, reporting, and minimalist UI."""

from __future__ import annotations

import asyncio
import json
import shutil
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from tirshield import APP_NAME, APP_VERSION
from tirshield.adapters.registry import AdapterRegistry, create_default_registry
from tirshield.catalog import PHASES, TOOL_CATALOG, build_synchronized_workflow_plan
from tirshield.config import DEFAULT_ENGINE_FOLDERS, Settings
from tirshield.models import (
    ArtifactRecord,
    CreateEngagementRequest,
    CreateRunRequest,
    RoutePreviewRequest,
    UpdateEngagementRequest,
    UpdateFindingRequest,
    ValidatePathRequest,
    WorkflowPlanRequest,
)
import httpx
from tirshield.orchestrator import OrchestrationEngine
from tirshield.reporting import (
    build_report_bundle,
    compute_run_diff,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    render_sarif_report,
    write_pdf_report,
)
from tirshield.router import build_routing_plan, detect_artifact_kind
from tirshield.security import ensure_within_dir, sanitize_filename, sha256_file
from tirshield.storage import TIRshieldStorage

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_DIR = WEB_DIR / "static"
TEMPLATES_DIR = WEB_DIR / "templates"


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    cfg.ensure_dirs()
    storage = TIRshieldStorage(cfg.db_path, cfg.audit_log_path)
    registry: AdapterRegistry = create_default_registry(cfg)
    orchestrator = OrchestrationEngine(cfg, storage, registry)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # Ensure at least one default workspace exists on fresh start
        if not storage.list_engagements():
            storage.create_engagement(
                name="Default Assessment Workspace",
                client="Authorized Client",
                scope_summary="Drop artifacts or enter a scope to begin.",
                offline_mode=cfg.offline_default,
            )
        yield

    app = FastAPI(
        title=APP_NAME,
        version=APP_VERSION,
        description="Unified orchestration engine, adapter layer, and reporting platform for 15 TIR engines.",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.storage = storage
    app.state.registry = registry
    app.state.orchestrator = orchestrator

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self';",
        )
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html_path = TEMPLATES_DIR / "index.html"
        return HTMLResponse(html_path.read_text(encoding="utf-8"))

    # --- System & Health ---
    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        chain_ok, entries = storage.verify_audit_chain()
        return {
            "status": "ok",
            "app": APP_NAME,
            "version": APP_VERSION,
            "offline_default": cfg.offline_default,
            "audit_chain_valid": chain_ok,
            "audit_entries": entries,
            "engine_count": len(DEFAULT_ENGINE_FOLDERS),
        }

    @app.get("/api/engines")
    def api_engines() -> dict[str, Any]:
        health_list = registry.doctor_all()
        ready_count = sum(1 for h in health_list if h.available)
        return {
            "ready_count": ready_count,
            "total_count": len(health_list),
            "engines": [h.model_dump() for h in health_list],
        }

    @app.get("/api/tools/catalog")
    def api_tools_catalog() -> dict[str, Any]:
        health_map = {h.engine_id: h.model_dump() for h in registry.doctor_all()}
        tools = []
        for tool in TOOL_CATALOG:
            item = dict(tool)
            item["health"] = health_map.get(tool["engine_id"])
            tools.append(item)
        return {
            "phases": PHASES,
            "tools": tools,
            "ready_count": sum(1 for h in health_map.values() if h["available"]),
            "total_count": len(tools),
        }

    @app.get("/api/ollama/models")
    async def api_ollama_models() -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=2.0, trust_env=False) as client:
                resp = await client.get(f"{cfg.ollama_url}/api/tags")
                if resp.status_code == 200:
                    data = resp.json()
                    models = [str(m.get("name")) for m in (data.get("models") or []) if m.get("name")]
                    return {"online": True, "default_model": cfg.ollama_model, "models": models}
        except Exception:
            pass
        return {"online": False, "default_model": cfg.ollama_model, "models": []}

    @app.post("/api/validate-path")
    def api_validate_path(req: ValidatePathRequest) -> dict[str, Any]:
        raw = req.path.strip().strip('"')
        p = Path(raw).expanduser()
        if not p.exists():
            return {"exists": False, "path": raw, "message": "Path does not exist on this machine."}
        resolved = p.resolve()
        is_dir = resolved.is_dir()
        is_file = resolved.is_file()
        if req.expect == "file" and not is_file:
            return {"exists": True, "valid": False, "kind": "dir" if is_dir else "other", "path": str(resolved), "message": "Expected a file path, got a directory."}
        if req.expect == "dir" and not is_dir:
            return {"exists": True, "valid": False, "kind": "file" if is_file else "other", "path": str(resolved), "message": "Expected a directory path, got a file."}
        out: dict[str, Any] = {
            "exists": True,
            "valid": True,
            "kind": "dir" if is_dir else "file",
            "path": str(resolved),
            "name": resolved.name,
        }
        if is_file:
            out["size_bytes"] = resolved.stat().st_size
            if out["size_bytes"] <= 200 * 1024 * 1024:
                out["sha256"] = sha256_file(resolved)
        return out

    @app.post("/api/workflow/plan")
    def api_workflow_plan(req: WorkflowPlanRequest) -> dict[str, Any]:
        return build_synchronized_workflow_plan(
            req.engine_ids,
            include_llm_synthesis=req.include_llm_synthesis,
        )

    # --- Engagements ---
    @app.get("/api/engagements")
    def list_engagements() -> list[dict[str, Any]]:
        return storage.list_engagements()

    @app.post("/api/engagements", status_code=201)
    def create_engagement(req: CreateEngagementRequest) -> dict[str, Any]:
        rec = storage.create_engagement(
            name=req.name,
            client=req.client,
            scope_summary=req.scope_summary,
            authorized=req.authorized,
            auth_reference=req.auth_reference,
            offline_mode=req.offline_mode,
        )
        return rec.model_dump()

    @app.get("/api/engagements/{engagement_id}")
    def get_engagement(engagement_id: str) -> dict[str, Any]:
        eng = storage.get_engagement(engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        runs = storage.list_runs(engagement_id)
        runs_with_jobs = []
        for r in runs:
            d = r.model_dump()
            d["jobs"] = [j.model_dump() for j in storage.list_jobs(r.id)]
            runs_with_jobs.append(d)
        artifacts = [a.model_dump() for a in storage.list_artifacts(engagement_id)]
        findings = storage.list_findings(engagement_id)
        return {
            "engagement": eng.model_dump(),
            "artifacts": artifacts,
            "runs": runs_with_jobs,
            "findings": [f.model_dump() for f in findings],
            "severity_counts": storage.severity_breakdown(findings),
        }

    @app.patch("/api/engagements/{engagement_id}")
    def update_engagement(engagement_id: str, req: UpdateEngagementRequest) -> dict[str, Any]:
        updated = storage.update_engagement(engagement_id, **req.model_dump(exclude_none=True))
        if not updated:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        return updated.model_dump()

    @app.delete("/api/engagements/{engagement_id}")
    def delete_engagement(
        engagement_id: str,
        delete_files: bool = Query(default=True),
    ) -> dict[str, bool]:
        if not storage.delete_engagement(engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        files_deleted = False
        if delete_files:
            try:
                base_dir = cfg.engagements_dir.resolve()
                eng_dir = ensure_within_dir(base_dir, base_dir / engagement_id)
                if eng_dir.parent == base_dir and eng_dir.is_dir():
                    shutil.rmtree(eng_dir)
                    files_deleted = True
            except (OSError, ValueError):
                files_deleted = False
        return {"deleted": True, "files_deleted": files_deleted}

    @app.get("/api/engagements/{engagement_id}/runs/diff")
    def diff_runs(
        engagement_id: str,
        base_run_id: str = Query(..., description="Baseline run ID"),
        target_run_id: str = Query(..., description="Comparison run ID"),
    ) -> dict[str, Any]:
        from tirshield.normalizer import normalize_report_file

        if not storage.get_engagement(engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        runs = {r.id: r for r in storage.list_runs(engagement_id)}
        base_run = runs.get(base_run_id)
        target_run = runs.get(target_run_id)
        if not base_run or not target_run:
            raise HTTPException(status_code=404, detail="One or both run IDs not found in this engagement.")

        def _load_run_snapshot(rid: str, jobs_list: list[Any]) -> list[Any]:
            snaps: list[Any] = []
            seen_files: set[str] = set()
            for jb in jobs_list:
                for rp in jb.report_paths or []:
                    if str(rp).lower().endswith(".json") and str(rp) not in seen_files and Path(rp).is_file():
                        seen_files.add(str(rp))
                        try:
                            snaps.extend(
                                normalize_report_file(
                                    jb.engine_id,
                                    Path(rp),
                                    engagement_id=engagement_id,
                                    run_id=rid,
                                    job_id=jb.id,
                                )
                            )
                        except Exception:
                            continue
            return snaps if snaps else storage.list_findings(engagement_id, run_id=rid)

        b_jobs = storage.list_jobs(base_run_id)
        t_jobs = storage.list_jobs(target_run_id)
        return compute_run_diff(
            base_run,
            target_run,
            _load_run_snapshot(base_run_id, b_jobs),
            _load_run_snapshot(target_run_id, t_jobs),
            b_jobs,
            t_jobs,
        )

    # --- Artifact Upload ---
    @app.post("/api/engagements/{engagement_id}/artifacts", status_code=201)
    async def upload_artifact(engagement_id: str, file: UploadFile = File(...)) -> dict[str, Any]:
        if not storage.get_engagement(engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        safe_name = sanitize_filename(file.filename or "artifact.bin")
        art_id = f"ART-{uuid.uuid4().hex[:8].upper()}"
        upload_dir = ensure_within_dir(cfg.engagements_dir, cfg.engagements_dir / engagement_id / "uploads")
        upload_dir.mkdir(parents=True, exist_ok=True)
        dest = ensure_within_dir(upload_dir, upload_dir / f"{art_id}_{safe_name}")

        max_bytes = cfg.max_upload_mb * 1024 * 1024
        size = 0
        with dest.open("wb") as fh:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    fh.close()
                    dest.unlink(missing_ok=True)
                    raise HTTPException(status_code=413, detail=f"Artifact exceeds {cfg.max_upload_mb}MB limit.")
                fh.write(chunk)

        digest = sha256_file(dest)
        kind = detect_artifact_kind(dest)
        rec = ArtifactRecord(
            id=art_id,
            engagement_id=engagement_id,
            original_name=safe_name,
            stored_path=str(dest),
            extension=dest.suffix.lower(),
            size_bytes=size,
            sha256=digest,
            detected_kind=kind,
        )
        storage.add_artifact(rec)
        return rec.model_dump()

    # --- Smart Routing Preview ---
    @app.post("/api/engagements/{engagement_id}/route")
    def preview_route(engagement_id: str, req: RoutePreviewRequest) -> dict[str, Any]:
        if not storage.get_engagement(engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        artifacts = storage.get_artifacts_by_ids(engagement_id, req.artifact_ids)
        plan = build_routing_plan(
            req.prompt,
            artifacts,
            offline_mode=req.offline_mode,
            authorized=req.authorized,
        )
        return plan.model_dump()

    # --- Orchestrated Runs & SSE Live Updates ---
    @app.post("/api/engagements/{engagement_id}/runs", status_code=202)
    async def create_run(engagement_id: str, req: CreateRunRequest) -> dict[str, Any]:
        if not storage.get_engagement(engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        artifacts = storage.get_artifacts_by_ids(engagement_id, req.artifact_ids)
        if not req.prompt.strip() and not artifacts and not req.engine_ids:
            raise HTTPException(status_code=400, detail="Enter a target scope/prompt or attach an artifact.")
        run, jobs, plan = orchestrator.prepare_run(
            engagement_id=engagement_id,
            prompt=req.prompt,
            artifacts=artifacts,
            engine_ids=req.engine_ids,
            offline_mode=req.offline_mode,
            authorized=req.authorized,
            include_llm_synthesis=req.include_llm_synthesis,
            engine_params=req.engine_params,
        )
        orchestrator.start_run_background(run, jobs, plan, artifacts, req.engine_params)
        data = run.model_dump()
        data["jobs"] = [j.model_dump() for j in jobs]
        return data

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        run = storage.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found.")
        data = run.model_dump()
        data["jobs"] = [j.model_dump() for j in storage.list_jobs(run_id)]
        data["findings"] = [f.model_dump() for f in storage.list_findings(run.engagement_id, run_id=run_id)]
        return data

    @app.post("/api/runs/{run_id}/cancel")
    def cancel_run(run_id: str) -> dict[str, Any]:
        ok = orchestrator.cancel_run(run_id)
        return {"run_id": run_id, "cancel_requested": ok}

    @app.get("/api/runs/{run_id}/stream")
    async def stream_run(run_id: str):
        run = storage.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Run not found.")

        async def event_gen():
            q = orchestrator.subscribe(run_id)
            try:
                # Immediately emit current snapshot
                snapshot = run.model_dump()
                snapshot["jobs"] = [j.model_dump() for j in storage.list_jobs(run_id)]
                yield f"event: snapshot\ndata: {json.dumps(snapshot)}\n\n"
                if snapshot["status"] in {"completed", "partial", "failed", "cancelled"}:
                    return
                while True:
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    yield f"event: {msg['event']}\ndata: {json.dumps(msg['data'])}\n\n"
                    if msg["event"] == "run_completed":
                        return
            finally:
                orchestrator.unsubscribe(run_id, q)

        return StreamingResponse(event_gen(), media_type="text/event-stream")

    # --- Unified Findings & Triage ---
    @app.get("/api/engagements/{engagement_id}/findings")
    def list_findings(
        engagement_id: str,
        severity: str | None = Query(default=None),
        engine_id: str | None = Query(default=None),
        status: str | None = Query(default=None),
    ) -> dict[str, Any]:
        if not storage.get_engagement(engagement_id):
            raise HTTPException(status_code=404, detail="Engagement not found.")
        findings = storage.list_findings(engagement_id, severity=severity, engine_id=engine_id, status=status)
        return {
            "total": len(findings),
            "severity_counts": storage.severity_breakdown(findings),
            "findings": [f.model_dump() for f in findings],
        }

    @app.patch("/api/engagements/{engagement_id}/findings/{uid}")
    def triage_finding(engagement_id: str, uid: str, req: UpdateFindingRequest) -> dict[str, Any]:
        updated = storage.update_finding_status(engagement_id, uid, req.status, req.analyst_note)
        if not updated:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return updated.model_dump()

    # --- Unified Report Export ---
    @app.get("/api/engagements/{engagement_id}/report")
    def export_report(
        engagement_id: str,
        format: str = Query(default="html", pattern="^(html|pdf|json|sarif|csv|md)$"),
        inline: bool = Query(default=False),
    ):
        eng = storage.get_engagement(engagement_id)
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found.")
        runs = storage.list_runs(engagement_id)
        jobs = []
        for r in runs:
            jobs.extend(storage.list_jobs(r.id))
        findings = storage.list_findings(engagement_id)
        bundle = build_report_bundle(eng, runs, jobs, findings)
        stem = sanitize_filename(f"TIRshield_{eng.id}_{eng.name}", f"TIRshield_{eng.id}")
        storage.append_audit("report_exported", {"engagement_id": engagement_id, "format": format, "seal": bundle["provenance_sha256"]})

        if format == "json":
            return JSONResponse(
                bundle,
                headers={"Content-Disposition": f'attachment; filename="{stem}.json"'},
            )
        if format == "sarif":
            return JSONResponse(
                render_sarif_report(bundle),
                headers={"Content-Disposition": f'attachment; filename="{stem}.sarif"'},
            )
        if format == "csv":
            return PlainTextResponse(
                render_csv_report(bundle),
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{stem}.csv"'},
            )
        if format == "md":
            return PlainTextResponse(
                render_markdown_report(bundle),
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{stem}.md"'},
            )
        html_doc = render_html_report(bundle)
        if format == "html":
            disp = "inline" if inline else "attachment"
            return HTMLResponse(
                html_doc,
                headers={"Content-Disposition": f'{disp}; filename="{stem}.html"'},
            )
        pdf_path = cfg.reports_dir / f"{stem}.pdf"
        try:
            write_pdf_report(html_doc, pdf_path)
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return FileResponse(str(pdf_path), media_type="application/pdf", filename=f"{stem}.pdf")

    @app.get("/api/runs/{run_id}/jobs/{job_id}/report/{idx}")
    def download_native_job_report(run_id: str, job_id: str, idx: int, inline: bool = Query(default=False)):
        jobs = storage.list_jobs(run_id)
        job = next((j for j in jobs if j.id == job_id), None)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found.")
        if idx < 0 or idx >= len(job.report_paths):
            raise HTTPException(status_code=404, detail="Report file index not found.")
        candidate = Path(job.report_paths[idx]).resolve()
        try:
            safe_path = ensure_within_dir(cfg.engagements_dir.resolve(), candidate)
        except ValueError as exc:
            raise HTTPException(status_code=403, detail="Report path outside engagements directory.") from exc
        if not safe_path.is_file():
            raise HTTPException(status_code=404, detail="Native report file no longer exists on disk.")
        ext = safe_path.suffix.lower()
        media_map = {
            ".html": "text/html; charset=utf-8",
            ".pdf": "application/pdf",
            ".json": "application/json",
            ".sarif": "application/json",
            ".csv": "text/csv; charset=utf-8",
            ".md": "text/markdown; charset=utf-8",
        }
        disp = "inline" if (inline and ext in {".html", ".pdf"}) else "attachment"
        return FileResponse(
            str(safe_path),
            media_type=media_map.get(ext, "application/octet-stream"),
            headers={"Content-Disposition": f'{disp}; filename="{safe_path.name}"'},
        )

    return app


app = create_app()
