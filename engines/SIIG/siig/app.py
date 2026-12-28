"""Lightweight FastAPI web UI, scan API, and monitor endpoints for SIIG."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, ConfigDict

from siig import APP_FULL_NAME, __version__
from siig.config import SIIGSettings, get_settings
from siig.doctor import run_doctor
from siig.monitor import MonitorStore, create_monitor_config, run_monitor_check
from siig.normalizer import async_build_target_input
from siig.orchestrator import run_scan
from siig.reporter import export_html_report, export_json_report, render_html_report
from siig.schemas import AdapterStatus, ScanReport, ScanRequest

TEMPLATES_DIR: Path = Path(__file__).resolve().parent / "templates"


class MonitorCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    phone: str | None = None
    email: str | None = None
    domain: str | None = None
    company_name: str | None = None
    cin: str | None = None
    gstin: str | None = None
    usernames: list[str] = []
    region: str = "IN"
    interval_hours: int = 24


@dataclass
class _ScanJob:
    scan_id: str
    status: Literal["running", "completed", "error"] = "running"
    tool_statuses: dict[str, AdapterStatus] = field(default_factory=dict)
    report: ScanReport | None = None
    error: str | None = None
    task: asyncio.Task[None] | None = None


def _parse_scan_uuid(scan_id: str) -> str:
    try:
        return str(uuid.UUID(scan_id))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid scan ID format.") from exc


def create_app(settings: SIIGSettings | None = None) -> FastAPI:
    """Create a configured SIIG FastAPI application instance."""
    cfg = settings or get_settings()
    jinja_env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=True,
    )
    jobs: OrderedDict[str, _ScanJob] = OrderedDict()

    api = FastAPI(
        title=APP_FULL_NAME,
        version=__version__,
        description="Clean-room person & organization OSINT web UI and API by Staarken Infosec.",
    )

    def _store_job(job: _ScanJob) -> None:
        jobs[job.scan_id] = job
        while len(jobs) > cfg.max_cached_scans:
            jobs.popitem(last=False)

    def _get_job(scan_id: str) -> _ScanJob:
        normalized_id = _parse_scan_uuid(scan_id)
        job = jobs.get(normalized_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan not found.")
        return job

    @api.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        template = jinja_env.get_template("index.html.j2")
        html = template.render(
            app_full_name=APP_FULL_NAME,
            siig_version=__version__,
            default_region=cfg.default_region,
        )
        return HTMLResponse(content=html, headers={"Cache-Control": "no-store"})

    @api.get("/api/doctor")
    async def api_doctor() -> JSONResponse:
        report = run_doctor(cfg)
        return JSONResponse(
            content=report.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @api.post("/api/scan", status_code=202)
    async def api_start_scan(payload: ScanRequest) -> JSONResponse:
        try:
            target = await async_build_target_input(
                phone=payload.phone,
                email=payload.email,
                domain=payload.domain,
                company_name=payload.company_name,
                cin=payload.cin,
                gstin=payload.gstin,
                profile_urls=payload.profile_urls,
                manual_usernames=payload.usernames,
                default_region=payload.region,
                check_mx=payload.check_mx and not payload.offline,
                dns_timeout=cfg.dns_timeout,
                pivot_username=payload.pivot_username,
                lookalike_limit=cfg.lookalike_max,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        scan_id = str(uuid.uuid4())
        job = _ScanJob(scan_id=scan_id)
        _store_job(job)

        def _on_progress(status: AdapterStatus) -> None:
            job.tool_statuses[status.name] = status

        async def _runner() -> None:
            try:
                report = await run_scan(
                    target,
                    settings=cfg,
                    offline=payload.offline,
                    check_rdap=payload.check_rdap and not payload.offline,
                    opsec_hash_only=payload.opsec_hash_only,
                    enable_dns_bruteforce=payload.enable_dns_bruteforce and not payload.offline,
                    enable_lookalike=payload.enable_lookalike and not payload.offline,
                    max_pivot_hops=payload.max_pivot_hops,
                    redact=payload.redact,
                    mode="web",
                    scan_id=scan_id,
                    output_dir=cfg.reports_dir,
                    export_json=True,
                    export_html=True,
                    write_audit=True,
                    progress_callback=_on_progress,
                )
                job.report = report
                for st in report.tool_statuses:
                    job.tool_statuses[st.name] = st
                job.status = "completed"
            except Exception as exc:
                job.status = "error"
                job.error = f"{exc.__class__.__name__}: {exc}"

        job.task = asyncio.create_task(_runner())
        return JSONResponse(
            status_code=202,
            content={"scan_id": scan_id, "status": "running"},
            headers={"Cache-Control": "no-store"},
        )

    @api.get("/api/scans/{scan_id}")
    async def api_get_scan(scan_id: str) -> JSONResponse:
        job = _get_job(scan_id)
        body = {
            "scan_id": job.scan_id,
            "status": job.status,
            "error": job.error,
            "tool_statuses": [s.model_dump(mode="json") for s in job.tool_statuses.values()],
            "report": job.report.model_dump(mode="json") if job.report else None,
        }
        return JSONResponse(content=body, headers={"Cache-Control": "no-store"})

    @api.get("/api/scans/{scan_id}/report.html")
    async def api_report_html(
        scan_id: str, download: bool = Query(default=False)
    ) -> Response:
        job = _get_job(scan_id)
        if job.status != "completed" or job.report is None:
            raise HTTPException(status_code=409, detail="Scan report is not ready yet.")
        html = render_html_report(job.report)
        headers = {"Cache-Control": "no-store"}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="siig_{job.scan_id[:8]}.html"'
            export_html_report(job.report, cfg.reports_dir / f"{job.scan_id}.html")
        return HTMLResponse(content=html, headers=headers)

    @api.get("/api/scans/{scan_id}/report.json")
    async def api_report_json(
        scan_id: str, download: bool = Query(default=False)
    ) -> Response:
        job = _get_job(scan_id)
        if job.status != "completed" or job.report is None:
            raise HTTPException(status_code=409, detail="Scan report is not ready yet.")
        raw = json.dumps(job.report.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"
        headers = {"Cache-Control": "no-store"}
        if download:
            headers["Content-Disposition"] = f'attachment; filename="siig_{job.scan_id[:8]}.json"'
            export_json_report(job.report, cfg.reports_dir / f"{job.scan_id}.json")
        return Response(content=raw, media_type="application/json; charset=utf-8", headers=headers)

    @api.get("/api/monitors")
    async def api_list_monitors() -> JSONResponse:
        store = MonitorStore(cfg)
        monitors = [m.model_dump(mode="json") for m in store.load_all()]
        return JSONResponse(content={"monitors": monitors}, headers={"Cache-Control": "no-store"})

    @api.post("/api/monitors", status_code=201)
    async def api_create_monitor(payload: MonitorCreateRequest) -> JSONResponse:
        try:
            await async_build_target_input(
                phone=payload.phone,
                email=payload.email,
                domain=payload.domain,
                company_name=payload.company_name,
                cin=payload.cin,
                gstin=payload.gstin,
                manual_usernames=payload.usernames,
                default_region=payload.region,
                check_mx=False,
            )
            mon = create_monitor_config(
                name=payload.name,
                phone=payload.phone,
                email=payload.email,
                domain=payload.domain,
                company_name=payload.company_name,
                cin=payload.cin,
                gstin=payload.gstin,
                usernames=payload.usernames,
                region=payload.region,
                interval_hours=payload.interval_hours,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        MonitorStore(cfg).add(mon)
        return JSONResponse(status_code=201, content=mon.model_dump(mode="json"))

    @api.post("/api/monitors/{monitor_id}/run")
    async def api_run_monitor(monitor_id: str, offline: bool = Query(default=False)) -> JSONResponse:
        try:
            res = await run_monitor_check(monitor_id, settings=cfg, offline=offline)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return JSONResponse(content=res.model_dump(mode="json"), headers={"Cache-Control": "no-store"})

    @api.delete("/api/monitors/{monitor_id}")
    async def api_delete_monitor(monitor_id: str) -> JSONResponse:
        if not MonitorStore(cfg).remove(monitor_id):
            raise HTTPException(status_code=404, detail="Monitor not found.")
        return JSONResponse(content={"deleted": monitor_id})

    return api


app = create_app()
