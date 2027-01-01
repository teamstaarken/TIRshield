"""Phase-synchronized async orchestration engine with cross-tool hand-offs and SSE streaming."""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from typing import Any

from tirshield.adapters.registry import AdapterRegistry
from tirshield.catalog import (
    PHASES,
    TOOL_BY_ID,
    build_synchronized_workflow_plan,
    sanitize_engine_params,
)
from tirshield.config import DEFAULT_ENGINE_FOLDERS, Settings
from tirshield.models import (
    ArtifactRecord,
    JobExecutionSpec,
    JobRecord,
    JobStatus,
    RoutingDecision,
    RoutingPlan,
    RunRecord,
    RunStatus,
    UnifiedFinding,
    ist_now_iso,
)
from tirshield.normalizer import correlate_cross_engine_findings
from tirshield.router import build_routing_plan
from tirshield.storage import TIRshieldStorage


class OrchestrationEngine:
    """Coordinates selected TIR tools in logical, synchronized phases with LLM report synthesis."""

    def __init__(self, settings: Settings, storage: TIRshieldStorage, registry: AdapterRegistry) -> None:
        self.settings = settings
        self.storage = storage
        self.registry = registry
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._subscribers: dict[str, list[asyncio.Queue[dict[str, Any]]]] = {}

    def subscribe(self, run_id: str) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        self._subscribers.setdefault(run_id, []).append(q)
        return q

    def unsubscribe(self, run_id: str, q: asyncio.Queue[dict[str, Any]]) -> None:
        subs = self._subscribers.get(run_id, [])
        if q in subs:
            subs.remove(q)
        if not subs and run_id in self._subscribers:
            del self._subscribers[run_id]

    async def _emit(self, run_id: str, event: str, data: dict[str, Any]) -> None:
        payload = {"event": event, "data": data, "timestamp": ist_now_iso()}
        for q in list(self._subscribers.get(run_id, [])):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    def prepare_run(
        self,
        *,
        engagement_id: str,
        prompt: str,
        artifacts: list[ArtifactRecord],
        engine_ids: list[str] | None,
        offline_mode: bool,
        authorized: bool,
        include_llm_synthesis: bool = True,
        engine_params: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[RunRecord, list[JobRecord], RoutingPlan]:
        plan = build_routing_plan(prompt, artifacts, offline_mode=offline_mode, authorized=authorized)
        if engine_ids:
            base_selected = [eid for eid in dict.fromkeys(engine_ids) if eid in DEFAULT_ENGINE_FOLDERS]
        else:
            base_selected = [d.engine_id for d in plan.decisions]

        wf_plan = build_synchronized_workflow_plan(
            base_selected or [d.engine_id for d in plan.decisions],
            include_llm_synthesis=include_llm_synthesis,
        )
        ordered = wf_plan["ordered_engines"]

        # Store only secret-redacted parameter metadata in SQLite/audit logs
        safe_params = sanitize_engine_params(engine_params or {})
        routing_dump = plan.model_dump()
        if safe_params:
            routing_dump["configured_engines"] = sorted(safe_params.keys())

        effective_prompt = (prompt or "").strip()
        if not effective_prompt:
            names = [TOOL_BY_ID[eid]["name"] for eid in ordered if eid in TOOL_BY_ID and eid != "staarken_ai"]
            effective_prompt = f"Synchronized workflow: {', '.join(names) or 'AI Triage'}"

        run_id = f"RUN-{uuid.uuid4().hex[:8].upper()}"
        run = RunRecord(
            id=run_id,
            engagement_id=engagement_id,
            prompt=effective_prompt,
            offline_mode=offline_mode,
            authorized=authorized,
            selected_engines=ordered,
            routing_plan=routing_dump,
            workflow_plan=wf_plan,
            status=RunStatus.QUEUED,
        )
        self.storage.create_run(run)

        jobs: list[JobRecord] = []
        for eid in ordered:
            _, display_name = DEFAULT_ENGINE_FOLDERS[eid]
            phase_num = int(TOOL_BY_ID[eid]["phase"]) if eid in TOOL_BY_ID else 3
            phase_label = PHASES.get(phase_num, {}).get("label", f"Phase {phase_num}")
            job = JobRecord(
                id=f"JOB-{uuid.uuid4().hex[:8].upper()}",
                run_id=run_id,
                engagement_id=engagement_id,
                engine_id=eid,
                display_name=display_name,
                phase=phase_num,
                phase_label=phase_label,
                status=JobStatus.QUEUED,
            )
            self.storage.create_job(job)
            jobs.append(job)

        return run, jobs, plan

    def start_run_background(
        self,
        run: RunRecord,
        jobs: list[JobRecord],
        plan: RoutingPlan,
        artifacts: list[ArtifactRecord],
        engine_params: dict[str, dict[str, Any]] | None = None,
    ) -> asyncio.Task[None]:
        cancel_ev = asyncio.Event()
        self._cancel_events[run.id] = cancel_ev
        task = asyncio.create_task(
            self.execute_run(run, jobs, plan, artifacts, engine_params or {}, cancel_ev)
        )
        self._tasks[run.id] = task
        return task

    def cancel_run(self, run_id: str) -> bool:
        ev = self._cancel_events.get(run_id)
        if not ev:
            return False
        ev.set()
        return True

    async def execute_run(
        self,
        run: RunRecord,
        jobs: list[JobRecord],
        plan: RoutingPlan,
        artifacts: list[ArtifactRecord],
        engine_params: dict[str, dict[str, Any]] | None = None,
        cancel_event: asyncio.Event | None = None,
    ) -> RunRecord:
        engine_params = engine_params or {}
        cancel_event = cancel_event or asyncio.Event()
        engagement = self.storage.get_engagement(run.engagement_id)
        client_name = engagement.client if engagement else "Authorized Client"
        auth_ref = engagement.auth_reference if engagement else ""

        self.storage.update_run(run.id, status=RunStatus.RUNNING)
        await self._emit(run.id, "run_started", {"run_id": run.id, "engines": run.selected_engines, "workflow_plan": run.workflow_plan})

        decision_map: dict[str, RoutingDecision] = {d.engine_id: d for d in plan.decisions}
        sem = asyncio.Semaphore(self.settings.max_concurrency)

        all_new_findings: list[UnifiedFinding] = []
        findings_lock = asyncio.Lock()
        phase_context: dict[str, Any] = {"handoff_log": [], "discovered_domains": list(plan.extracted_domains)}

        async def _run_one(
            job: JobRecord,
            prior_findings: list[dict[str, Any]],
            prior_jobs: list[dict[str, Any]] | None = None,
        ) -> None:
            async with sem:
                if cancel_event.is_set():
                    job.status = JobStatus.CANCELLED
                    job.error_message = "Run cancelled before start."
                    job.completed_at = ist_now_iso()
                    self.storage.update_job(job)
                    await self._emit(run.id, "job_updated", job.model_dump())
                    return

                job.status = JobStatus.RUNNING
                job.started_at = ist_now_iso()
                self.storage.update_job(job)
                await self._emit(run.id, "job_updated", job.model_dump())

                decision = decision_map.get(job.engine_id)
                params: dict[str, Any] = {}
                targets: list[str] = []
                if decision:
                    params.update(decision.parameters)
                    targets.extend(decision.matched_targets)
                # Merge explicit per-card user inputs (highest priority)
                user_p = engine_params.get(job.engine_id, {})
                params.update(user_p)

                # Synchronized cross-engine target hand-offs
                if job.engine_id == "tirweb":
                    explicit_target = str(params.get("target") or "").strip()
                    if not explicit_target and not any(t.startswith(("http://", "https://")) for t in targets):
                        if plan.extracted_urls:
                            targets.extend(plan.extracted_urls)
                        elif phase_context.get("discovered_domains"):
                            dom = phase_context["discovered_domains"][0]
                            targets.append(f"https://{dom}")
                            if phase_context.get("siig_ran"):
                                phase_context["handoff_log"].append(f"SIIG -> TIRweb: domain '{dom}' handed off")
                    if not params.get("source_path") and phase_context.get("source_dir"):
                        params["source_path"] = phase_context["source_dir"]
                        phase_context["handoff_log"].append(
                            f"TIRscr -> TIRweb: source_path handed off for trivy_sca/secret checks"
                        )
                elif job.engine_id == "tirdb" and not targets and not params.get("target"):
                    targets.extend(plan.extracted_db_targets or plan.extracted_ips)
                elif job.engine_id == "siig":
                    if plan.extracted_domains and "domains" not in params and not params.get("domain"):
                        params["domains"] = plan.extracted_domains
                    if plan.extracted_emails and "emails" not in params and not params.get("email"):
                        params["emails"] = plan.extracted_emails
                    if plan.extracted_phones and "phones" not in params and not params.get("phone"):
                        params["phones"] = plan.extracted_phones
                    dom_val = params.get("domain") or (params.get("domains", [None])[0] if isinstance(params.get("domains"), list) else None)
                    if dom_val and str(dom_val).strip() not in phase_context["discovered_domains"]:
                        phase_context["discovered_domains"].insert(0, str(dom_val).strip())

                spec = JobExecutionSpec(
                    job_id=job.id,
                    run_id=run.id,
                    engagement_id=run.engagement_id,
                    client=client_name,
                    prompt=run.prompt,
                    offline_mode=run.offline_mode,
                    authorized=run.authorized,
                    auth_reference=auth_ref,
                    artifacts=artifacts,
                    targets=targets,
                    parameters=params,
                    prior_findings=prior_findings,
                    prior_jobs=prior_jobs or [],
                    workflow_plan=run.workflow_plan,
                    phase_context=dict(phase_context),
                )

                job_out_dir = self.settings.engagements_dir / run.engagement_id / "runs" / run.id / job.engine_id
                adapter = self.registry.get(job.engine_id)
                try:
                    result = await adapter.execute(spec, job_out_dir, cancel_event=cancel_event)
                except Exception as exc:  # pragma: no cover - safety barrier
                    job.status = JobStatus.FAILED
                    job.error_message = str(exc)
                    job.completed_at = ist_now_iso()
                    self.storage.update_job(job)
                    await self._emit(run.id, "job_updated", job.model_dump())
                    return

                job.status = result.status
                job.worker_node = result.worker_node
                job.command_preview = result.command_preview
                job.exit_code = result.exit_code
                job.duration_ms = result.duration_ms
                job.stdout_tail = result.stdout_tail
                job.stderr_tail = result.stderr_tail
                job.report_paths = result.report_paths
                job.error_message = result.error_message
                job.finding_count = len(result.findings)
                job.completed_at = ist_now_iso()
                self.storage.update_job(job)

                # Capture outputs for downstream phases
                if job.engine_id == "siig" and result.status == JobStatus.COMPLETED:
                    phase_context["siig_ran"] = True
                if job.engine_id == "tirscr" and result.status == JobStatus.COMPLETED:
                    extracted = job_out_dir / "_src_extracted"
                    src_param = str(user_p.get("target_dir") or "").strip()
                    if src_param and Path(src_param).is_dir():
                        phase_context["source_dir"] = src_param
                    elif extracted.exists():
                        phase_context["source_dir"] = str(extracted)
                if job.engine_id == "tir" and result.status == JobStatus.COMPLETED:
                    dt_path = job_out_dir / "dynamic_targets.json"
                    if dt_path.exists():
                        phase_context["tir_dynamic_targets"] = str(dt_path)
                        phase_context["handoff_log"].append("TIR -> staarken-ai: dynamic_targets.json recorded")

                if result.findings:
                    for f in result.findings:
                        f.run_id = run.id
                        f.job_id = job.id
                        f.engagement_id = run.engagement_id
                    async with findings_lock:
                        all_new_findings.extend(result.findings)

                if result.summary_text:
                    self.storage.update_run(
                        run.id,
                        ai_summary=result.summary_text,
                        ai_provider=str(result.metadata.get("provider") or result.worker_node),
                    )

                await self._emit(run.id, "job_updated", job.model_dump())

        # Execute Phase 1 -> Phase 2 -> Phase 3 sequentially, running jobs inside each phase concurrently
        scanner_phases = sorted({j.phase for j in jobs if j.engine_id != "staarken_ai"})
        for pnum in scanner_phases:
            phase_jobs = [j for j in jobs if j.engine_id != "staarken_ai" and j.phase == pnum]
            await self._emit(run.id, "phase_started", {"phase": pnum, "label": PHASES.get(pnum, {}).get("label", f"Phase {pnum}")})
            # Run TIRscr slightly before TIRweb inside Phase 3 so source_dir hand-off works cleanly
            if pnum == 3 and any(j.engine_id == "tirscr" for j in phase_jobs) and any(j.engine_id == "tirweb" for j in phase_jobs):
                scr_jobs = [j for j in phase_jobs if j.engine_id == "tirscr"]
                other_jobs = [j for j in phase_jobs if j.engine_id != "tirscr"]
                await asyncio.gather(*(_run_one(j, []) for j in scr_jobs))
                await asyncio.gather(*(_run_one(j, []) for j in other_jobs))
            else:
                await asyncio.gather(*(_run_one(j, []) for j in phase_jobs))

        # Correlate & persist findings before Phase 4 LLM report synthesis
        if all_new_findings:
            correlated = correlate_cross_engine_findings(all_new_findings)
            self.storage.upsert_findings(correlated)
            # Reconcile per-job unique counts against correlated snapshot so job.finding_count matches unique UIDs emitted
            counts_by_job: dict[str, set[str]] = {}
            for pf in correlated:
                counts_by_job.setdefault(pf.job_id, set()).add(pf.uid)
            for j in jobs:
                if j.engine_id != "staarken_ai":
                    actual = len(counts_by_job.get(j.id, set()))
                    if j.finding_count != actual:
                        j.finding_count = actual
                        self.storage.update_job(j)

        context_findings = all_new_findings or self.storage.list_findings(run.engagement_id)
        prior_dicts = [f.model_dump(mode="json") for f in context_findings]

        # Phase 4: staarken-ai / Ollama correlation & HTML/PDF report narrative synthesis
        scanner_jobs = [j for j in jobs if j.engine_id != "staarken_ai"]
        ai_jobs = [j for j in jobs if j.engine_id == "staarken_ai"]
        if ai_jobs:
            await self._emit(run.id, "phase_started", {"phase": 4, "label": PHASES[4]["label"]})
            prior_job_dicts = [
                {
                    "engine_id": j.engine_id,
                    "phase": j.phase,
                    "status": j.status.value,
                    "finding_count": j.finding_count,
                    "error_message": j.error_message,
                }
                for j in scanner_jobs
            ]
            for aj in ai_jobs:
                await _run_one(aj, prior_dicts, prior_job_dicts)

        run_findings = self.storage.list_findings(run.engagement_id, run_id=run.id)
        sev_counts = self.storage.severity_breakdown(run_findings)

        statuses = {j.status for j in jobs}
        if cancel_event.is_set() and JobStatus.CANCELLED in statuses:
            final_status = RunStatus.CANCELLED
        elif statuses and statuses == {JobStatus.COMPLETED}:
            final_status = RunStatus.COMPLETED
        elif JobStatus.COMPLETED in statuses:
            final_status = RunStatus.PARTIAL
        else:
            final_status = RunStatus.FAILED

        self.storage.update_run(
            run.id,
            status=final_status,
            total_findings=len(run_findings),
            severity_counts=sev_counts,
            completed_at=ist_now_iso(),
        )
        self.storage.append_audit(
            "run_completed",
            {
                "run_id": run.id,
                "engagement_id": run.engagement_id,
                "status": final_status.value,
                "finding_count": len(run_findings),
                "severity_counts": sev_counts,
                "phases": [p["short"] for p in run.workflow_plan.get("phases", [])],
            },
        )
        updated_run = self.storage.get_run(run.id) or run

        # Always persist unified HTML + PDF deliverables automatically for every completed/partial run
        if final_status in {RunStatus.COMPLETED, RunStatus.PARTIAL}:
            try:
                from tirshield.reporting import build_report_bundle, render_html_report, write_pdf_report

                eng_rec = self.storage.get_engagement(run.engagement_id)
                if eng_rec:
                    all_runs = self.storage.list_runs(run.engagement_id)
                    all_eng_jobs: list[JobRecord] = []
                    for r_rec in all_runs:
                        all_eng_jobs.extend(self.storage.list_jobs(r_rec.id))
                    all_eng_findings = self.storage.list_findings(run.engagement_id)
                    bundle = build_report_bundle(eng_rec, all_runs, all_eng_jobs, all_eng_findings)
                    html_doc = render_html_report(bundle)
                    run_reports_dir = self.settings.engagements_dir / run.engagement_id / "runs" / run.id / "reports"
                    run_reports_dir.mkdir(parents=True, exist_ok=True)
                    html_path = run_reports_dir / f"TIRshield_{run.engagement_id}_{run.id}.html"
                    html_path.write_text(html_doc, encoding="utf-8")
                    (self.settings.reports_dir / html_path.name).write_text(html_doc, encoding="utf-8")
                    try:
                        pdf_path = run_reports_dir / f"TIRshield_{run.engagement_id}_{run.id}.pdf"
                        write_pdf_report(html_doc, pdf_path)
                        (self.settings.reports_dir / pdf_path.name).write_bytes(pdf_path.read_bytes())
                    except Exception:
                        pass
            except Exception:
                pass

        await self._emit(run.id, "run_completed", updated_run.model_dump())

        self._cancel_events.pop(run.id, None)
        self._tasks.pop(run.id, None)
        return updated_run
