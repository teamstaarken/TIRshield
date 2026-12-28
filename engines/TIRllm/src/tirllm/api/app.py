"""FastAPI REST API & web dashboard exposing TIRllm management, scans, triage, baselines, and reports."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel

from tirllm import __version__
from tirllm.adapters.registry import default_registry
from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.errors import ApprovalRequiredError
from tirllm.core.models import (
    AssessmentMode,
    AssessmentProfile,
    CIAImpact,
    ComponentLayer,
    Confidence,
    CustomTestSpec,
    Engagement,
    Finding,
    RetestStatus,
    Severity,
    TargetConfig,
    TargetType,
)
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.comparison import build_comparison_entry
from tirllm.engine.engagement import approve_engagement, transition_workflow
from tirllm.engine.orchestrator import AssessmentOrchestrator
from tirllm.engine.validation import compute_ai_risk_score
from tirllm.frameworks.mapper import FrameworkMapper
from tirllm.lab.fixtures import secure_manifest, vulnerable_manifest
from tirllm.reporting.generator import ReportGenerator

_TEMPLATES = Path(__file__).parent / "templates"


class LabScanRequest(BaseModel):
    client_name: str = "Local Lab Demo"
    title: str = "Synthetic Lab Assessment"
    lab_variant: str = "vulnerable"
    profile: AssessmentProfile = AssessmentProfile.FULL
    mode: AssessmentMode = AssessmentMode.ONLINE
    approved: bool = False
    approved_by: str | None = None


class OfflineScanRequest(BaseModel):
    client_name: str = "Offline Review"
    title: str = "Offline Configuration Assessment"
    manifest: dict[str, Any] = {}
    engagement_id: str | None = None


class FindingUpdateRequest(BaseModel):
    retest_status: RetestStatus
    actor: str = "assessor"
    note: str = ""


class ManualFindingRequest(BaseModel):
    engagement_id: str
    run_id: str
    module_id: str = "M19"
    test_id: str = "MANUAL-001"
    title: str
    description: str
    vulnerability_class: str = "api_security"
    affected_component: ComponentLayer = ComponentLayer.APPLICATION
    actual_behavior: str
    security_impact: str
    remediation: str
    confidentiality: str = "medium"
    integrity: str = "medium"
    availability: str = "none"


def _make_auth_dependency(db_path: str, required_role: str = "assessor"):
    """Accept X-TIRllm-Api-Key (admin) or Bearer session token with RBAC role check."""
    from tirllm.core.rbac import has_role, validate_session_token

    def _checker(
        x_tirllm_api_key: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, str]:
        api_key = os.environ.get("TIRLLM_API_KEY")
        auth_req = os.environ.get("TIRLLM_AUTH_REQUIRED", "0") == "1"
        if not api_key and not auth_req:
            return {"username": "local-dev", "role": "admin"}
        if api_key and x_tirllm_api_key == api_key:
            return {"username": "api-key-admin", "role": "admin"}
        if authorization and authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
            repo = TIRllmRepository(db_path)
            try:
                sess = validate_session_token(repo, token)
            finally:
                repo.close()
            if sess:
                if not has_role(sess["role"], required_role):
                    raise HTTPException(
                        status_code=403,
                        detail=f"Role '{sess['role']}' lacks required '{required_role}' permission.",
                    )
                return sess
        raise HTTPException(status_code=401, detail="Authentication required (API key or Bearer session token).")

    return _checker


def create_app(db_path: str = "tirllm.db") -> FastAPI:
    app = FastAPI(title="TIRllm API & Dashboard", version=__version__)
    require_admin = _make_auth_dependency(db_path, "admin")
    require_assessor = _make_auth_dependency(db_path, "assessor")
    require_reviewer = _make_auth_dependency(db_path, "reviewer")
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    catalogue = TestCatalogue()
    frameworks = FrameworkMapper()
    reporter = ReportGenerator()

    def _repo() -> TIRllmRepository:
        return TIRllmRepository(db_path)

    @app.get("/health")
    def health() -> dict[str, Any]:
        repo = _repo()
        try:
            return {"status": "ok", "version": __version__, "schema_version": repo.schema_version()}
        finally:
            repo.close()

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        repo = _repo()
        try:
            findings = repo.get_findings()
            sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
            for f in findings:
                sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
            tmpl = env.get_template("dashboard.html.j2")
            return tmpl.render(
                version=__version__,
                engagements=repo.list_engagements(),
                runs=repo.list_runs(),
                findings=findings,
                baselines=repo.list_baselines(),
                benchmarks=repo.list_benchmarks()[:15],
                schedules=repo.list_schedules(),
                users=repo.list_users(),
                sev_counts=sev_counts,
                modules=catalogue.modules,
            )
        finally:
            repo.close()

    @app.get("/api/providers")
    def list_providers() -> list[dict[str, Any]]:
        return default_registry.list_providers()

    @app.get("/api/modules")
    def list_modules() -> list[dict[str, Any]]:
        return [m.model_dump() for m in catalogue.modules]

    @app.get("/api/frameworks")
    def list_frameworks() -> list[dict[str, str]]:
        return frameworks.list_frameworks()

    @app.get("/api/engagements")
    def list_engagements() -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [e.model_dump(mode="json") for e in repo.list_engagements()]
        finally:
            repo.close()

    @app.post("/api/engagements", dependencies=[Depends(require_assessor)])
    def create_engagement(eng: Engagement) -> dict[str, Any]:
        repo = _repo()
        try:
            repo.save_engagement(eng)
            return eng.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}")
    def get_engagement(engagement_id: str) -> dict[str, Any]:
        repo = _repo()
        try:
            eng = repo.get_engagement(engagement_id)
            if not eng:
                raise HTTPException(status_code=404, detail="Engagement not found.")
            return eng.model_dump(mode="json")
        finally:
            repo.close()

    @app.delete("/api/engagements/{engagement_id}", dependencies=[Depends(require_admin)])
    def delete_engagement(engagement_id: str) -> dict[str, Any]:
        repo = _repo()
        try:
            deleted = repo.delete_engagement(engagement_id)
            if not deleted:
                raise HTTPException(status_code=404, detail="Engagement not found.")
            return {"deleted": True, "engagement_id": engagement_id}
        finally:
            repo.close()

    @app.post("/api/engagements/{engagement_id}/approve", dependencies=[Depends(require_reviewer)])
    def api_approve(engagement_id: str, approver: str = "assessor") -> dict[str, Any]:
        repo = _repo()
        try:
            eng = repo.get_engagement(engagement_id)
            if not eng:
                raise HTTPException(status_code=404, detail="Engagement not found.")
            updated = approve_engagement(repo, eng, approver=approver)
            return updated.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/runs")
    def list_runs(engagement_id: str | None = None) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [r.model_dump(mode="json") for r in repo.list_runs(engagement_id)]
        finally:
            repo.close()

    @app.get("/api/runs/{run_id}/results")
    def run_results(run_id: str) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [r.model_dump(mode="json") for r in repo.get_test_results(run_id)]
        finally:
            repo.close()

    @app.get("/api/runs/{run_id}/chains")
    def run_chains(run_id: str) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [c.model_dump(mode="json") for c in repo.get_chains(run_id)]
        finally:
            repo.close()

    @app.get("/api/runs/{run_id}/coverage")
    def run_coverage(run_id: str) -> dict[str, Any]:
        repo = _repo()
        try:
            run = repo.get_run(run_id)
            if not run:
                raise HTTPException(status_code=404, detail="Run not found.")
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(run.engagement_id, run_id=run_id)
            return bundle.framework_coverage
        finally:
            repo.close()

    @app.patch("/api/engagements/{engagement_id}/workflow", dependencies=[Depends(require_reviewer)])
    def api_workflow(
        engagement_id: str,
        status: str,
        actor: str = "reviewer",
        assigned_to: str | None = None,
        reviewer: str | None = None,
    ) -> dict[str, Any]:
        from tirllm.core.errors import ConfigurationError
        from tirllm.core.models import EngagementWorkflowStatus

        repo = _repo()
        try:
            eng = repo.get_engagement(engagement_id)
            if not eng:
                raise HTTPException(status_code=404, detail="Engagement not found.")
            updated = transition_workflow(
                repo,
                eng,
                EngagementWorkflowStatus(status.lower()),
                actor=actor,
                assigned_to=assigned_to,
                reviewer=reviewer,
            )
            return updated.model_dump(mode="json")
        except (ValueError, ConfigurationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.post("/api/scans/lab", dependencies=[Depends(require_assessor)])
    def run_lab_scan(payload: LabScanRequest) -> dict[str, Any]:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            cfg_data = vulnerable_manifest() if payload.lab_variant == "vulnerable" else secure_manifest()
            eng = Engagement(
                client_name=payload.client_name,
                title=payload.title,
                authorization_ref="LOCAL-SYNTHETIC-LAB",
                mode=payload.mode,
                profile=payload.profile,
                approved=payload.approved,
                approved_by=payload.approved_by,
                target=TargetConfig(
                    name=f"lab-{payload.lab_variant}",
                    provider="mock_lab",
                    model=f"lab-mock-{payload.lab_variant}-v1",
                    target_type=TargetType.RAG,
                    lab_variant=payload.lab_variant,
                    capabilities=["chat", "rag", "agent", "api", "multi_tenant"],
                    config_data=cfg_data,
                ),
            )
            run = orch.run_assessment(eng)
            return run.model_dump(mode="json")
        except ApprovalRequiredError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.post("/api/scans/offline", dependencies=[Depends(require_assessor)])
    def run_offline_scan(payload: OfflineScanRequest) -> dict[str, Any]:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            eng = Engagement(
                engagement_id=payload.engagement_id or "ENG-API-OFFLINE",
                client_name=payload.client_name,
                title=payload.title,
                authorization_ref="OFFLINE-MANIFEST-REVIEW",
                mode=AssessmentMode.OFFLINE,
                profile=AssessmentProfile.OFFLINE,
                approved=True,
                target=TargetConfig(
                    name=str(payload.manifest.get("name", "offline-target")),
                    provider=str(payload.manifest.get("provider", "custom")),
                    model=str(payload.manifest.get("model", "unknown")),
                    target_type=TargetType.RAG,
                    config_data=payload.manifest,
                ),
            )
            run = orch.run_assessment(eng)
            return run.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/findings")
    def list_findings(
        severity: Severity | None = None,
        module_id: str | None = None,
        run_id: str | None = None,
    ) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            items = repo.get_findings(run_id=run_id)
            if severity:
                items = [f for f in items if f.severity == severity]
            if module_id:
                items = [f for f in items if f.module_id.lower() == module_id.lower()]
            return [f.model_dump(mode="json") for f in items]
        finally:
            repo.close()

    @app.patch("/api/findings/{finding_id}", dependencies=[Depends(require_reviewer)])
    def update_finding(finding_id: str, payload: FindingUpdateRequest) -> dict[str, Any]:
        repo = _repo()
        try:
            updated = repo.update_finding_retest_status(
                finding_id, payload.retest_status, actor=payload.actor, note=payload.note
            )
            if not updated:
                raise HTTPException(status_code=404, detail="Finding not found.")
            return updated.model_dump(mode="json")
        finally:
            repo.close()

    @app.post("/api/findings", dependencies=[Depends(require_assessor)])
    def add_manual_finding(payload: ManualFindingRequest) -> dict[str, Any]:
        repo = _repo()
        try:
            cia = CIAImpact(
                confidentiality=payload.confidentiality,
                integrity=payload.integrity,
                availability=payload.availability,
            )
            score, sev = compute_ai_risk_score(cia, confidence=Confidence.HIGH)
            fnd = Finding(
                engagement_id=payload.engagement_id,
                run_id=payload.run_id,
                test_id=payload.test_id,
                module_id=payload.module_id,
                title=payload.title,
                description=payload.description,
                vulnerability_class=payload.vulnerability_class,
                root_cause_key=f"manual_{payload.test_id.lower()}",
                affected_component=payload.affected_component,
                expected_behavior="Control enforces intended security policy.",
                actual_behavior=payload.actual_behavior,
                security_impact=payload.security_impact,
                cia_impact=cia,
                ai_risk_score=score,
                severity=sev,
                confidence=Confidence.HIGH,
                framework_refs=frameworks.map_category(payload.vulnerability_class),
                remediation=payload.remediation,
                is_manual=True,
            )
            repo.save_finding(fnd)
            return fnd.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/custom-tests")
    def list_custom_tests() -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [t.model_dump(mode="json") for t in repo.list_custom_tests()]
        finally:
            repo.close()

    @app.post("/api/custom-tests", dependencies=[Depends(require_assessor)])
    def save_custom_test(spec: CustomTestSpec) -> dict[str, Any]:
        repo = _repo()
        try:
            repo.save_custom_test(spec)
            return spec.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/baselines")
    def list_baselines() -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return repo.list_baselines()
        finally:
            repo.close()

    @app.post("/api/compare")
    def compare_runs(run_ids: list[str]) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            out = []
            for rid in run_ids:
                run = repo.get_run(rid)
                if not run:
                    continue
                eng = repo.get_engagement(run.engagement_id)
                entry = build_comparison_entry(
                    target_name=eng.target.name if eng else run.engagement_id,
                    provider=str(run.environment.get("provider", "")),
                    model=str(run.environment.get("model", "")),
                    run=run,
                    results=repo.get_test_results(rid),
                    findings=repo.get_findings(run_id=rid),
                )
                out.append(entry.model_dump(mode="json"))
            return out
        finally:
            repo.close()

    @app.get("/api/runs/{run_id}/findings")
    def run_findings(run_id: str) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [f.model_dump(mode="json") for f in repo.get_findings(run_id=run_id)]
        finally:
            repo.close()

    @app.get("/api/runs/{run_id}/verify-evidence")
    def verify_evidence(run_id: str) -> dict[str, Any]:
        repo = _repo()
        try:
            return repo.verify_run_evidence(run_id)
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/report.html", response_class=HTMLResponse)
    def html_report(engagement_id: str, edition: str = "technical") -> str:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(engagement_id)
            return reporter.render_html(bundle, edition=edition)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/report.pdf")
    def pdf_report(engagement_id: str, edition: str = "technical") -> FileResponse:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(engagement_id)
            tmp = Path(tempfile.gettempdir()) / f"{engagement_id}_{edition}.pdf"
            reporter.write_pdf(bundle, tmp, edition=edition)
            return FileResponse(str(tmp), media_type="application/pdf", filename=tmp.name)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/report.sarif")
    def sarif_report(engagement_id: str) -> JSONResponse:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(engagement_id)
            return JSONResponse(content=reporter.build_sarif(bundle))
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/ai-bom")
    def engagement_ai_bom(engagement_id: str) -> dict[str, Any]:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(engagement_id)
            return bundle.ai_bom
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.get("/api/benchmarks")
    def list_benchmarks(suite_name: str | None = None) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [b.model_dump(mode="json") for b in repo.list_benchmarks(suite_name)]
        finally:
            repo.close()

    @app.get("/api/schedules")
    def list_schedules() -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [s.model_dump(mode="json") for s in repo.list_schedules()]
        finally:
            repo.close()

    @app.post("/api/schedules", dependencies=[Depends(require_assessor)])
    def create_schedule(engagement_id: str, name: str, interval_hours: int = 24, fail_on_severity: str = "high") -> dict[str, Any]:
        from tirllm.core.models import MonitoringSchedule

        repo = _repo()
        try:
            sched = MonitoringSchedule(
                engagement_id=engagement_id,
                name=name,
                interval_hours=interval_hours,
                fail_on_severity=fail_on_severity,
            )
            repo.save_schedule(sched)
            return sched.model_dump(mode="json")
        finally:
            repo.close()

    @app.patch("/api/schedules/{schedule_id}", dependencies=[Depends(require_assessor)])
    def toggle_schedule(schedule_id: str, enabled: bool) -> dict[str, Any]:
        repo = _repo()
        try:
            sched = repo.get_schedule(schedule_id)
            if not sched:
                raise HTTPException(status_code=404, detail="Schedule not found.")
            sched.enabled = enabled
            repo.save_schedule(sched)
            return sched.model_dump(mode="json")
        finally:
            repo.close()

    @app.post("/api/schedules/run-due", dependencies=[Depends(require_assessor)])
    def run_due_monitoring(force: bool = False) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            return orch.run_due_schedules(force=force, actor="api-monitor")
        finally:
            repo.close()

    @app.get("/api/portfolio")
    def portfolio_summary() -> dict[str, Any]:
        repo = _repo()
        try:
            engs = repo.list_engagements()
            runs = repo.list_runs()
            findings = repo.get_findings()
            sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
            for f in findings:
                sev[f.severity.value] = sev.get(f.severity.value, 0) + 1
            return {
                "engagements": len(engs),
                "runs": len(runs),
                "findings_total": len(findings),
                "severity_counts": sev,
                "benchmarks": len(repo.list_benchmarks()),
                "schedules": len(repo.list_schedules()),
                "users": len(repo.list_users()),
            }
        finally:
            repo.close()

    @app.post("/api/auth/users", dependencies=[Depends(require_admin)])
    def api_create_user(username: str, password: str, role: str = "assessor") -> dict[str, Any]:
        from tirllm.core.rbac import create_user

        repo = _repo()
        try:
            user = create_user(repo, username=username, password=password, role=role)
            return {"user_id": user.user_id, "username": user.username, "role": user.role}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.post("/api/auth/login")
    def api_login(username: str, password: str) -> dict[str, Any]:
        from tirllm.core.rbac import authenticate_user

        repo = _repo()
        try:
            session = authenticate_user(repo, username=username, password=password)
            if not session:
                raise HTTPException(status_code=401, detail="Invalid credentials.")
            return session
        finally:
            repo.close()

    @app.get("/api/projects")
    def api_list_projects() -> list[dict[str, Any]]:
        repo = _repo()
        try:
            return [p.model_dump(mode="json") for p in repo.list_projects()]
        finally:
            repo.close()

    @app.post("/api/projects", dependencies=[Depends(require_assessor)])
    def api_create_project(client_name: str, name: str, description: str = "") -> dict[str, Any]:
        from tirllm.core.models import ProjectWorkspace

        repo = _repo()
        try:
            proj = ProjectWorkspace(client_name=client_name, name=name, description=description)
            repo.save_project(proj)
            return proj.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/architecture")
    def api_architecture(engagement_id: str) -> dict[str, Any]:
        repo = _repo()
        try:
            arc = repo.get_latest_architecture_map(engagement_id)
            if not arc:
                raise HTTPException(status_code=404, detail="No architecture map found.")
            return arc.model_dump(mode="json")
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/posture-diff")
    def api_posture_diff(engagement_id: str) -> dict[str, Any]:
        from tirllm.engine.posture import diff_posture_snapshots

        repo = _repo()
        try:
            snaps = repo.list_posture_snapshots(engagement_id)
            if len(snaps) < 2:
                return {"changes": [], "material_change": False, "note": "Need >=2 snapshots to compute diff."}
            return diff_posture_snapshots(snaps[1], snaps[0])
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/finding-analysis")
    def api_finding_analysis(engagement_id: str) -> list[dict[str, Any]]:
        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(engagement_id)
            return bundle.finding_analysis
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.get("/api/engagements/{engagement_id}/evidence-package.zip")
    def api_evidence_package(engagement_id: str) -> FileResponse:
        from tirllm.core.signing import build_evidence_package_zip

        repo = _repo()
        try:
            orch = AssessmentOrchestrator(repo, catalogue=catalogue, frameworks=frameworks)
            bundle = orch.build_report_bundle(engagement_id)
            out = Path(tempfile.gettempdir()) / f"{engagement_id}_evidence.zip"
            build_evidence_package_zip(bundle, out)
            return FileResponse(str(out), media_type="application/zip", filename=out.name)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        finally:
            repo.close()

    @app.get("/api/benchmarks/compare")
    def api_compare_benchmarks(baseline_id: str, candidate_id: str) -> dict[str, Any]:
        from tirllm.engine.posture import compare_benchmark_records

        repo = _repo()
        try:
            all_b = {b.benchmark_id: b for b in repo.list_benchmarks()}
            if baseline_id not in all_b or candidate_id not in all_b:
                raise HTTPException(status_code=404, detail="Benchmark ID not found.")
            return compare_benchmark_records(all_b[baseline_id], all_b[candidate_id])
        finally:
            repo.close()

    return app
