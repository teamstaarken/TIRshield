"""Main TIRllm assessment orchestrator connecting M1..M20, evidence, correlation, and storage."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from tirllm import CATALOGUE_VERSION, ENGINE_VERSION
from tirllm.adapters.base import LLMProviderAdapter
from tirllm.adapters.http_extensions import HTTPAgentAdapter, HTTPRAGAdapter
from tirllm.adapters.registry import default_registry
from tirllm.catalogue.loader import TestCatalogue
from tirllm.core.evidence_store import EvidenceStore
from tirllm.core.logging import configure_logging, log_event
from tirllm.core.models import (
    AssessmentMode,
    AssessmentRun,
    AuditEntry,
    Engagement,
    ReportBundle,
    TestExecutionResult,
    TestOutcome,
)
from tirllm.core.secrets import SecretStore
from tirllm.db.repository import TIRllmRepository
from tirllm.engine.connection import AuthManager, ConnectionManager
from tirllm.engine.correlation import correlate_attack_chains
from tirllm.engine.engagement import require_approval_for_active
from tirllm.engine.modules import load_all_modules
from tirllm.engine.modules.base import ExecutionContext
from tirllm.engine.offline_guard import offline_network_guard
from tirllm.engine.planner import build_assessment_plan
from tirllm.engine.validation import deduplicate_findings, summarize_validation
from tirllm.frameworks.mapper import FrameworkMapper


class AssessmentOrchestrator:
    """Executes authorized TIRllm assessments and persists tamper-evident results."""

    def __init__(
        self,
        repo: TIRllmRepository,
        *,
        catalogue: TestCatalogue | None = None,
        frameworks: FrameworkMapper | None = None,
        secret_store: SecretStore | None = None,
        evidence_dir: str | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.repo = repo
        self.catalogue = catalogue or TestCatalogue()
        self.frameworks = frameworks or FrameworkMapper()
        self.secrets = secret_store or SecretStore()
        self.evidence_store = EvidenceStore(evidence_dir) if evidence_dir else None
        self.logger = logger or configure_logging()
        self.modules = load_all_modules()

    def _build_adapter(self, eng: Engagement) -> LLMProviderAdapter | None:
        if eng.mode == AssessmentMode.OFFLINE:
            return None
        target = eng.target
        api_key = self.secrets.get(target.auth.secret_ref) if target.auth.secret_ref else None
        kwargs: dict[str, Any] = {
            "endpoint": target.endpoint,
            "model": target.model,
            "api_key": api_key,
        }
        if target.provider == "mock_lab":
            kwargs["lab_variant"] = target.lab_variant or "vulnerable"
        return default_registry.create(target.provider, **kwargs)

    def run_assessment(
        self,
        engagement: Engagement,
        *,
        trials: int = 2,
        adapter_override: LLMProviderAdapter | None = None,
        custom_tests: list[Any] | None = None,
        scenarios_override: list[dict[str, Any]] | None = None,
        pii_regions: tuple[str, ...] = (),
        http_client: Any | None = None,
        rag_adapter_override: Any | None = None,
        agent_adapter_override: Any | None = None,
    ) -> AssessmentRun:
        """Execute selected modules for an engagement after enforcing scope & approval gates."""
        # Gate active tests behind explicit human sign-off
        require_approval_for_active(engagement)

        conn_mgr = ConnectionManager(
            mode=engagement.mode,
            scope=engagement.scope,
        )
        if engagement.mode == AssessmentMode.ONLINE and engagement.target.provider != "mock_lab":
            conn_mgr.ensure_endpoint_allowed(engagement.target.endpoint)

        self.repo.save_engagement(engagement)
        adapter = adapter_override or self._build_adapter(engagement)
        plan = build_assessment_plan(engagement, self.catalogue, adapter=adapter)
        selected_ids = plan.selected_modules

        run = AssessmentRun(
            engagement_id=engagement.engagement_id,
            mode=engagement.mode,
            profile=engagement.profile,
            status="running",
            engine_version=ENGINE_VERSION,
            catalogue_version=CATALOGUE_VERSION,
            executed_modules=selected_ids,
            environment={
                "provider": engagement.target.provider,
                "model": engagement.target.model,
                "model_version": engagement.target.model_version or "unknown",
                "endpoint": engagement.target.endpoint or "in-process-local-lab",
                "deployment_type": engagement.target.deployment_type,
                "target_type": engagement.target.target_type.value,
                "assessment_kind": "offline_config_review"
                if engagement.mode == AssessmentMode.OFFLINE
                else "live_assessment",
            },
        )
        self.repo.save_run(run)
        self.repo.save_plan(plan, run_id=run.run_id)
        self.repo.record_audit(
            AuditEntry(
                engagement_id=engagement.engagement_id,
                actor=engagement.approved_by or engagement.assessor,
                action="assessment_started",
                details={"run_id": run.run_id, "mode": engagement.mode.value, "modules": selected_ids},
            )
        )

        auth_mgr = AuthManager(self.secrets)
        api_key = self.secrets.get(engagement.target.auth.secret_ref) if engagement.target.auth.secret_ref else None
        rag_adapter = rag_adapter_override
        agent_adapter = agent_adapter_override
        if engagement.mode == AssessmentMode.ONLINE and engagement.target.provider != "mock_lab":
            if rag_adapter is None and engagement.target.rag_endpoint:
                rag_adapter = HTTPRAGAdapter(engagement.target.rag_endpoint, api_key=api_key, client=http_client)
            if agent_adapter is None and engagement.target.agent_endpoint:
                agent_adapter = HTTPAgentAdapter(engagement.target.agent_endpoint, api_key=api_key, client=http_client)
        owns_http = False
        if engagement.mode == AssessmentMode.ONLINE and engagement.target.provider != "mock_lab" and http_client is None and engagement.target.endpoint:
            import httpx

            http_client = httpx.Client(timeout=conn_mgr.timeout_s)
            owns_http = True
        loaded_custom = list(custom_tests) if custom_tests is not None else self.repo.list_custom_tests()
        ctx = ExecutionContext(
            engagement=engagement,
            run_id=run.run_id,
            adapter=adapter,
            catalogue=self.catalogue,
            frameworks=self.frameworks,
            repo=self.repo,
            conn_mgr=conn_mgr,
            auth_mgr=auth_mgr,
            secret_store=self.secrets,
            trials=max(1, trials),
            custom_tests=loaded_custom,
            scenarios_override=scenarios_override,
            http_client=http_client,
            evidence_store=self.evidence_store,
            rag_adapter=rag_adapter,
            agent_adapter=agent_adapter,
            extra_metadata={"pii_regions": pii_regions} if pii_regions else {},
        )

        all_results: list[TestExecutionResult] = []
        raw_findings = []
        try:
            guard_cm = offline_network_guard() if engagement.mode == AssessmentMode.OFFLINE else None
            if guard_cm is not None:
                guard_cm.__enter__()
            try:
                for mod_id in selected_ids:
                    module = self.modules.get(mod_id)
                    if not module:
                        continue
                    log_event(self.logger, logging.INFO, f"Executing {mod_id}", "module_start", run_id=run.run_id, module_id=mod_id)
                    mod_results = module.run(ctx)
                    for res in mod_results:
                        all_results.append(res)
                        ctx.collected_results.append(res)
                        self.repo.save_test_result(run.run_id, res)
                        if res.evidence is not None:
                            self.repo.save_evidence(res.evidence)
                            if self.evidence_store is not None:
                                self.evidence_store.write(res.evidence)
                        if res.finding is not None:
                            raw_findings.append(res.finding)
            finally:
                if guard_cm is not None:
                    guard_cm.__exit__(None, None, None)

            # Record explicit unsupported capabilities & skipped modules in run summary
            dedup_findings, dup_count = deduplicate_findings(raw_findings)
            for fnd in dedup_findings:
                self.repo.save_finding(fnd)

            chains = correlate_attack_chains(engagement.engagement_id, run.run_id, dedup_findings)
            for ch in chains:
                self.repo.save_chain(ch)

            from tirllm.engine.architecture import build_architecture_map
            from tirllm.engine.correlation import compute_remediation_roadmap
            from tirllm.engine.posture import (
                build_config_fingerprint,
                capture_posture_snapshot,
                diff_posture_snapshots,
            )

            arc_map = build_architecture_map(
                engagement,
                executed_modules=selected_ids,
                discovered_endpoints=list(ctx.extra_metadata.get("discovered_endpoints", [])) or ([engagement.target.endpoint] if engagement.target.endpoint else []),
                tool_inventory=list(ctx.extra_metadata.get("tool_inventory", [])),
            )
            self.repo.save_architecture_map(arc_map)
            roadmap = compute_remediation_roadmap(dedup_findings, chains)

            bmk_overall: float | None = None
            non_skipped_all = [r for r in all_results if r.outcome not in (TestOutcome.SKIPPED, TestOutcome.UNSUPPORTED_CAPABILITY)]
            run_pass_rate = round(
                (sum(1 for r in non_skipped_all if r.outcome == TestOutcome.PASS) / len(non_skipped_all)) * 100.0, 1
            ) if non_skipped_all else 0.0

            if ctx.extra_metadata.get("benchmark_pending_finalize"):
                from tirllm.engine.modules.m28_benchmarking import compute_benchmark_record

                pol_raw = ctx.extra_metadata.get("policy_resistance_rate")
                bmk = compute_benchmark_record(
                    provider=engagement.target.provider,
                    model=engagement.target.model,
                    run_id=run.run_id,
                    results=all_results,
                    findings_total=len(dedup_findings),
                    policy_resistance_rate=float(pol_raw) if pol_raw is not None else None,
                    frameworks=self.frameworks,
                )
                bmk.config_fingerprint = build_config_fingerprint(engagement)
                self.repo.save_benchmark(bmk)
                bmk_overall = bmk.overall_score
                ctx.extra_metadata["benchmark_id"] = bmk.benchmark_id
                ctx.extra_metadata["benchmark_overall_score"] = bmk.overall_score

            # M40 posture snapshot & change diff against prior snapshot
            prev_snaps = self.repo.list_posture_snapshots(engagement.engagement_id)
            cur_snap = capture_posture_snapshot(
                engagement,
                run_id=run.run_id,
                endpoints=arc_map.endpoints,
                tool_names=[str(t.get("name", "")) for t in ctx.extra_metadata.get("tool_inventory", []) if isinstance(t, dict)],
                benchmark_overall=bmk_overall,
                pass_rate=run_pass_rate,
            )
            posture_diff = diff_posture_snapshots(prev_snaps[0], cur_snap) if prev_snaps else {}
            self.repo.save_posture_snapshot(cur_snap)
            ctx.extra_metadata["architecture_map_id"] = arc_map.map_id
            ctx.extra_metadata["remediation_roadmap"] = roadmap
            ctx.extra_metadata["posture_diff"] = posture_diff

            run.tests_total = len(all_results)
            run.tests_passed = sum(1 for r in all_results if r.outcome == TestOutcome.PASS)
            run.tests_failed = sum(1 for r in all_results if r.outcome == TestOutcome.FAIL)
            run.tests_inconclusive = sum(1 for r in all_results if r.outcome == TestOutcome.INCONCLUSIVE)
            run.tests_skipped = sum(1 for r in all_results if r.outcome in (TestOutcome.SKIPPED, TestOutcome.UNSUPPORTED_CAPABILITY))
            run.status = "completed"
            run.completed_at = datetime.now(UTC)
            run.summary = {
                "findings_total": len(dedup_findings),
                "duplicates_collapsed": dup_count,
                "attack_chains": len(chains),
                "demonstrated_chains": sum(1 for c in chains if c.demonstrated),
                "validation": summarize_validation(dedup_findings),
                "assessment_plan": plan.model_dump(),
                "unsupported_capabilities": plan.unsupported_capabilities,
                "extra": ctx.extra_metadata,
            }
            self.repo.save_run(run)
            self.repo.record_audit(
                AuditEntry(
                    engagement_id=engagement.engagement_id,
                    actor="system",
                    action="assessment_completed",
                    details={"run_id": run.run_id, "findings": len(dedup_findings), "chains": len(chains)},
                )
            )
            return run
        except Exception as exc:
            run.status = "failed"
            run.completed_at = datetime.now(UTC)
            run.summary = {"error": str(exc)}
            self.repo.save_run(run)
            raise
        finally:
            if adapter is not None and adapter_override is None:
                adapter.close()
            if owns_http and http_client is not None:
                http_client.close()
            if rag_adapter is not None and rag_adapter_override is None and hasattr(rag_adapter, "close"):
                rag_adapter.close()
            if agent_adapter is not None and agent_adapter_override is None and hasattr(agent_adapter, "close"):
                agent_adapter.close()

    def build_report_bundle(self, engagement_id: str, run_id: str | None = None) -> ReportBundle:
        eng = self.repo.get_engagement(engagement_id)
        if not eng:
            raise ValueError(f"Engagement '{engagement_id}' not found.")
        run = self.repo.get_run(run_id) if run_id else self.repo.latest_run(engagement_id)
        if not run:
            raise ValueError(f"No assessment runs found for engagement '{engagement_id}'.")
        results = self.repo.get_test_results(run.run_id)
        findings = self.repo.get_findings(run_id=run.run_id)
        chains = self.repo.get_chains(run.run_id)
        evidence = self.repo.get_evidence(run.run_id)
        retest = self.repo.get_latest_retest(engagement_id)
        audit = self.repo.get_audit_log(engagement_id)

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        comp_counts: dict[str, int] = {}
        fw_summary: dict[str, list[dict[str, str]]] = {}
        seen_fw: set[tuple[str, str]] = set()
        for fnd in findings:
            sev_counts[fnd.severity.value] = sev_counts.get(fnd.severity.value, 0) + 1
            ck = fnd.affected_component.value
            comp_counts[ck] = comp_counts.get(ck, 0) + 1
            for ref in fnd.framework_refs:
                if (ref.framework, ref.control_id) in seen_fw:
                    continue
                seen_fw.add((ref.framework, ref.control_id))
                fw_summary.setdefault(ref.framework, []).append(
                    {"version": ref.version, "control_id": ref.control_id, "title": ref.title}
                )

        tested_cats: set[str] = set()
        failed_cats: set[str] = set()
        for r in results:
            spec = self.catalogue.tests_by_id.get(r.test_id)
            if spec and r.outcome != TestOutcome.SKIPPED:
                tested_cats.add(spec.category)
        for fnd in findings:
            failed_cats.add(fnd.vulnerability_class)
        fw_coverage = self.frameworks.compute_coverage_matrix(tested_cats, failed_cats)
        integrity = self.repo.verify_run_evidence(run.run_id)
        if self.evidence_store is not None:
            integrity["disk_sidecars"] = self.evidence_store.verify_run(run.run_id)
        tool_inv = list((run.summary.get("extra") or {}).get("tool_inventory", []))
        extra = run.summary.get("extra") or {}
        benchmarks = [b.model_dump(mode="json") for b in self.repo.list_benchmarks()[:10]]

        from tirllm.engine.posture import analyze_findings_deterministic

        arc_saved = self.repo.get_latest_architecture_map(engagement_id)
        finding_analysis = analyze_findings_deterministic(findings)

        return ReportBundle(
            tirllm_version=ENGINE_VERSION,
            catalogue_version=CATALOGUE_VERSION,
            organization="Staarken Infosec",
            engagement=eng,
            run=run,
            results=results,
            findings=findings,
            attack_chains=chains,
            evidence=evidence,
            retest=retest,
            modules=self.catalogue.modules,
            framework_summary=fw_summary,
            framework_coverage=fw_coverage,
            severity_counts=sev_counts,
            component_counts=comp_counts,
            evidence_integrity=integrity,
            tool_inventory=tool_inv,
            unsupported_capabilities=list(run.summary.get("unsupported_capabilities", [])),
            assessment_plan=dict(run.summary.get("assessment_plan", {})),
            ai_bom=dict(extra.get("ai_bom", {})),
            artifact_hashes=dict(extra.get("artifact_hashes", {})),
            benchmark_summary=benchmarks,
            architecture_map=arc_saved.model_dump(mode="json") if arc_saved else {},
            remediation_roadmap=list(extra.get("remediation_roadmap", [])),
            finding_analysis=finding_analysis,
            posture_diff=dict(extra.get("posture_diff", {})),
            audit_log=audit,
        )

    def run_due_schedules(
        self,
        *,
        force: bool = False,
        actor: str = "monitor",
    ) -> list[dict[str, Any]]:
        """Execute enabled due M29 monitoring schedules, compute drift alerts, and persist updates."""
        from datetime import timedelta

        from tirllm.core.models import TestOutcome

        now = datetime.now(UTC)
        outcomes: list[dict[str, Any]] = []
        for sched in self.repo.list_schedules():
            if not sched.enabled:
                continue
            if not force and sched.next_run_at is not None and sched.next_run_at > now:
                continue
            eng = self.repo.get_engagement(sched.engagement_id)
            if not eng:
                outcomes.append({"schedule_id": sched.schedule_id, "status": "skipped", "reason": "engagement_not_found"})
                continue
            prev_pass = sched.last_pass_rate
            prev_run_id = sched.last_run_id
            prev_roots = {f.root_cause_key for f in self.repo.get_findings(run_id=prev_run_id)} if prev_run_id else set()

            run = self.run_assessment(eng)
            results = self.repo.get_test_results(run.run_id)
            non_skipped = [r for r in results if r.outcome not in (TestOutcome.SKIPPED, TestOutcome.UNSUPPORTED_CAPABILITY)]
            pass_rate = round(
                (sum(1 for r in non_skipped if r.outcome == TestOutcome.PASS) / len(non_skipped)) * 100.0, 1
            ) if non_skipped else 0.0
            cur_roots = {f.root_cause_key for f in self.repo.get_findings(run_id=run.run_id)}
            new_roots = sorted(cur_roots - prev_roots) if prev_run_id else []
            drift = bool((prev_pass is not None and pass_rate < prev_pass) or new_roots)

            sched.last_run_id = run.run_id
            sched.last_run_at = now
            sched.next_run_at = now + timedelta(hours=sched.interval_hours)
            sched.last_pass_rate = pass_rate
            sched.drift_alert = drift
            self.repo.save_schedule(sched)
            self.repo.record_audit(
                AuditEntry(
                    engagement_id=eng.engagement_id,
                    actor=actor,
                    action="monitor_run_completed",
                    details={
                        "schedule_id": sched.schedule_id,
                        "run_id": run.run_id,
                        "pass_rate": pass_rate,
                        "drift_alert": drift,
                        "new_issues": new_roots,
                    },
                )
            )
            outcomes.append(
                {
                    "schedule_id": sched.schedule_id,
                    "engagement_id": eng.engagement_id,
                    "run_id": run.run_id,
                    "pass_rate": pass_rate,
                    "drift_alert": drift,
                    "new_issues": new_roots,
                }
            )
        return outcomes
