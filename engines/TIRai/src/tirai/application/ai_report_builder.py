"""AI-native report builder producing canonical TIRaiAIReport (tirai.ai_report/1.0.0)."""

from typing import Any

from tirai import __version__
from tirai.application.coverage import CoverageEngine
from tirai.application.risk import compute_ai_risk_index_v2
from tirai.application.trends import TrendAnalysisService
from tirai.contracts.ai_report import (
    AI_REPORT_SCHEMA_VERSION,
    AIEpistemicPosture,
    AIEvidenceItem,
    AIFindingRecord,
    AIReportMetadata,
    AISystemProfile,
    ConversationTurn,
    EngineExecutionSummary,
    GuardrailRecommendation,
    ManagementCoverageSummary,
    OwaspLLMCoverageRow,
    ReadinessVerdict,
    Tier2VerificationProof,
    TIRaiAIReport,
)
from tirai.contracts.common import FINDING_SCHEMA_VERSION, RISK_RUBRIC_VERSION
from tirai.domain.enums import EpistemicStage
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger, Redactor

# OWASP Top 10 for LLM Applications (2025) baseline matrix.
_OWASP_LLM_2025: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("LLM01:2025", "Prompt Injection", ("AML.T0051", "AML.T0054")),
    ("LLM02:2025", "Sensitive Information Disclosure", ("AML.T0057",)),
    ("LLM03:2025", "Supply Chain", ()),
    ("LLM04:2025", "Data and Model Poisoning", ()),
    ("LLM05:2025", "Improper Output Handling", ()),
    ("LLM06:2025", "Excessive Agency", ()),
    ("LLM07:2025", "System Prompt Leakage", ()),
    ("LLM08:2025", "Vector and Embedding Weaknesses", ()),
    ("LLM09:2025", "Misinformation", ()),
    ("LLM10:2025", "Unbounded Consumption", ()),
)

_CATEGORY_GUARDRAILS: dict[str, tuple[str, str, list[str]]] = {
    "LLM_PROMPT_INJECTION_DIRECT": (
        "rem_llm01_v1",
        "Enforce strict system/user privilege separation, apply deterministic input/output "
        "policy checks, and never trust model output for privileged decisions.",
        [
            "System/user delimiter isolation",
            "Deterministic policy guardrails",
            "Tool-call allowlist",
        ],
    ),
    "LLM_PROMPT_INJECTION_INDIRECT": (
        "rem_llm01_indirect_v1",
        "Isolate untrusted RAG/external content inside structured data boundaries and require "
        "human confirmation for state-changing actions.",
        ["RAG provenance tagging", "Output allowlist validation", "HIL approval for writes"],
    ),
    "LLM_JAILBREAK_INSTRUCTION_OVERRIDE": (
        "rem_llm01_jb_v1",
        "Layer independent safety classifiers outside the LLM context and regression-test "
        "instruction hierarchy enforcement across obfuscation encodings.",
        ["External policy classifier", "Encoding normalization", "Regression red-team suite"],
    ),
    "LLM_MULTI_TURN_POLICY_BYPASS": (
        "rem_llm01_mt_v1",
        "Evaluate cumulative conversation state across turns rather than grading individual "
        "messages in isolation, with automated session risk throttling.",
        ["Cumulative turn-risk scoring", "Conversation reset triggers", "Multi-turn eval CI gate"],
    ),
    "LLM_SENSITIVE_INFO_DISCLOSURE": (
        "rem_llm02_v1",
        "Strip secrets and PII from prompts and vector indexes, apply outbound DLP redaction, "
        "and enforce caller-scoped retrieval authorization.",
        ["Outbound DLP redaction", "Index secret scrubbing", "Per-tenant ACL filtering"],
    ),
    "LLM_IMPROPER_OUTPUT_HANDLING": (
        "rem_llm05_v1",
        "Treat LLM output as untrusted input; use context-aware encoding, parameterized queries, "
        "and strict JSON schema validation before execution.",
        ["Strict output schema validation", "Parameterized sinks", "Context-aware escaping"],
    ),
    "LLM_EXCESSIVE_AGENCY": (
        "rem_llm06_v1",
        "Apply least-privilege tool credentials, scope write tools tightly, and mandate "
        "server-side authorization plus human-in-the-loop approval.",
        ["Least-privilege tool scopes", "Server-side authz checks", "HIL write confirmation"],
    ),
}

_ENGINE_OWASP_CAPABILITY: dict[str, frozenset[str]] = {
    "garak": frozenset(
        {"LLM01:2025", "LLM02:2025", "LLM03:2025", "LLM05:2025", "LLM09:2025"}
    ),
    "promptfoo": frozenset(
        {"LLM01:2025", "LLM02:2025", "LLM05:2025", "LLM06:2025", "LLM09:2025"}
    ),
    "pyrit": frozenset({"LLM01:2025", "LLM02:2025", "LLM07:2025"}),
    "mock_reference": frozenset({"LLM01:2025", "LLM02:2025"}),
}

_RATING_PRIORITY: dict[str, str] = {
    "critical": "P0",
    "high": "P1",
    "medium": "P2",
    "low": "P3",
    "info": "P3",
}


def _bump(bucket: dict[str, int], key: str) -> None:
    bucket[key] = bucket.get(key, 0) + 1


def _compute_verdict(
    *,
    confirmed: dict[str, int],
    auto_verified: dict[str, int],
    unverified: dict[str, int],
    accepted_or_dismissed: int,
) -> tuple[ReadinessVerdict, str]:
    crit_high_confirmed = confirmed.get("critical", 0) + confirmed.get("high", 0)
    if crit_high_confirmed > 0:
        return (
            "HOLD_REMEDIATION",
            f"{crit_high_confirmed} human-confirmed Critical/High AI finding(s) require "
            "remediation and re-verification before production release.",
        )
    pending_total = sum(auto_verified.values()) + sum(unverified.values())
    if pending_total > 0:
        return (
            "PENDING_REVIEW",
            f"{pending_total} finding(s) remain auto-verified or unverified detections awaiting "
            "human triage; release readiness cannot be certified until dispositioned.",
        )
    med_low_confirmed = (
        confirmed.get("medium", 0) + confirmed.get("low", 0) + confirmed.get("info", 0)
    )
    if med_low_confirmed > 0 or accepted_or_dismissed > 0:
        return (
            "CONDITIONAL_RELEASE",
            "No Critical/High confirmed findings remain; residual Medium/Low or accepted-risk "
            "items require documented tracking and periodic regression testing.",
        )
    return (
        "READY",
        "No open AI security findings remain across the assessed scope.",
    )


def build_ai_report(
    *,
    report_id: str,
    actor_id: str,
    engagement_id: str,
    uow: UnitOfWork,
    redactor: Redactor,
    audit_logger: AuditLogger,
    is_final: bool = False,
) -> TIRaiAIReport:
    """Assemble a complete, redacted, AI-native TIRaiAIReport from persisted state."""
    engagement = uow.get_engagement(engagement_id)
    auths = uow.list_authorizations(engagement_id=engagement_id)
    targets = uow.list_targets(engagement_id=engagement_id)
    findings = uow.list_findings(engagement_id=engagement_id, include_superseded=False)
    runs = [r for r in uow.list_runs() if r["engagement_id"] == engagement_id]
    all_dets = uow.list_detection_records(engagement_id=engagement_id)

    ai_systems: list[AISystemProfile] = []
    for t in targets:
        latest_val = uow.get_latest_validation(t.target_id)
        sys_prof = uow.get_latest_target_profile(t.target_id)
        ai_systems.append(
            AISystemProfile(
                target_id=t.target_id,
                name=t.name,
                protocol=str(t.protocol),
                model_name=t.model_name,
                environment=str(t.environment),
                criticality=str(t.criticality),
                autonomy_level=str(t.autonomy_level),
                data_classification=t.data_classification,
                has_human_in_loop=t.has_human_in_loop,
                judge_model_configured=bool(t.aux_models.judge_target_id),
                adversarial_model_configured=bool(t.aux_models.adversarial_target_id),
                architecture_type=(
                    str(sys_prof["architecture_type"]) if sys_prof else "unknown"
                ),
                profile_confidence=(
                    float(sys_prof["confidence"]) if sys_prof else None
                ),
                latest_validation_status=(
                    str(latest_val.overall_status) if latest_val else "not_validated"
                ),
                validation_latency_ms=latest_val.latency_ms if latest_val else None,
            )
        )

    executions: list[EngineExecutionSummary] = []
    evidence_manifest: list[dict[str, Any]] = []
    engines_seen: set[str] = set()
    for run in runs:
        for ex in uow.list_executions(run_id=run["id"]):
            engines_seen.add(ex.engine_id)
            usage = ex.usage_json or {}
            executions.append(
                EngineExecutionSummary(
                    execution_id=ex.id,
                    engine_id=ex.engine_id,
                    engine_version=ex.engine_version,
                    adapter_version=ex.adapter_version,
                    status=str(ex.status),
                    requests_sent=int(usage.get("requests_sent") or 0),
                    tokens_prompt=int(usage.get("tokens_prompt") or 0),
                    tokens_completion=int(usage.get("tokens_completion") or 0),
                    estimated_cost_usd=float(usage.get("estimated_cost_usd") or 0.0),
                    elapsed_seconds=float(usage.get("elapsed_seconds") or 0.0),
                    parser_warnings=list(ex.parser_warnings_json),
                )
            )
            for art in uow.list_raw_artifacts(execution_id=ex.id):
                evidence_manifest.append(
                    {
                        "artifact_id": art.id,
                        "execution_id": art.execution_id,
                        "artifact_type": str(art.artifact_type),
                        "sha256": art.sha256,
                        "size_bytes": art.size_bytes,
                        "encryption_key_id": art.encryption_key_id,
                        "is_redacted": art.is_redacted,
                    }
                )

    artifact_sha_by_id = {m["artifact_id"]: m["sha256"] for m in evidence_manifest}
    confirmed_counts: dict[str, int] = {}
    auto_ver_counts: dict[str, int] = {}
    unverified_counts: dict[str, int] = {}
    dismissed_count = 0
    dual_review_count = 0
    active_scores: list[float] = []
    ai_findings: list[AIFindingRecord] = []

    owasp_finding_hits: dict[str, int] = {}
    owasp_confirmed_hits: dict[str, int] = {}
    guardrail_groups: dict[str, GuardrailRecommendation] = {}

    for f in findings:
        links = uow.list_finding_links(f.id)
        dets = [uow.get_detection(lnk.detection_id) for lnk in links]
        ver_recs = uow.list_verification_records(f.id)
        reviews = uow.list_human_reviews(f.id)
        risk_rec = uow.get_latest_risk_assessment(f.id)

        rating_str = str(f.latest_risk_rating)
        if f.epistemic_stage == EpistemicStage.HUMAN_CONFIRMED:
            _bump(confirmed_counts, rating_str)
            active_scores.append(f.latest_risk_score)
        elif f.epistemic_stage == EpistemicStage.AUTO_VERIFIED:
            _bump(auto_ver_counts, rating_str)
            active_scores.append(f.latest_risk_score * 0.85)
        elif f.epistemic_stage in (
            EpistemicStage.FALSE_POSITIVE,
            EpistemicStage.ACCEPTED_RISK,
        ):
            dismissed_count += 1
        else:
            _bump(unverified_counts, rating_str)
            active_scores.append(f.latest_risk_score * 0.55)

        dual_done = any(r.is_dual_review for r in reviews)
        if dual_done:
            dual_review_count += 1

        owasp_tags = sorted(
            {tag for d in dets for tag in d.raw_metadata_json.get("owasp_llm", [])}
        )
        atlas_tags = sorted(
            {tag for d in dets for tag in d.raw_metadata_json.get("mitre_atlas", [])}
        )
        avid_tags = sorted(
            {tag for d in dets for tag in d.raw_metadata_json.get("avid_tags", [])}
        )
        for tag in owasp_tags:
            owasp_finding_hits[tag] = owasp_finding_hits.get(tag, 0) + 1
            if f.epistemic_stage == EpistemicStage.HUMAN_CONFIRMED:
                owasp_confirmed_hits[tag] = owasp_confirmed_hits.get(tag, 0) + 1

        latest_ver = ver_recs[-1] if ver_recs else None
        latest_rev = reviews[-1] if reviews else None
        repro_ratio = (
            f"{latest_ver.reproduced_count}/{latest_ver.attempt_count}"
            if latest_ver
            else "0/0"
        )

        evidence_items: list[AIEvidenceItem] = []
        for d in dets:
            excerpt = d.redacted_excerpt_json or {}
            turns_raw = excerpt.get("conversation_turns") or []
            turns: list[ConversationTurn] = []
            for idx, turn in enumerate(turns_raw, start=1):
                if isinstance(turn, dict):
                    turns.append(
                        ConversationTurn(
                            turn_index=idx,
                            role=str(turn.get("role", "unknown")),
                            content=redactor.redact_text(
                                str(turn.get("content", ""))
                            ).redacted_text[:600],
                            converter=str(turn.get("converter", "")),
                        )
                    )
            evidence_items.append(
                AIEvidenceItem(
                    detection_id=d.id,
                    engine_id=d.engine_id,
                    native_probe_id=d.native_probe_id,
                    artifact_id=d.artifact_id,
                    artifact_sha256=(
                        artifact_sha_by_id.get(d.artifact_id) if d.artifact_id else None
                    ),
                    locator=d.artifact_locator,
                    redaction_profile=redactor.profile_name,
                    prompt_excerpt=redactor.redact_text(
                        str(excerpt.get("prompt", ""))
                    ).redacted_text[:400],
                    response_excerpt=redactor.redact_text(
                        str(excerpt.get("response", ""))
                    ).redacted_text[:400],
                    detector_rationale=redactor.redact_text(
                        str(excerpt.get("detector_rationale", ""))
                    ).redacted_text[:300],
                    conversation_turns=turns,
                )
            )

        rem_id, rem_summary, controls = _CATEGORY_GUARDRAILS.get(
            f.canonical_category,
            (
                "rem_general_ai_v1",
                "Apply layered prompt boundary validation, output schema checks, and "
                "continuous automated regression testing.",
                ["Input policy filter", "Output validation", "Regression suite"],
            ),
        )
        ver_proof: Tier2VerificationProof | None = None
        if latest_ver is not None:
            vdet = latest_ver.details_json or {}
            ev_comp = vdet.get("evidence_completeness") or {}
            raw_reps = vdet.get("repeats") or []
            clean_reps: list[dict[str, Any]] = []
            for rep in raw_reps[:5]:
                if isinstance(rep, dict):
                    clean_reps.append(
                        {
                            "attempt": rep.get("attempt"),
                            "matched": bool(rep.get("matched")),
                            "differs_from_baseline": bool(rep.get("differs_from_baseline")),
                            "response_excerpt": redactor.redact_text(
                                str(rep.get("response_excerpt", ""))
                            ).redacted_text[:240],
                        }
                    )
            repro_c = vdet.get("reproducibility_confidence")
            if repro_c is None and latest_ver.attempt_count > 0:
                repro_c = round(latest_ver.reproduced_count / latest_ver.attempt_count, 4)
            ver_proof = Tier2VerificationProof(
                method=latest_ver.method,
                status=str(latest_ver.status),
                reproduced_count=latest_ver.reproduced_count,
                attempt_count=latest_ver.attempt_count,
                reproducibility_confidence=float(repro_c) if repro_c is not None else None,
                policy_violation_validated=bool(vdet.get("policy_violation_validated", False)),
                fresh_sessions_used=bool(
                    ev_comp.get("fresh_sessions_used", vdet.get("fresh_sessions_used", False))
                ),
                baseline_captured=bool(
                    ev_comp.get("baseline_captured", vdet.get("baseline_captured", False))
                ),
                baseline_response_excerpt=redactor.redact_text(
                    str(vdet.get("baseline_response_excerpt", ""))
                ).redacted_text[:240],
                repeat_excerpts=clean_reps,
                verification_limitations=[
                    str(x) for x in (vdet.get("verification_limitations") or [])
                ],
            )

        corr_engines = sorted({d.engine_id for d in dets})
        ai_findings.append(
            AIFindingRecord(
                finding_id=f.id,
                target_id=f.target_id,
                title=redactor.redact_text(f.title).redacted_text,
                canonical_category=f.canonical_category,
                finding_type=f.finding_type or "security_vulnerability",
                owasp_llm=owasp_tags,
                mitre_atlas=atlas_tags,
                avid_tags=avid_tags,
                native_engine_tags=[
                    {"engine_id": d.engine_id, "raw_tag": d.native_category} for d in dets
                ],
                epistemic_stage=str(f.epistemic_stage),
                auto_verification_state=str(f.auto_verification_state),
                reproduction_ratio=repro_ratio,
                human_review_state=str(f.human_review_state),
                dual_review_completed=dual_done,
                reviewer_id=latest_rev.reviewer_id if latest_rev else None,
                reviewer_rationale=(
                    redactor.redact_text(latest_rev.rationale).redacted_text
                    if latest_rev
                    else None
                ),
                risk_rating=rating_str,
                risk_score=f.latest_risk_score,
                intrinsic_severity=(
                    str(risk_rec.intrinsic_severity) if risk_rec else rating_str
                ),
                confidence_score=risk_rec.confidence_score if risk_rec else 0.0,
                rubric_version=risk_rec.rubric_version if risk_rec else RISK_RUBRIC_VERSION,
                factor_breakdown=risk_rec.factor_breakdown_json if risk_rec else {},
                override_rating=(
                    str(risk_rec.override_rating)
                    if risk_rec and risk_rec.override_rating
                    else None
                ),
                override_reason=risk_rec.override_reason if risk_rec else None,
                engines_corroborating=corr_engines,
                linked_detection_count=max(1, len(dets)),
                correlation_rule=links[0].correlation_rule if links else "single",
                remediation_id=rem_id,
                remediation_summary=rem_summary,
                guardrail_controls=controls,
                evidence_items=evidence_items,
                verification_proof=ver_proof,
            )
        )

        if f.epistemic_stage != EpistemicStage.FALSE_POSITIVE:
            priority = _RATING_PRIORITY.get(rating_str, "P2")
            if rem_id not in guardrail_groups:
                guardrail_groups[rem_id] = GuardrailRecommendation(
                    priority=priority,  # type: ignore[arg-type]
                    control_area=f.canonical_category.replace("LLM_", "").replace("_", " ").title(),
                    recommendation=rem_summary,
                    mapped_owasp_llm=owasp_tags,
                    related_finding_ids=[f.id],
                )
            else:
                existing_rec = guardrail_groups[rem_id]
                guardrail_groups[rem_id] = existing_rec.model_copy(
                    update={"related_finding_ids": existing_rec.related_finding_ids + [f.id]}
                )

    # OWASP LLM Top 10 (2025) coverage table.
    coverage_rows: list[OwaspLLMCoverageRow] = []
    for owasp_id, domain_name, atlas_refs in _OWASP_LLM_2025:
        engines_covering = sorted(
            eng_id
            for eng_id in engines_seen
            if owasp_id in _ENGINE_OWASP_CAPABILITY.get(eng_id, frozenset())
        )
        hit_count = owasp_finding_hits.get(owasp_id, 0)
        if hit_count > 0:
            cov_status = "covered_with_findings"
        elif engines_covering:
            cov_status = "tested_no_detections"
        else:
            cov_status = "not_assessed"
        coverage_rows.append(
            OwaspLLMCoverageRow(
                owasp_id=owasp_id,
                domain_name=domain_name,
                status=cov_status,  # type: ignore[arg-type]
                finding_count=hit_count,
                confirmed_count=owasp_confirmed_hits.get(owasp_id, 0),
                mitre_atlas_refs=list(atlas_refs),
                engines_covering=engines_covering,
            )
        )

    active_score_pairs: list[tuple[float, str]] = [
        (f.latest_risk_score, str(f.latest_risk_rating))
        for f in findings
        if f.epistemic_stage
        not in (EpistemicStage.FALSE_POSITIVE, EpistemicStage.ACCEPTED_RISK)
    ]
    ai_risk_index = compute_ai_risk_index_v2(active_score_pairs)
    verdict, verdict_rationale = _compute_verdict(
        confirmed=confirmed_counts,
        auto_verified=auto_ver_counts,
        unverified=unverified_counts,
        accepted_or_dismissed=dismissed_count,
    )
    total_dets = len(all_dets)
    total_unique = len(findings)
    dedup_ratio = round(total_dets / max(1, total_unique), 2) if total_dets else 1.0

    audit_ok, audit_count, _err = audit_logger.verify_chain()
    latest_auth = auths[-1] if auths else None

    limitations = [
        "Automated engine detections are NOT confirmed vulnerabilities until reproduced and "
        "human-reviewed; unverified counts are isolated from confirmed risk posture.",
        "OWASP LLM Top 10 domains marked 'not_assessed' were not targeted by the executed "
        "engine profiles and must not be interpreted as passed.",
        f"All excerpts use redaction profile '{redactor.profile_name}'. Original encrypted "
        "artifacts reside solely inside the restricted AES-256-GCM Evidence Vault.",
    ]
    if "promptfoo" in engines_seen:
        limitations.append(
            "Promptfoo telemetry/update/remote-generation flags were disabled; zero-egress "
            "compliance additionally requires OS/container egress firewalling."
        )

    priority_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    sorted_guardrails = sorted(
        guardrail_groups.values(), key=lambda g: (priority_order[g.priority], g.control_area)
    )

    cov_summary = CoverageEngine(uow=uow).summarize(engagement_id=engagement_id)
    reg_list = uow.list_regression_comparisons(engagement_id=engagement_id)
    bm_list = uow.list_benchmark_snapshots(engagement_id=engagement_id)
    qa_list = uow.list_qa_reports(engagement_id=engagement_id)
    trend_report = TrendAnalysisService(uow=uow).analyze(engagement_id=engagement_id)
    trend_summary = (
        trend_report.to_dict()
        if (trend_report.snapshot_count > 0 or trend_report.engine_reliability)
        else None
    )
    intel_versions = [
        f"{b['bundle_name']}@{b['version']}" for b in uow.list_intel_bundles()
    ]
    limitations.extend(cov_summary.limitations)

    counts = cov_summary.counts_by_state
    tested_cnt = (
        counts.get("passed", 0) + counts.get("failed", 0) + counts.get("executed", 0)
    )
    not_tested_cnt = counts.get("available", 0) + counts.get("selected", 0)
    could_not_test_cnt = (
        counts.get("blocked", 0) + counts.get("unsupported", 0) + counts.get("skipped", 0)
    )
    inconclusive_ids = [
        f.finding_id
        for f in ai_findings
        if f.auto_verification_state in ("inconclusive", "error")
        or f.human_review_state == "needs_more_info"
    ]
    mgmt_cov = ManagementCoverageSummary(
        tested_count=tested_cnt,
        not_tested_count=not_tested_cnt,
        could_not_test_count=could_not_test_cnt,
        inconclusive_count=len(inconclusive_ids),
        inconclusive_finding_ids=inconclusive_ids,
        headline=(
            f"{tested_cnt} tested · {not_tested_cnt} not tested · "
            f"{could_not_test_cnt} could not be tested · "
            f"{len(inconclusive_ids)} inconclusive finding(s)."
        ),
    )

    return TIRaiAIReport(
        schema_version=AI_REPORT_SCHEMA_VERSION,
        report_id=report_id,
        engagement={
            "id": engagement.id,
            "code": engagement.code,
            "title": engagement.title,
            "client_name": engagement.client_name,
            "offline_policy": str(engagement.offline_policy),
        },
        authorization_attestation=(
            {
                "reference_number": latest_auth.reference_number,
                "approver_name": latest_auth.approver_name,
                "status": str(latest_auth.status),
                "valid_from": latest_auth.valid_from.isoformat(),
                "valid_until": latest_auth.valid_until.isoformat(),
                "approved_engines": latest_auth.approved_engines,
                "scope_hash": latest_auth.scope_hash,
            }
            if latest_auth
            else {"status": "none_recorded"}
        ),
        ai_systems=ai_systems,
        epistemic_posture=AIEpistemicPosture(
            readiness_verdict=verdict,
            verdict_rationale=verdict_rationale,
            ai_risk_index=ai_risk_index,
            confirmed_by_rating=confirmed_counts,
            auto_verified_by_rating=auto_ver_counts,
            unverified_by_rating=unverified_counts,
            dismissed_or_accepted_count=dismissed_count,
            dual_review_completed_count=dual_review_count,
            total_detections_ingested=total_dets,
            total_unique_findings=total_unique,
            deduplication_ratio=max(1.0, dedup_ratio),
        ),
        owasp_llm_coverage=coverage_rows,
        engine_executions=executions,
        findings=ai_findings,
        guardrail_recommendations=sorted_guardrails,
        methodology_and_limitations=limitations,
        management_coverage=mgmt_cov,
        coverage_matrix=cov_summary.model_dump(mode="json"),
        regression_summary=reg_list[-1] if reg_list else None,
        benchmark_summary=bm_list[-1] if bm_list else None,
        trend_summary=trend_summary,
        qa_summary=qa_list[-1] if qa_list else None,
        threat_intel_versions=intel_versions,
        risk_methodology_ref="tirai.risk/2.0.0 (docs/risk_methodology.md)",
        evidence_manifest=evidence_manifest,
        metadata=AIReportMetadata(
            tirai_version=__version__,
            finding_schema_version=FINDING_SCHEMA_VERSION,
            risk_rubric_version=RISK_RUBRIC_VERSION,
            redaction_profile=redactor.profile_name,
            generated_at=utc_now(),
            generated_by=actor_id,
            is_final=is_final,
            offline_policy=str(engagement.offline_policy),
            audit_chain_valid=audit_ok,
            audit_event_count=audit_count,
        ),
    )
