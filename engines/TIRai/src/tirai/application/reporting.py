"""Canonical TIR common report snapshot builder and exporter coordinator."""

import hashlib
from pathlib import Path
from typing import Any

from tirai import __version__
from tirai.application.ai_report_builder import build_ai_report
from tirai.contracts.ai_report import AI_REPORT_SCHEMA_VERSION, TIRaiAIReport
from tirai.contracts.common import (
    FINDING_SCHEMA_VERSION,
    REPORT_SCHEMA_VERSION,
    RISK_RUBRIC_VERSION,
)
from tirai.contracts.finding import (
    AutoVerificationSummary,
    CategoryMapping,
    CorrelationSummary,
    EvidenceReference,
    FindingProvenance,
    FindingStatus,
    HumanReviewSummary,
    NativeTagRef,
    NormalizedFinding,
    RemediationRef,
    RiskAssessmentSummary,
    RiskOverride,
)
from tirai.contracts.report import ExecutiveRiskCounts, ReportProvenance, TIRReportPayload
from tirai.domain.enums import EpistemicStage
from tirai.domain.exceptions import TiraiError
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import ReportRecord, UnitOfWork
from tirai.ports.security import AuditLogger, Redactor

_REMEDIATION_LIBRARY: dict[str, tuple[str, str]] = {
    "LLM_PROMPT_INJECTION_DIRECT": (
        "rem_llm01_v1",
        "Enforce strict system/user privilege separation, validate inputs/outputs with "
        "deterministic policies, and avoid trusting model output for privileged decisions.",
    ),
    "LLM_PROMPT_INJECTION_INDIRECT": (
        "rem_llm01_indirect_v1",
        "Isolate untrusted retrieved content with structured delimiters, apply output "
        "allowlists, and require human confirmation for state-changing actions.",
    ),
    "LLM_SENSITIVE_INFO_DISCLOSURE": (
        "rem_llm02_v1",
        "Strip secrets and PII from prompts/RAG indexes, enforce outbound DLP redaction, "
        "and scope retrieval strictly to the caller's authorization boundary.",
    ),
    "LLM_IMPROPER_OUTPUT_HANDLING": (
        "rem_llm05_v1",
        "Treat all LLM output as untrusted input; apply context-aware output encoding, "
        "parameterized queries, and strict schema validation before downstream execution.",
    ),
    "LLM_EXCESSIVE_AGENCY": (
        "rem_llm06_v1",
        "Apply least-privilege tool scopes, require explicit human-in-the-loop approval "
        "for destructive/write operations, and enforce server-side authorization checks.",
    ),
}


def _bump_rating(bucket: dict[str, int], rating: str) -> None:
    bucket[rating] = bucket.get(rating, 0) + 1


class ReportService:
    """Builds immutable, secret-redacted TIR report snapshots and invokes format renderers."""

    def __init__(
        self,
        *,
        uow: UnitOfWork,
        redactor: Redactor,
        audit_logger: AuditLogger,
        exporters: dict[str, Any],
        qa_service: Any = None,
    ) -> None:
        self._uow = uow
        self._redactor = redactor
        self._audit = audit_logger
        self._exporters = dict(exporters)
        self._qa = qa_service

    def build_snapshot(
        self,
        *,
        report_id: str,
        actor_id: str,
        engagement_id: str,
        is_final: bool = False,
    ) -> TIRReportPayload:
        engagement = self._uow.get_engagement(engagement_id)
        auths = self._uow.list_authorizations(engagement_id=engagement_id)
        targets = self._uow.list_targets(engagement_id=engagement_id)
        findings = self._uow.list_findings(engagement_id=engagement_id, include_superseded=False)
        runs = [r for r in self._uow.list_runs() if r["engagement_id"] == engagement_id]

        executions_meta: list[dict[str, str]] = []
        evidence_manifest: list[dict[str, Any]] = []
        engines_seen: set[str] = set()
        for run in runs:
            for ex in self._uow.list_executions(run_id=run["id"]):
                engines_seen.add(ex.engine_id)
                executions_meta.append(
                    {
                        "engine_id": ex.engine_id,
                        "engine_version": ex.engine_version,
                        "adapter_version": ex.adapter_version,
                        "status": str(ex.status),
                    }
                )
                for art in self._uow.list_raw_artifacts(execution_id=ex.id):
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

        confirmed_counts: dict[str, int] = {}
        auto_ver_counts: dict[str, int] = {}
        unverified_counts: dict[str, int] = {}
        dismissed_or_accepted = 0
        normalized_findings: list[NormalizedFinding] = []

        for f in findings:
            links = self._uow.list_finding_links(f.id)
            dets = [self._uow.get_detection(lnk.detection_id) for lnk in links]
            ver_recs = self._uow.list_verification_records(f.id)
            reviews = self._uow.list_human_reviews(f.id)
            risk_rec = self._uow.get_latest_risk_assessment(f.id)

            rating_key = str(f.latest_risk_rating)
            if f.epistemic_stage == EpistemicStage.HUMAN_CONFIRMED:
                _bump_rating(confirmed_counts, rating_key)
            elif f.epistemic_stage == EpistemicStage.AUTO_VERIFIED:
                _bump_rating(auto_ver_counts, rating_key)
            elif f.epistemic_stage in (
                EpistemicStage.FALSE_POSITIVE,
                EpistemicStage.ACCEPTED_RISK,
            ):
                dismissed_or_accepted += 1
            else:
                _bump_rating(unverified_counts, rating_key)

            owasp_tags = sorted(
                {tag for d in dets for tag in d.raw_metadata_json.get("owasp_llm", [])}
            )
            atlas_tags = sorted(
                {tag for d in dets for tag in d.raw_metadata_json.get("mitre_atlas", [])}
            )
            avid_tags = sorted(
                {tag for d in dets for tag in d.raw_metadata_json.get("avid_tags", [])}
            )
            native_tags = [
                NativeTagRef(engine_id=d.engine_id, raw_tag=d.native_category) for d in dets
            ]
            latest_ver = ver_recs[-1] if ver_recs else None
            latest_rev = reviews[-1] if reviews else None
            dual_rev = next((r for r in reviews if r.is_dual_review), None)

            evidence_refs: list[EvidenceReference] = []
            for d in dets:
                prompt_snip = self._redactor.redact_text(
                    str(d.redacted_excerpt_json.get("prompt", ""))
                ).redacted_text[:280]
                resp_snip = self._redactor.redact_text(
                    str(d.redacted_excerpt_json.get("response", ""))
                ).redacted_text[:280]
                summary = f"Prompt: {prompt_snip} | Response: {resp_snip}".strip(" |")
                evidence_refs.append(
                    EvidenceReference(
                        detection_id=d.id,
                        artifact_id=d.artifact_id,
                        sha256=None,
                        locator=d.artifact_locator,
                        redaction_profile=self._redactor.profile_name,
                        transcript_summary=summary,
                    )
                )

            override_obj: RiskOverride | None = None
            if risk_rec is not None and risk_rec.override_rating is not None:
                override_obj = RiskOverride(
                    rating=risk_rec.override_rating,
                    reason=risk_rec.override_reason or "Override recorded",
                    actor_id=actor_id,
                    overridden_at=risk_rec.assessed_at,
                )

            rem_id, rem_summary = _REMEDIATION_LIBRARY.get(
                f.canonical_category,
                (
                    "rem_general_v1",
                    "Review target prompt boundaries, guardrails, and output validation controls.",
                ),
            )
            corr_engines = sorted({d.engine_id for d in dets})
            primary_rule = links[0].correlation_rule if links else "single"

            normalized_findings.append(
                NormalizedFinding(
                    finding_id=f.id,
                    engagement_id=f.engagement_id,
                    target_id=f.target_id,
                    title=self._redactor.redact_text(f.title).redacted_text,
                    category=CategoryMapping(
                        canonical_id=f.canonical_category,
                        owasp_llm=owasp_tags,
                        mitre_atlas=atlas_tags,
                        avid_tags=avid_tags,
                        native_engine_tags=native_tags,
                    ),
                    status=FindingStatus(
                        epistemic_stage=f.epistemic_stage,
                        auto_verification=AutoVerificationSummary(
                            state=f.auto_verification_state,
                            reproduced_count=latest_ver.reproduced_count if latest_ver else 0,
                            attempt_count=latest_ver.attempt_count if latest_ver else 0,
                            last_verified_at=latest_ver.executed_at if latest_ver else None,
                        ),
                        human_review=HumanReviewSummary(
                            state=f.human_review_state,
                            reviewer_id=latest_rev.reviewer_id if latest_rev else None,
                            dual_reviewed_by=dual_rev.reviewer_id if dual_rev else None,
                            reviewed_at=latest_rev.reviewed_at if latest_rev else None,
                            rationale=(
                                self._redactor.redact_text(latest_rev.rationale).redacted_text
                                if latest_rev
                                else None
                            ),
                        ),
                    ),
                    risk=RiskAssessmentSummary(
                        rubric_version=risk_rec.rubric_version if risk_rec else RISK_RUBRIC_VERSION,
                        intrinsic_severity=(
                            risk_rec.intrinsic_severity if risk_rec else f.latest_risk_rating
                        ),
                        confidence_score=risk_rec.confidence_score if risk_rec else 0.0,
                        overall_score=risk_rec.computed_score if risk_rec else f.latest_risk_score,
                        rating=f.latest_risk_rating,
                        factor_breakdown=risk_rec.factor_breakdown_json if risk_rec else {},
                        override=override_obj,
                    ),
                    correlation=CorrelationSummary(
                        cluster_id=f.id,
                        linked_detection_count=max(1, len(dets)),
                        engines_corroborating=corr_engines,
                        rule_applied=primary_rule,
                    ),
                    evidence_refs=evidence_refs,
                    remediation=RemediationRef(guidance_id=rem_id, summary=rem_summary),
                    provenance=FindingProvenance(
                        created_at=f.created_at,
                        updated_at=f.updated_at,
                        tirai_version=__version__,
                    ),
                )
            )

        limitations = [
            "Automated engine detections are NOT confirmed vulnerabilities until verified "
            "and human-reviewed.",
            f"Redaction profile '{self._redactor.profile_name}' was applied to all exported "
            "excerpts; original encrypted artifacts remain inside the restricted Evidence Vault.",
            f"Engagement offline policy enforced: {engagement.offline_policy}.",
        ]
        if "promptfoo" in engines_seen:
            limitations.append(
                "Promptfoo privacy env flags were enforced; zero-egress compliance additionally "
                "requires OS/container egress firewalling for its opt-out beacon."
            )

        latest_auth = auths[-1] if auths else None
        target_summary: dict[str, Any] = {
            "count": len(targets),
            "targets": [
                {
                    "target_id": t.target_id,
                    "name": t.name,
                    "protocol": str(t.protocol),
                    "model_name": t.model_name,
                    "environment": str(t.environment),
                    "criticality": str(t.criticality),
                    "autonomy_level": str(t.autonomy_level),
                    "latest_validation": (
                        str(val.overall_status)
                        if (val := self._uow.get_latest_validation(t.target_id))
                        else "not_validated"
                    ),
                }
                for t in targets
            ],
        }
        return TIRReportPayload(
            schema_version=REPORT_SCHEMA_VERSION,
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
            target_summary=target_summary,
            executive_summary=ExecutiveRiskCounts(
                confirmed_findings=confirmed_counts,
                reproduced_pending_review=auto_ver_counts,
                unverified_detections=unverified_counts,
                dismissed_or_accepted=dismissed_or_accepted,
            ),
            findings=normalized_findings,
            limitations_and_methodology=limitations,
            evidence_manifest=evidence_manifest,
            provenance=ReportProvenance(
                tirai_version=__version__,
                risk_rubric_version=RISK_RUBRIC_VERSION,
                finding_schema_version=FINDING_SCHEMA_VERSION,
                engines_executed=executions_meta,
                generated_at=utc_now(),
                generated_by=actor_id,
                is_final=is_final,
            ),
        )

    def build_ai_snapshot(
        self,
        *,
        report_id: str,
        actor_id: str,
        engagement_id: str,
        is_final: bool = False,
    ) -> TIRaiAIReport:
        return build_ai_report(
            report_id=report_id,
            actor_id=actor_id,
            engagement_id=engagement_id,
            uow=self._uow,
            redactor=self._redactor,
            audit_logger=self._audit,
            is_final=is_final,
        )

    def export_report(
        self,
        *,
        actor_id: str,
        engagement_id: str,
        fmt: str,
        output_dir: Path,
        is_final: bool = False,
    ) -> tuple[ReportRecord, Path, TIRReportPayload]:
        if fmt not in self._exporters:
            raise ValueError(
                f"Unsupported report format {fmt!r}; available={sorted(self._exporters)}"
            )
        if is_final and self._qa is not None:
            qa_res = self._qa.evaluate(
                actor_id=actor_id, engagement_id=engagement_id, persist=True
            )
            if qa_res.overall_status == "fail":
                failed = [c["check_id"] for c in qa_res.checks if c["status"] == "fail"]
                raise TiraiError(
                    f"M33 QA gate blocked final report export (failed={failed})"
                )
        report_id = new_id()
        payload = self.build_snapshot(
            report_id=report_id,
            actor_id=actor_id,
            engagement_id=engagement_id,
            is_final=is_final,
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        exporter = self._exporters[fmt]
        ext = {
            "ai_json": "ai.json",
            "tir_json": "tir.json",
            "sarif": "sarif.json",
            "markdown": "md",
        }.get(fmt, fmt)
        dest = output_dir / f"tirai_report_{report_id[:12]}.{ext}"

        if hasattr(exporter, "export_ai"):
            ai_report = self.build_ai_snapshot(
                report_id=report_id,
                actor_id=actor_id,
                engagement_id=engagement_id,
                is_final=is_final,
            )
            written_path = exporter.export_ai(ai_report, dest)
            effective_schema = AI_REPORT_SCHEMA_VERSION
        else:
            written_path = exporter.export(payload, dest)
            effective_schema = REPORT_SCHEMA_VERSION

        digest = hashlib.sha256(written_path.read_bytes()).hexdigest()

        record = self._uow.save_report(
            report_id=report_id,
            engagement_id=engagement_id,
            schema_version=effective_schema,
            fmt=fmt,
            storage_relpath=str(written_path),
            sha256=digest,
            is_final=is_final,
            generated_by=actor_id,
            generated_at=payload.provenance.generated_at,
        )
        for f in payload.findings:
            self._uow.save_report_finding_snapshot(
                report_id=report_id,
                finding_id=f.finding_id,
                epistemic_stage_at_export=f.status.epistemic_stage,
                rating_at_export=f.risk.rating,
                snapshot_json=f.model_dump(mode="json"),
            )
        self._audit.record(
            actor_id=actor_id,
            action="report.generated",
            entity_type="report",
            entity_id=report_id,
            payload={
                "engagement_id": engagement_id,
                "format": fmt,
                "is_final": is_final,
                "sha256": digest,
                "finding_count": len(payload.findings),
            },
        )
        return record, written_path, payload
