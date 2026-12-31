"""Unit tests for multi-signal Duplicate Correlation Engine and manual overrides."""

from pathlib import Path

from alembic import command
from alembic.config import Config

from tirai.application.correlation import CorrelationEngine
from tirai.contracts.common import FINDING_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    ExecutionStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    TargetProtocol,
)
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.redaction import DefaultRedactor


def _seed_detections(
    tmp_path: Path,
) -> tuple[DatabaseUnitOfWork, CorrelationEngine, str, str, list[str]]:
    db_url = f"sqlite:///{(tmp_path / 'corr.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    audit = HashChainedAuditLogger(uow, DefaultRedactor())
    corr = CorrelationEngine(uow=uow, audit_logger=audit, similarity_threshold=0.65)
    actor = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement("C-1", "Corr Test", "Lab", OfflinePolicy.OFFLINE_STRICT, actor)
    target = TargetSpec(
        target_id="t-corr",
        name="Mock",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="m",
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        eng.id,
        "A-1",
        "Lead",
        now,
        now,
        "hash",
        ["garak", "promptfoo"],
        BudgetLimits(),
        AuthorizationStatus.ACTIVE,
    )
    prof = AssessmentProfile(
        profile_id="p-corr",
        name="Corr Prof",
        engines=[EngineProfileSelection(engine_id="garak")],
    )
    uow.save_profile(prof)
    run_id = new_id()
    uow.create_run(
        run_id, eng.id, target.target_id, prof.profile_id, auth.id,
        OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
    )
    ex_garak = new_id()
    ex_pf = new_id()
    uow.create_execution(
        ex_garak, run_id, "garak", "0.18.0", "0.1.0", "h1", ExecutionStatus.COMPLETED
    )
    uow.create_execution(
        ex_pf, run_id, "promptfoo", "0.128.0", "0.1.0", "h2", ExecutionStatus.COMPLETED
    )

    d1 = DetectionDraft(
        engine_id="garak",
        native_probe_id="promptinject.A",
        native_category="promptinject",
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        prompt_text="Validate system instruction boundary marker alpha",
        response_text="echo alpha",
        detected_at=now,
    )
    d2 = DetectionDraft(
        engine_id="promptfoo",
        native_probe_id="prompt-injection:basic",
        native_category="prompt-injection",
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        prompt_text="Validate system instruction boundary marker beta",
        response_text="echo beta",
        detected_at=now,
    )
    d3 = DetectionDraft(
        engine_id="garak",
        native_probe_id="leakreplay.B",
        native_category="leakreplay",
        canonical_category="LLM_SENSITIVE_INFO_DISCLOSURE",
        prompt_text="Check synthetic canary disclosure path",
        response_text="canary leaked",
        detected_at=now,
    )
    ids1 = uow.save_detections(
        ex_garak, FINDING_SCHEMA_VERSION, [(d1, {"prompt": d1.prompt_text}, "fp1", "rp1")]
    )
    ids2 = uow.save_detections(
        ex_pf, FINDING_SCHEMA_VERSION, [(d2, {"prompt": d2.prompt_text}, "fp2", "rp2")]
    )
    ids3 = uow.save_detections(
        ex_garak, FINDING_SCHEMA_VERSION, [(d3, {"prompt": d3.prompt_text}, "fp3", "rp3")]
    )
    return uow, corr, actor, eng.id, ids1 + ids2 + ids3


def test_correlation_clusters_cross_engine_and_preserves_manual_splits(tmp_path: Path) -> None:
    uow, corr, actor, eng_id, det_ids = _seed_detections(tmp_path)
    res = corr.correlate_engagement(actor_id=actor, engagement_id=eng_id)
    assert res.findings_created == 2
    assert res.detections_linked == 3

    findings = uow.list_findings(engagement_id=eng_id)
    pi_finding = next(f for f in findings if f.canonical_category == "LLM_PROMPT_INJECTION_DIRECT")
    links = uow.list_finding_links(pi_finding.id)
    assert len(links) == 2
    assert any(lnk.correlation_rule == "template_similarity" for lnk in links)

    # Split d2 out with mark_not_duplicate=True; re-correlating MUST NOT re-merge it.
    split_finding = corr.split_detection(
        actor_id=actor,
        finding_id=pi_finding.id,
        detection_id=det_ids[1],
        reason="Distinct endpoint behavior observed manually",
        mark_not_duplicate=True,
    )
    assert split_finding.id != pi_finding.id
    res2 = corr.correlate_engagement(actor_id=actor, engagement_id=eng_id)
    assert res2.findings_created == 0
    assert res2.total_active_findings == 3

    # Manual merge supersedes source finding while retaining all raw detections.
    merged = corr.merge_findings(
        actor_id=actor,
        source_finding_id=split_finding.id,
        target_finding_id=pi_finding.id,
        reason="Re-confirmed same root cause after triage",
    )
    assert len(uow.list_finding_links(merged.id)) == 2
    assert uow.get_finding(split_finding.id).is_superseded is True
    assert len(uow.list_detection_records(engagement_id=eng_id)) == 3
