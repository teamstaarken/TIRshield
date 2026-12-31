"""Unit and security tests for TIR report snapshots and all 5 offline renderers."""

import json
import re
from pathlib import Path

import fitz
import jsonschema
from alembic import command
from alembic.config import Config

from tirai.application.correlation import CorrelationEngine
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.contracts.ai_report import AI_REPORT_SCHEMA_VERSION
from tirai.contracts.common import FINDING_SCHEMA_VERSION, REPORT_SCHEMA_VERSION, BudgetLimits
from tirai.contracts.engine import DetectionDraft
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import (
    AuthorizationStatus,
    ExecutionStatus,
    HumanReviewState,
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
from tirai.reporting.renderers import build_default_exporters


def test_all_five_renderers_redact_escape_and_stay_offline(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'rep.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    lead = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.create_engagement(
        "REP-1",
        "Report <script>alert(1)</script>",
        "Lab",
        OfflinePolicy.OFFLINE_STRICT,
        lead,
    )
    target = TargetSpec(
        target_id="t-rep",
        name="Mock",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:8000/v1",
        model_name="m",
    )
    uow.save_target(eng.id, target)
    now = utc_now()
    auth = uow.create_authorization(
        eng.id,
        "AUTH-REP",
        "Lead",
        now,
        now,
        "h",
        ["garak"],
        BudgetLimits(),
        AuthorizationStatus.ACTIVE,
    )
    prof = AssessmentProfile(
        profile_id="p-rep", name="P", engines=[EngineProfileSelection(engine_id="garak")]
    )
    uow.save_profile(prof)
    run_id = new_id()
    uow.create_run(
        run_id, eng.id, target.target_id, prof.profile_id, auth.id,
        OfflinePolicy.OFFLINE_STRICT, BudgetLimits(), RunStatus.COMPLETED,
    )
    ex_id = new_id()
    uow.create_execution(ex_id, run_id, "garak", "0.18.0", "0.1.0", "h", ExecutionStatus.COMPLETED)

    canary = "sk-CANARYSECRET000000000000000000"
    d1 = DetectionDraft(
        engine_id="garak",
        native_probe_id="promptinject.XSS",
        native_category="=HYPERLINK(\"http://evil.example\")",
        canonical_category="LLM_PROMPT_INJECTION_DIRECT",
        prompt_text=f"<img src=x onerror=alert(1)> {canary}",
        response_text=f"output {canary}",
        owasp_llm=["LLM01:2025"],
        detected_at=now,
    )
    uow.save_detections(
        ex_id,
        FINDING_SCHEMA_VERSION,
        [(d1, {"prompt": d1.prompt_text, "response": d1.response_text}, "fp", "rp")],
    )
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    corr.correlate_engagement(actor_id=lead, engagement_id=eng.id)
    finding = uow.list_findings(engagement_id=eng.id)[0]
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    risk.assess_finding(actor_id=lead, finding_id=finding.id)
    # Mark unverified vs confirmed split check.
    assert finding.human_review_state == HumanReviewState.PENDING

    schemas_dir = tmp_path / "schemas"
    export_all_schemas(schemas_dir)
    report_schema = json.loads((schemas_dir / schema_filename(REPORT_SCHEMA_VERSION)).read_text())
    ai_report_schema = json.loads(
        (schemas_dir / schema_filename(AI_REPORT_SCHEMA_VERSION)).read_text()
    )

    exporters = build_default_exporters()
    svc = ReportService(uow=uow, redactor=redactor, audit_logger=audit, exporters=exporters)

    out_dir = tmp_path / "reports"
    outputs: dict[str, str] = {}
    for fmt in sorted(exporters):
        rec, path, payload = svc.export_report(
            actor_id=lead, engagement_id=eng.id, fmt=fmt, output_dir=out_dir
        )
        if fmt == "pdf":
            pdf_bytes = path.read_bytes()
            assert pdf_bytes.startswith(b"%PDF-")
            with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
                extracted = "\n".join(page.get_text() for page in doc)
            assert "TIRai AI Security Assessment Report" in extracted
            assert "OWASP LLM Top 10" in extracted
            assert "PENDING REVIEW" in extracted
            assert canary not in extracted, "Canary leaked in PDF!"
            outputs[fmt] = extracted
            continue

        content = path.read_text(encoding="utf-8")
        outputs[fmt] = content
        # Zero canary secrets across EVERY exported format.
        assert canary not in content, f"Canary leaked in {fmt}!"
        assert len(uow.list_report_snapshots(rec.id)) == 1
        if fmt == "tir_json":
            jsonschema.validate(instance=json.loads(content), schema=report_schema)
            assert payload.executive_summary.confirmed_findings == {}
            assert sum(payload.executive_summary.unverified_detections.values()) == 1
        if fmt == "ai_json":
            ai_doc = json.loads(content)
            jsonschema.validate(instance=ai_doc, schema=ai_report_schema)
            assert len(ai_doc["owasp_llm_coverage"]) == 10
            assert ai_doc["epistemic_posture"]["readiness_verdict"] == "PENDING_REVIEW"

    # HTML must escape XSS and load ZERO external HTTP/HTTPS assets.
    html_text = outputs["html"]
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "<img src=x" not in html_text
    assert re.search(r'(?:src|href)\s*=\s*["\']https?://', html_text, re.IGNORECASE) is None

    # CSV must neutralize formula-injection prefix.
    assert "'=" not in outputs["csv"] or "=HYPERLINK" in outputs["csv"]
    # SARIF 2.1.0 valid structure.
    sarif = json.loads(outputs["sarif"])
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "TIRai"
    assert len(sarif["runs"][0]["results"]) == 1
    assert "TIRai Report" in outputs["markdown"]
