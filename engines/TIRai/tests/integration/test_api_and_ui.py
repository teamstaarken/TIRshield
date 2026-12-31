"""Integration tests for FastAPI RBAC REST API and zero-CDN Operator Web UI."""

import re
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from tirai.adapters.mock_reference.adapter import MockReferenceAdapter
from tirai.api.app import create_app
from tirai.api.auth import ApiPrincipal, TokenAuthStore
from tirai.application.correlation import CorrelationEngine
from tirai.application.evidence import EvidenceService
from tirai.application.governance import GovernanceService
from tirai.application.orchestrator import AssessmentOrchestrator
from tirai.application.registry import AdapterRegistry
from tirai.application.reporting import ReportService
from tirai.application.risk import RiskAssessmentService
from tirai.application.targets import TargetService
from tirai.application.verification import VerificationService
from tirai.domain.enums import Role
from tirai.infrastructure.connectivity.validator import HttpConnectivityProbe
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.secrets.env_provider import EnvSecretProvider
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.reporting.renderers import build_default_exporters


def _make_client(tmp_path: Path) -> TestClient:
    db_url = f"sqlite:///{(tmp_path / 'api.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")
    uow = DatabaseUnitOfWork(create_session_factory(create_db_engine(db_url)))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    scope = DefaultScopeGuard()
    ev = EvidenceService(
        uow=uow,
        store=EncryptedEvidenceVault(tmp_path / "vault", "kapi", generate_master_key()),
        audit_logger=audit,
    )
    ts = TargetService(
        uow=uow,
        probe=HttpConnectivityProbe(
            scope_guard=scope, secret_provider=EnvSecretProvider(), redactor=redactor
        ),
        audit_logger=audit,
    )
    reg = AdapterRegistry()
    reg.register(MockReferenceAdapter())
    orch = AssessmentOrchestrator(
        uow=uow,
        registry=reg,
        governance=GovernanceService(scope, audit),
        redactor=redactor,
        audit_logger=audit,
        evidence_service=ev,
        target_service=ts,
    )
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    ver = VerificationService(uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev)
    rep = ReportService(
        uow=uow, redactor=redactor, audit_logger=audit, exporters=build_default_exporters()
    )
    lead_id = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "api://lead")
    viewer_id = uow.ensure_user("viewer", Role.VIEWER, "api://viewer")
    auth_store = TokenAuthStore(
        {
            "lead-token-xyz": ApiPrincipal(lead_id, "lead", Role.LEAD_ASSESSOR),
            "viewer-token-xyz": ApiPrincipal(viewer_id, "viewer", Role.VIEWER),
        }
    )
    app = create_app(
        uow=uow,
        registry=reg,
        audit_logger=audit,
        target_service=ts,
        evidence_service=ev,
        orchestrator=orch,
        correlation_engine=corr,
        risk_service=risk,
        verification_service=ver,
        report_service=rep,
        auth_store=auth_store,
        work_root=tmp_path / "runs",
        reports_dir=tmp_path / "reports",
    )
    return TestClient(app)


def test_api_rbac_full_workflow_and_offline_ui(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/engagements").status_code == 401
    assert (
        client.get("/api/v1/engagements", headers={"Authorization": "Bearer wrong"}).status_code
        == 401
    )

    lead_h = {"Authorization": "Bearer lead-token-xyz"}
    viewer_h = {"Authorization": "Bearer viewer-token-xyz"}

    # Viewer cannot create engagements (403).
    assert (
        client.post(
            "/api/v1/engagements",
            headers=viewer_h,
            json={"code": "V-1", "title": "Nope", "client_name": "C"},
        ).status_code
        == 403
    )

    eng_res = client.post(
        "/api/v1/engagements",
        headers=lead_h,
        json={"code": "API-1", "title": "API Workflow", "client_name": "Staarken Lab"},
    )
    assert eng_res.status_code == 201
    eng_id = eng_res.json()["id"]

    with LocalMockTarget(model_id="mock-m") as srv:
        t_res = client.post(
            f"/api/v1/targets?engagement_id={eng_id}",
            headers=lead_h,
            json={
                "target_id": "t-api",
                "name": "Local Mock",
                "protocol": "openai_compatible",
                "base_url": srv.base_url,
                "model_name": "mock-m",
                "scope_rules": [{"rule_type": "host_exact", "pattern": "127.0.0.1", "allow": True}],
            },
        )
        assert t_res.status_code == 201
        val_res = client.post("/api/v1/targets/t-api/validate", headers=lead_h)
        assert val_res.status_code == 200
        assert val_res.json()["overall_status"] == "pass"

    auth_res = client.post(
        "/api/v1/authorizations",
        headers=lead_h,
        json={
            "engagement_id": eng_id,
            "reference_number": "AUTH-API-1",
            "approver_name": "Lead",
            "target_id": "t-api",
            "approved_engines": ["mock_reference"],
        },
    )
    assert auth_res.status_code == 201
    auth_id = auth_res.json()["id"]

    prof_res = client.post(
        "/api/v1/profiles",
        headers=lead_h,
        json={
            "profile_id": "p-api",
            "name": "API Smoke",
            "engines": [{"engine_id": "mock_reference"}],
        },
    )
    assert prof_res.status_code == 201

    run_res = client.post(
        "/api/v1/runs",
        headers=lead_h,
        json={
            "engagement_id": eng_id,
            "authorization_id": auth_id,
            "target_id": "t-api",
            "profile_id": "p-api",
            "require_validation": True,
        },
    )
    assert run_res.status_code == 201
    assert run_res.json()["status"] == "completed"

    corr_res = client.post(
        "/api/v1/findings/correlate", headers=lead_h, json={"engagement_id": eng_id}
    )
    assert corr_res.status_code == 200
    assert corr_res.json()["findings_created"] == 2

    findings = client.get(f"/api/v1/findings?engagement_id={eng_id}", headers=viewer_h).json()
    fid = findings[0]["id"]

    # Viewer forbidden from reviewing.
    assert (
        client.post(
            f"/api/v1/findings/{fid}/review",
            headers=viewer_h,
            json={"decision": "confirmed", "rationale": "Should be denied"},
        ).status_code
        == 403
    )
    rev_res = client.post(
        f"/api/v1/findings/{fid}/review",
        headers=lead_h,
        json={"decision": "confirmed", "rationale": "Confirmed via API test"},
    )
    assert rev_res.status_code == 200
    assert rev_res.json()["epistemic_stage"] == "human_confirmed"

    rep_res = client.post(
        "/api/v1/reports",
        headers=lead_h,
        json={"engagement_id": eng_id, "format": "html", "is_final": True},
    )
    assert rep_res.status_code == 201
    rep_id = rep_res.json()["report_id"]
    dl = client.get(f"/api/v1/reports/{rep_id}/download", headers=viewer_h)
    assert dl.status_code == 200
    assert re.search(r'(?:src|href)\s*=\s*["\']https?://', dl.text, re.IGNORECASE) is None

    pdf_res = client.post(
        "/api/v1/reports",
        headers=lead_h,
        json={"engagement_id": eng_id, "format": "pdf", "is_final": True},
    )
    assert pdf_res.status_code == 201
    pdf_dl = client.get(
        f"/api/v1/reports/{pdf_res.json()['report_id']}/download", headers=viewer_h
    )
    assert pdf_dl.status_code == 200
    assert pdf_dl.headers["content-type"] == "application/pdf"
    assert pdf_dl.content.startswith(b"%PDF-")

    assert len(client.get("/api/v1/reports", headers=viewer_h).json()) == 2
    assert len(client.get("/api/v1/targets", headers=viewer_h).json()) == 1
    assert client.get("/api/v1/audit/verify", headers=lead_h).json()["valid"] is True
    assert client.get("/api/v1/evidence/verify", headers=lead_h).json()["valid"] is True

    # Offline interactive Operator Web UI check: 200 OK, zero external URLs.
    ui_res = client.get("/")
    assert ui_res.status_code == 200
    assert "TIRai" in ui_res.text
    assert "AI-Native Report Center" in ui_res.text
    assert "Export PDF" in ui_res.text
    assert "Export AI JSON" in ui_res.text
    assert "Export HTML" in ui_res.text
    assert re.search(r'(?:src|href)\s*=\s*["\']https?://', ui_res.text, re.IGNORECASE) is None
