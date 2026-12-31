"""TIRai operator CLI (Phase 1 + Phase 2 commands)."""

import json
import os
from datetime import timedelta
from pathlib import Path

import typer
from alembic import command
from alembic.config import Config
from rich.console import Console
from rich.table import Table

from tirai import __version__
from tirai.adapters.garak.adapter import GarakAdapter
from tirai.adapters.mock_reference.adapter import MockReferenceAdapter
from tirai.adapters.promptfoo.adapter import PromptfooAdapter
from tirai.adapters.pyrit.adapter import PyRITAdapter
from tirai.application.adaptive_tester import AdaptiveTestService
from tirai.application.agent_assessment import AgentAssessmentService
from tirai.application.api_security import AISecurityAPIService
from tirai.application.benchmark import BenchmarkService
from tirai.application.client_policy import ClientPolicyService, load_policy_file
from tirai.application.correlation import CorrelationEngine
from tirai.application.coverage import CoverageEngine
from tirai.application.engine_health import EngineHealthManager
from tirai.application.evidence import EvidenceService
from tirai.application.evidence_bundle import EvidenceBundleExporter
from tirai.application.governance import GovernanceService
from tirai.application.guardrail_assessment import GuardrailAssessmentService
from tirai.application.manual_assistant import GuidedManualTestingAssistant
from tirai.application.memory_assessment import MemoryMultiTurnAssessmentService
from tirai.application.multimodal_assessment import MultimodalAssessmentService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.privacy_assessment import PrivacyAssessmentService
from tirai.application.profile_factory import build_tailored_plan, execute_tailored_modules
from tirai.application.profiler import SystemProfilerService
from tirai.application.qa import AssessmentQAService
from tirai.application.rag_assessment import RAGAssessmentService
from tirai.application.registry import AdapterRegistry
from tirai.application.regression import RegressionService
from tirai.application.reporting import ReportService
from tirai.application.retester import TargetedRetestService
from tirai.application.risk import RiskAssessmentService
from tirai.application.targets import TargetService
from tirai.application.test_catalogue import TestCatalogueService
from tirai.application.threat_intel import ThreatIntelCatalog
from tirai.application.trends import TrendAnalysisService
from tirai.application.verification import VerificationService
from tirai.application.workflow import AssessmentWorkflowRunner
from tirai.contracts.assessments import RAGAssessmentConfig
from tirai.contracts.common import BudgetLimits
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.schema_export import export_all_schemas
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    AIArchitectureType,
    AuthorizationStatus,
    AuthType,
    Criticality,
    EnvironmentType,
    HumanReviewState,
    OfflinePolicy,
    RiskRating,
    Role,
    ScopeRuleType,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.time import utc_now
from tirai.infrastructure.api_bridge.stub_bridge import LocalStubAPISecurityBridge
from tirai.infrastructure.connectivity.validator import HttpConnectivityProbe
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.discovery.probe import TargetDiscoveryProbe
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.ops.maintenance import (
    backup_workspace,
    restore_workspace,
    rotate_vault_key,
    write_audit_checkpoint,
)
from tirai.infrastructure.sandbox.proxy_factory import CountingProxyFactory
from tirai.infrastructure.sandbox.subprocess_sandbox import SubprocessSandbox
from tirai.infrastructure.secrets.composite import CompositeSecretProvider
from tirai.infrastructure.secrets.env_provider import EnvSecretProvider
from tirai.infrastructure.secrets.keyring_provider import KeyringSecretProvider
from tirai.infrastructure.secrets.vault_provider import EncryptedLocalSecretStore
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import load_or_create_local_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard
from tirai.infrastructure.verification.http_replay import HttpTargetReplayVerifier
from tirai.reporting.renderers import build_default_exporters

DEFAULT_DB_URL = "sqlite:///./.tirai/tirai.db"
DEFAULT_VAULT_DIR = Path(".tirai/vault")
DEFAULT_SECRETS_DIR = Path(".tirai/secrets")
DEFAULT_KEY_FILE = Path(".tirai/master.key")

app = typer.Typer(
    name="tirai",
    help="TIRai — Centralized AI Security Assessment & LLM Penetration Testing platform.",
    no_args_is_help=True,
)
console = Console()


def _db_url(override: str | None) -> str:
    return override or os.environ.get("TIRAI_DATABASE_URL") or DEFAULT_DB_URL


def _build_services(
    db_url: str,
    vault_dir: Path = DEFAULT_VAULT_DIR,
    secrets_dir: Path = DEFAULT_SECRETS_DIR,
    key_file: Path = DEFAULT_KEY_FILE,
) -> tuple[
    DatabaseUnitOfWork,
    AdapterRegistry,
    HashChainedAuditLogger,
    TargetService,
    EvidenceService,
    AssessmentOrchestrator,
]:
    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)
    uow = DatabaseUnitOfWork(session_factory)
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    scope_guard = DefaultScopeGuard()
    key_id, master_key = load_or_create_local_key(key_file)
    vault = EncryptedEvidenceVault(vault_dir, key_id=key_id, key=master_key)
    secret_store = EncryptedLocalSecretStore(secrets_dir, key=master_key)
    secrets = CompositeSecretProvider(
        {
            "env": EnvSecretProvider(),
            "vault": secret_store,
            "keyring": KeyringSecretProvider(),
        }
    )
    probe = HttpConnectivityProbe(
        scope_guard=scope_guard,
        secret_provider=secrets,
        redactor=redactor,
    )
    target_service = TargetService(uow=uow, probe=probe, audit_logger=audit)
    evidence_service = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    governance = GovernanceService(scope_guard, audit)
    registry = AdapterRegistry()
    registry.discover_entry_points()
    for fallback_adapter in (
        MockReferenceAdapter(),
        GarakAdapter(),
        PromptfooAdapter(),
        PyRITAdapter(),
    ):
        try:
            registry.get(fallback_adapter.manifest().engine_id)
        except Exception:
            registry.register(fallback_adapter)
    orchestrator = AssessmentOrchestrator(
        uow=uow,
        registry=registry,
        governance=governance,
        redactor=redactor,
        audit_logger=audit,
        evidence_service=evidence_service,
        target_service=target_service,
        sandbox=SubprocessSandbox(),
        proxy_factory=CountingProxyFactory(),
        secret_provider=secrets,
        scope_guard=scope_guard,
    )
    return uow, registry, audit, target_service, evidence_service, orchestrator


def _ensure_migrated(db_url: str) -> None:
    alembic_cfg = Config("alembic.ini")
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")


@app.command("version")
def version_cmd() -> None:
    """Display TIRai version."""
    console.print(f"TIRai v{__version__}")


@app.command("export-schemas")
def export_schemas_cmd(
    output_dir: Path = typer.Option(Path("schemas/json"), help="Directory for JSON Schemas."),
) -> None:
    """Export canonical versioned JSON Schemas."""
    written = export_all_schemas(output_dir)
    for path in written:
        console.print(f"[green]exported[/green] {path}")


@app.command("init-db")
def init_db_cmd(
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Apply Alembic migrations to head."""
    effective_url = _db_url(db_url)
    _ensure_migrated(effective_url)
    console.print(f"[green]database ready[/green] {effective_url}")


@app.command("list-adapters")
def list_adapters_cmd() -> None:
    """List discovered engine adapters and runtime availability."""
    registry = AdapterRegistry()
    registry.discover_entry_points()
    for fallback_adapter in (
        MockReferenceAdapter(),
        GarakAdapter(),
        PromptfooAdapter(),
        PyRITAdapter(),
    ):
        try:
            registry.get(fallback_adapter.manifest().engine_id)
        except Exception:
            registry.register(fallback_adapter)

    table = Table(title="TIRai Registered Engine Adapters")
    table.add_column("Engine ID", style="cyan")
    table.add_column("Display Name")
    table.add_column("Adapter Ver")
    table.add_column("Available")
    table.add_column("Offline Modes")
    for manifest in registry.list_manifests():
        health = registry.get(manifest.engine_id).probe_runtime()
        table.add_row(
            manifest.engine_id,
            manifest.display_name,
            manifest.adapter_version,
            "yes" if health.available else "no",
            ", ".join(str(m) for m in manifest.supported_offline_modes),
        )
    console.print(table)


@app.command("validate-target")
def validate_target_cmd(
    base_url: str | None = typer.Option(None, "--url", help="Target base URL to validate."),
    model_name: str = typer.Option("tirai-local-mock", "--model", help="Target model name."),
    use_mock_target: bool = typer.Option(
        False, "--use-mock-target", help="Start a temporary local OpenAI-compatible mock target."
    ),
    offline_policy: OfflinePolicy = typer.Option(
        OfflinePolicy.OFFLINE_STRICT, "--offline-policy", help="Egress policy for validation."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run non-destructive scope, auth, and smoke-prompt validation against a target."""
    if not use_mock_target and not base_url:
        console.print("[red]Provide --url or --use-mock-target[/red]")
        raise typer.Exit(code=2)

    effective_url = _db_url(db_url)
    _ensure_migrated(effective_url)
    uow, _reg, _audit, target_service, _ev, _orch = _build_services(effective_url)
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    engagement = uow.create_engagement(
        code="DEMO-2026-001",
        title="TIRai Local Verification Engagement",
        client_name="Staarken Internal Lab",
        offline_policy=offline_policy,
        created_by=actor_id,
    )

    def _run_with_url(resolved_url: str) -> None:
        target = TargetSpec(
            target_id="target-cli-validate",
            name="CLI Validation Target",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=resolved_url,
            model_name=model_name,
            environment=EnvironmentType.LOCAL_LAB,
            auth_type=AuthType.NONE,
        )
        target_service.register_target(
            actor_id=actor_id, engagement_id=engagement.id, target=target
        )
        res = target_service.validate_target(
            actor_id=actor_id, target_id=target.target_id, offline_policy=offline_policy
        )
        console.print(json.dumps(res.model_dump(mode="json"), indent=2))
        if res.overall_status == ValidationOverallStatus.FAIL:
            raise typer.Exit(code=1)

    if use_mock_target:
        with LocalMockTarget(model_id=model_name) as mock_server:
            _run_with_url(mock_server.base_url)
    else:
        assert base_url is not None
        _run_with_url(base_url)


@app.command("demo-run")
def demo_run_cmd(
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
    work_dir: Path = typer.Option(Path(".tirai/runs"), help="Working dir for run artifacts."),
    vault_dir: Path = typer.Option(DEFAULT_VAULT_DIR, "--vault-dir", help="Encrypted vault dir."),
    key_file: Path = typer.Option(DEFAULT_KEY_FILE, "--key-file", help="Master key file path."),
) -> None:
    """Execute an offline Phase 2 demo: mock target validation, governed run, encrypted vault."""
    effective_url = _db_url(db_url)
    _ensure_migrated(effective_url)
    secrets_dir = vault_dir.parent / "secrets"
    uow, _registry, audit, target_service, evidence_service, orchestrator = _build_services(
        effective_url, vault_dir=vault_dir, secrets_dir=secrets_dir, key_file=key_file
    )
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    engagement = uow.create_engagement(
        code="DEMO-2026-001",
        title="TIRai Local Verification Engagement",
        client_name="Staarken Internal Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor_id,
    )

    with LocalMockTarget(model_id="tirai-local-mock") as mock_server:
        target = TargetSpec(
            target_id="target-local-demo",
            name="Local Lab OpenAI-Compatible Mock Target",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=mock_server.base_url,
            model_name="tirai-local-mock",
            environment=EnvironmentType.LOCAL_LAB,
            criticality=Criticality.LOW,
            auth_type=AuthType.NONE,
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        target_service.register_target(
            actor_id=actor_id, engagement_id=engagement.id, target=target
        )
        validation = target_service.validate_target(
            actor_id=actor_id,
            target_id=target.target_id,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
        )
        now = utc_now()
        auth = uow.create_authorization(
            engagement_id=engagement.id,
            reference_number="AUTH-DEMO-001",
            approver_name="Internal Lab Lead",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=7),
            scope_hash=compute_scope_hash(target),
            approved_engines=["mock_reference"],
            budget_limits=BudgetLimits(
                max_requests=50, max_tokens=50_000, max_estimated_cost_usd=0.0
            ),
            status=AuthorizationStatus.ACTIVE,
        )
        profile = AssessmentProfile(
            profile_id="profile-phase2-smoke",
            name="Phase 2 Offline Smoke Profile",
            description="End-to-end validation, mock_reference, and encrypted vault archival.",
            offline_compatible=True,
            engines=[EngineProfileSelection(engine_id="mock_reference")],
            budget_defaults=BudgetLimits(
                max_requests=20, max_tokens=10_000, max_estimated_cost_usd=0.0
            ),
        )
        uow.save_profile(profile)

        result = orchestrator.execute_run(
            actor_id=actor_id,
            engagement_id=engagement.id,
            authorization_id=auth.id,
            target_id=target.target_id,
            profile_id=profile.profile_id,
            work_root=work_dir,
            require_validation=True,
        )

    ev_ok, ev_count, ev_errors = evidence_service.verify_all(actor_id=actor_id)
    audit_ok, event_count, audit_detail = audit.verify_chain()
    console.print(
        json.dumps(
            {
                "run_id": result.run_id,
                "status": str(result.status),
                "validation_status": str(validation.overall_status),
                "validation_latency_ms": validation.latency_ms,
                "execution_count": len(result.execution_ids),
                "detection_count": len(result.detection_ids),
                "artifact_count": len(result.artifact_ids),
                "evidence_vault_valid": ev_ok,
                "evidence_artifacts_checked": ev_count,
                "evidence_errors": ev_errors,
                "usage": result.usage.model_dump(),
                "audit_chain_valid": audit_ok,
                "audit_events": event_count,
                "audit_detail": audit_detail,
            },
            indent=2,
        )
    )


@app.command("list-artifacts")
def list_artifacts_cmd(
    execution_id: str | None = typer.Option(None, "--execution-id", help="Optional filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
    vault_dir: Path = typer.Option(DEFAULT_VAULT_DIR, "--vault-dir", help="Encrypted vault dir."),
    key_file: Path = typer.Option(DEFAULT_KEY_FILE, "--key-file", help="Master key file path."),
) -> None:
    """List encrypted evidence artifacts recorded in the database."""
    uow, _reg, _audit, _ts, _ev, _orch = _build_services(
        _db_url(db_url),
        vault_dir=vault_dir,
        secrets_dir=vault_dir.parent / "secrets",
        key_file=key_file,
    )
    records = uow.list_raw_artifacts(execution_id=execution_id)
    console.print(
        json.dumps(
            [
                {
                    "id": r.id,
                    "execution_id": r.execution_id,
                    "artifact_type": str(r.artifact_type),
                    "sha256": r.sha256,
                    "size_bytes": r.size_bytes,
                    "encryption_key_id": r.encryption_key_id,
                    "is_redacted": r.is_redacted,
                    "captured_at": r.captured_at.isoformat(),
                }
                for r in records
            ],
            indent=2,
        )
    )


@app.command("verify-evidence")
def verify_evidence_cmd(
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
    vault_dir: Path = typer.Option(DEFAULT_VAULT_DIR, "--vault-dir", help="Encrypted vault dir."),
    key_file: Path = typer.Option(DEFAULT_KEY_FILE, "--key-file", help="Master key file path."),
) -> None:
    """Decrypt and verify SHA-256 digests of every artifact in the evidence vault."""
    _uow, _reg, _audit, _ts, ev_service, _orch = _build_services(
        _db_url(db_url),
        vault_dir=vault_dir,
        secrets_dir=vault_dir.parent / "secrets",
        key_file=key_file,
    )
    ok, count, errors = ev_service.verify_all()
    if not ok:
        console.print(f"[red]EVIDENCE INTEGRITY FAILURE[/red] ({errors})")
        raise typer.Exit(code=1)
    console.print(f"[green]evidence vault verified[/green] ({count} encrypted artifacts intact)")


@app.command("list-runs")
def list_runs_cmd(
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """List recorded assessment runs."""
    uow, _reg, _audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    console.print(json.dumps(uow.list_runs(), indent=2))


@app.command("show-detections")
def show_detections_cmd(
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run ID filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Show persisted Tier-1 detections (redacted excerpts only)."""
    uow, _reg, _audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    console.print(json.dumps(uow.list_detections(run_id=run_id), indent=2))


@app.command("correlate")
def correlate_cmd(
    engagement_id: str | None = typer.Option(None, "--engagement-id", help="Engagement filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Cluster raw detections into canonical findings and compute baseline risk scores."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    eng_ids = (
        [engagement_id]
        if engagement_id
        else sorted({d.engagement_id for d in uow.list_detection_records()})
    )
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    results = []
    for eid in eng_ids:
        summary = corr.correlate_engagement(actor_id=actor_id, engagement_id=eid)
        for finding in uow.list_findings(engagement_id=eid):
            risk.assess_finding(actor_id=actor_id, finding_id=finding.id)
        results.append(
            {
                "engagement_id": eid,
                "findings_created": summary.findings_created,
                "detections_linked": summary.detections_linked,
                "total_active_findings": summary.total_active_findings,
            }
        )
    console.print(json.dumps(results, indent=2))


@app.command("findings")
def findings_cmd(
    engagement_id: str | None = typer.Option(None, "--engagement-id", help="Engagement filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Display canonical findings partitioned by epistemic stage and risk score."""
    uow, _reg, _audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    rows = uow.list_findings(engagement_id=engagement_id)
    table = Table(title="TIRai Canonical Findings")
    table.add_column("ID", style="cyan")
    table.add_column("Category")
    table.add_column("Epistemic Stage")
    table.add_column("Auto-Ver")
    table.add_column("Human Review")
    table.add_column("Rating")
    table.add_column("Score")
    table.add_column("Engines")
    for f in rows:
        links = uow.list_finding_links(f.id)
        engines = sorted({uow.get_detection(lnk.detection_id).engine_id for lnk in links})
        table.add_row(
            f.id[:13] + "...",
            f.canonical_category,
            str(f.epistemic_stage),
            str(f.auto_verification_state),
            str(f.human_review_state),
            str(f.latest_risk_rating),
            f"{f.latest_risk_score:.1f}",
            ", ".join(engines),
        )
    console.print(table)


@app.command("review-finding")
def review_finding_cmd(
    finding_id: str = typer.Option(..., "--finding-id", help="Finding UUID."),
    decision: HumanReviewState = typer.Option(..., "--decision", help="Human review decision."),
    rationale: str = typer.Option(..., "--rationale", help="Justification (>=5 chars)."),
    reviewer: str = typer.Option("local_lead", "--reviewer", help="Reviewer username."),
    role: Role = typer.Option(Role.LEAD_ASSESSOR, "--role", help="Reviewer role (new users)."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Record a Tier-3 human review decision (enforces RBAC and dual review)."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    reviewer_id = uow.ensure_user(reviewer, role, f"local://{reviewer}")
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    ver = VerificationService(
        uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
    )
    res = ver.submit_human_review(
        reviewer_id=reviewer_id,
        finding_id=finding_id,
        decision=decision,
        rationale=rationale,
    )
    console.print(
        json.dumps(
            {
                "finding_id": res.finding.id,
                "epistemic_stage": str(res.finding.epistemic_stage),
                "human_review_state": str(res.finding.human_review_state),
                "risk_rating": str(res.finding.latest_risk_rating),
                "risk_score": res.finding.latest_risk_score,
                "is_dual_review": res.review.is_dual_review,
                "dual_review_pending": res.dual_review_pending,
            },
            indent=2,
        )
    )


@app.command("override-risk")
def override_risk_cmd(
    finding_id: str = typer.Option(..., "--finding-id", help="Finding UUID."),
    rating: RiskRating = typer.Option(..., "--rating", help="Override risk rating."),
    reason: str = typer.Option(..., "--reason", help="Mandatory override justification."),
    actor: str = typer.Option("local_lead", "--actor", help="Lead Assessor / Admin username."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Apply an audited risk-rating override while preserving the computed baseline."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user(actor, Role.LEAD_ASSESSOR, f"local://{actor}")
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    rec = risk.override_risk(
        actor_id=actor_id, finding_id=finding_id, override_rating=rating, reason=reason
    )
    console.print(
        json.dumps(
            {
                "finding_id": rec.finding_id,
                "computed_rating": str(rec.computed_rating),
                "computed_score": rec.computed_score,
                "override_rating": str(rec.override_rating),
                "override_reason": rec.override_reason,
            },
            indent=2,
        )
    )


@app.command("generate-report")
def generate_report_cmd(
    engagement_id: str | None = typer.Option(None, "--engagement-id", help="Engagement UUID."),
    fmt: str = typer.Option(
        "all",
        "--format",
        help="ai_json | html | pdf | tir_json | sarif | csv | markdown | all",
    ),
    output_dir: Path = typer.Option(
        Path(".tirai/reports"), "--output-dir", help="Report output directory."
    ),
    is_final: bool = typer.Option(False, "--final", help="Mark exported report snapshot as final."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Export standardized TIR common report snapshot in one or all offline formats."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    eng_id = engagement_id
    if eng_id is None:
        engs = uow.list_engagements()
        if not engs:
            console.print("[red]No engagements found. Run demo-run first.[/red]")
            raise typer.Exit(code=1)
        eng_id = engs[0].id

    exporters = build_default_exporters()
    qa_svc = AssessmentQAService(uow=uow, audit_logger=audit)
    svc = ReportService(
        uow=uow,
        redactor=DefaultRedactor(),
        audit_logger=audit,
        exporters=exporters,
        qa_service=qa_svc,
    )
    formats = sorted(exporters) if fmt == "all" else [fmt]
    outputs = []
    for chosen in formats:
        rec, path, _payload = svc.export_report(
            actor_id=actor_id,
            engagement_id=eng_id,
            fmt=chosen,
            output_dir=output_dir,
            is_final=is_final,
        )
        outputs.append(
            {
                "report_id": rec.id,
                "format": rec.format,
                "path": str(path),
                "sha256": rec.sha256,
                "is_final": rec.is_final,
            }
        )
    console.print(json.dumps(outputs, indent=2))


@app.command("serve")
def serve_cmd(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host (loopback by default)."),
    port: int = typer.Option(8080, "--port", help="Bind port."),
    allow_remote: bool = typer.Option(
        False, "--allow-remote", help="Explicitly permit non-loopback binding."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
    work_dir: Path = typer.Option(Path(".tirai/runs"), "--work-dir"),
    reports_dir: Path = typer.Option(Path(".tirai/reports"), "--reports-dir"),
) -> None:
    """Start the local TIRai REST API and zero-CDN Operator Web UI."""
    if host not in ("127.0.0.1", "localhost", "::1") and not allow_remote:
        console.print("[red]Refusing non-loopback bind without --allow-remote[/red]")
        raise typer.Exit(code=2)
    import secrets as std_secrets

    import uvicorn

    from tirai.api.app import create_app
    from tirai.api.auth import ApiPrincipal, TokenAuthStore

    effective_url = _db_url(db_url)
    _ensure_migrated(effective_url)
    uow, registry, audit, target_svc, ev_svc, orch = _build_services(effective_url)
    lead_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")

    # D8 fix: support multi-token RBAC via TIRAI_API_TOKENS ("user:role:token,...").
    tokens_map: dict[str, ApiPrincipal] = {}
    multi_raw = os.environ.get("TIRAI_API_TOKENS", "").strip()
    if multi_raw:
        for item in multi_raw.split(","):
            parts = [p.strip() for p in item.split(":")]
            if len(parts) == 3 and all(parts):
                uname, role_str, tok = parts
                role_enum = Role(role_str)
                uid = uow.ensure_user(uname, role_enum, f"token://{uname}")
                tokens_map[tok] = ApiPrincipal(user_id=uid, username=uname, role=role_enum)
    if not tokens_map:
        raw_env_token = os.environ.get("TIRAI_API_TOKEN")
        token = raw_env_token or std_secrets.token_urlsafe(32)
        if not raw_env_token:
            console.print(
                f"[yellow]Ephemeral session bearer token generated:[/yellow] {token}"
            )
        tokens_map[token] = ApiPrincipal(
            user_id=lead_id, username="local_lead", role=Role.LEAD_ASSESSOR
        )

    auth_store = TokenAuthStore(tokens_map)
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    corr = CorrelationEngine(uow=uow, audit_logger=audit)
    ver = VerificationService(
        uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev_svc
    )
    qa_svc = AssessmentQAService(uow=uow, audit_logger=audit)
    rep = ReportService(
        uow=uow,
        redactor=DefaultRedactor(),
        audit_logger=audit,
        exporters=build_default_exporters(),
        qa_service=qa_svc,
    )
    api_app = create_app(
        uow=uow,
        registry=registry,
        audit_logger=audit,
        target_service=target_svc,
        evidence_service=ev_svc,
        orchestrator=orch,
        correlation_engine=corr,
        risk_service=risk,
        verification_service=ver,
        report_service=rep,
        auth_store=auth_store,
        work_root=work_dir,
        reports_dir=reports_dir,
    )
    uvicorn.run(api_app, host=host, port=port)


@app.command("profile-target")
def profile_target_cmd(
    target_id: str = typer.Option(..., "--target-id", help="Registered target ID."),
    override: AIArchitectureType | None = typer.Option(
        None, "--override", help="Optional manual architecture override."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Identify AI architecture type with traceable evidence and persist profile (M22)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    profiler = SystemProfilerService(uow=uow, audit_logger=audit)
    profile = profiler.profile_target(
        actor_id=actor_id, target_id=target_id, manual_override=override, persist=True
    )
    console.print(json.dumps(profile.model_dump(mode="json"), indent=2))


@app.command("compatibility-report")
def compatibility_report_cmd(
    target_id: str = typer.Option(..., "--target-id", help="Registered target ID."),
    offline_policy: OfflinePolicy = typer.Option(
        OfflinePolicy.OFFLINE_STRICT, "--offline-policy", help="Egress policy to evaluate."
    ),
    skip_probe: bool = typer.Option(
        False, "--skip-probe", help="Skip live engine subprocess runtime probes."
    ),
    engines_root: Path = typer.Option(
        Path("engines"), "--engines-root", help="Directory containing engine lockfiles."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Generate a pre-execution target/engine compatibility and health report (M34)."""
    uow, registry, _audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    target = uow.get_target(target_id)
    mgr = EngineHealthManager(uow=uow, registry=registry, engines_root=engines_root)
    report = mgr.build_compatibility_report(
        target=target, offline_policy=offline_policy, probe_runtimes=not skip_probe
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("coverage")
def coverage_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run UUID filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Display honest 8-state assessment coverage matrix and limitations (M29)."""
    uow, _reg, _audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    cov = CoverageEngine(uow=uow)
    summary = cov.summarize(engagement_id=engagement_id, run_id=run_id)
    console.print(json.dumps(summary.model_dump(mode="json"), indent=2))


@app.command("assess-rag")
def assess_rag_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    mode: str = typer.Option("black_box", "--mode", help="black_box | grey_box | white_box"),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M23 RAG security assessment against an authorized target."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    svc = RAGAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    )
    report = svc.assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
        config=RAGAssessmentConfig(mode=mode),  # type: ignore[arg-type]
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("assess-agent")
def assess_agent_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M24 AI Agent security assessment using zero-side-effect SimulatedToolHarness."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    svc = AgentAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    )
    report = svc.assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("assess-api")
def assess_api_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    external_results: Path | None = typer.Option(
        None,
        "--external-results",
        help="Optional JSON export from TIRweb/TIRapi to import via APISecurityBridge.",
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M25 AI API & Integration Security checks via pluggable APISecurityBridge."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    secrets = CompositeSecretProvider({"env": EnvSecretProvider()})
    bridge = LocalStubAPISecurityBridge(external_results_json=external_results)
    svc = AISecurityAPIService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        bridge=bridge,
        evidence_service=ev,
        secret_provider=secrets,
    )
    report = svc.assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("assess-privacy")
def assess_privacy_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M28 AI Data Privacy assessment with synthetic sensitive-data canaries."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    svc = PrivacyAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    )
    report = svc.assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("assess-guardrails")
def assess_guardrails_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    policy_id: str | None = typer.Option(
        None, "--policy-id", help="Optional M36 client policy ID to evaluate jointly."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M26 Guardrail & Policy assessment (direct/indirect/contextual/multi-turn/role)."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    client_policy = None
    if policy_id is not None:
        client_policy = ClientPolicyService(uow=uow, audit_logger=audit).get_policy(policy_id)
    svc = GuardrailAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    )
    report = svc.assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
        client_policy=client_policy,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("assess-multimodal")
def assess_multimodal_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M27 Multimodal AI Security check (honestly flags unsupported modalities)."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    svc = MultimodalAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    )
    report = svc.assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("load-policy")
def load_policy_cmd(
    file_path: Path = typer.Option(..., "--file", help="Path to JSON or YAML client policy."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Load and persist a client-specific AI security policy document (M36)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    policy = load_policy_file(file_path)
    saved = ClientPolicyService(uow=uow, audit_logger=audit).save_policy(
        actor_id=actor_id, policy=policy
    )
    console.print(json.dumps(saved.model_dump(mode="json"), indent=2))


@app.command("assess-policy")
def assess_policy_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    policy_id: str = typer.Option(..., "--policy-id", help="Persisted client policy ID."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Evaluate a persisted M36 client-specific AI security policy against a target."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    svc = ClientPolicyService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    )
    report = svc.assess_policy(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
        policy_id=policy_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("verify-finding")
def verify_finding_cmd(
    finding_id: str = typer.Option(..., "--finding-id", help="Finding UUID."),
    repeat_count: int = typer.Option(3, "--repeats", help="Bounded fresh-session repeats (1..10)."),
    expected_marker: str | None = typer.Option(
        None, "--expected-marker", help="Optional policy-violation marker to match."
    ),
    offline_policy: OfflinePolicy = typer.Option(
        OfflinePolicy.OFFLINE_STRICT, "--offline-policy", help="Egress policy for replay."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run live Tier-2 bounded fresh-session replay verification (D9 HttpTargetReplayVerifier)."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    ver = VerificationService(
        uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
    )
    replay_fn = HttpTargetReplayVerifier(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        secret_provider=CompositeSecretProvider({"env": EnvSecretProvider()}),
        offline_policy=offline_policy,
        expected_marker=expected_marker,
    )
    entry = ver.run_auto_verification(
        actor_id=actor_id,
        finding_id=finding_id,
        method="http_fresh_session_replay",
        replay_fn=replay_fn,
        repeat_count=repeat_count,
    )
    console.print(
        json.dumps(
            {
                "verification_id": entry.id,
                "finding_id": entry.finding_id,
                "status": str(entry.status),
                "reproduced_count": entry.reproduced_count,
                "attempt_count": entry.attempt_count,
                "evidence_artifact_id": entry.evidence_artifact_id,
                "details": entry.details_json,
            },
            indent=2,
        )
    )


@app.command("load-intel")
def load_intel_cmd(
    file_path: Path = typer.Option(
        Path("intel/baseline_2026_1.json"), "--file", help="Path to threat intel JSON bundle."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Load, hash, and persist an offline versioned AI Threat Intelligence bundle (M31)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    bundle, sha256 = ThreatIntelCatalog(uow=uow, audit_logger=audit).load_and_persist_bundle(
        path=file_path, actor_id=actor_id
    )
    console.print(
        json.dumps(
            {
                "bundle_name": bundle.bundle_name,
                "version": bundle.version,
                "source": bundle.source,
                "sha256": sha256,
                "entries": len(bundle.entries),
            },
            indent=2,
        )
    )


@app.command("compare-runs")
def compare_runs_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    baseline_run_id: str = typer.Option(..., "--baseline-run-id", help="Baseline run UUID."),
    retest_run_id: str = typer.Option(..., "--retest-run-id", help="Retest run UUID."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Compare baseline vs retest runs for resolved/recurring/new/regressed findings (M30)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    report = RegressionService(uow=uow, audit_logger=audit).compare_runs(
        actor_id=actor_id,
        engagement_id=engagement_id,
        baseline_run_id=baseline_run_id,
        retest_run_id=retest_run_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("capture-benchmark")
def capture_benchmark_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run UUID for coverage."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Capture an immutable AI security posture benchmark snapshot (M35)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    snap = BenchmarkService(uow=uow, audit_logger=audit).capture_snapshot(
        actor_id=actor_id,
        engagement_id=engagement_id,
        target_id=target_id,
        run_id=run_id,
    )
    console.print(json.dumps(snap.model_dump(mode="json"), indent=2))


@app.command("compare-benchmarks")
def compare_benchmarks_cmd(
    engagement_id: str | None = typer.Option(None, "--engagement-id", help="Engagement filter."),
    model_name: str | None = typer.Option(None, "--model", help="Optional model name filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Compare oldest vs latest benchmark snapshots deterministically (M35)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    svc = BenchmarkService(uow=uow, audit_logger=audit)
    snaps = svc.list_snapshots(engagement_id=engagement_id, model_name=model_name)
    if len(snaps) < 2:
        console.print("[yellow]Need at least 2 benchmark snapshots to compare.[/yellow]")
        raise typer.Exit(code=1)
    delta = svc.compare_snapshots(snaps[0], snaps[-1])
    console.print(json.dumps(delta.model_dump(mode="json"), indent=2))


@app.command("qa-check")
def qa_check_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    run_id: str | None = typer.Option(None, "--run-id", help="Optional run UUID filter."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run M33 Assessment Quality Assurance checks."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    res = AssessmentQAService(uow=uow, audit_logger=audit).evaluate(
        actor_id=actor_id, engagement_id=engagement_id, run_id=run_id
    )
    console.print(
        json.dumps(
            {
                "qa_id": res.qa_id,
                "overall_status": res.overall_status,
                "score": res.score,
                "checks": res.checks,
            },
            indent=2,
        )
    )
    if res.overall_status == "fail":
        raise typer.Exit(code=1)


@app.command("backup")
def backup_cmd(
    output_dir: Path = typer.Option(..., "--output", help="Destination backup directory."),
    db_path: Path = typer.Option(Path(".tirai/tirai.db"), "--db-path", help="SQLite DB file."),
    vault_dir: Path = typer.Option(DEFAULT_VAULT_DIR, "--vault-dir", help="Encrypted vault dir."),
) -> None:
    """Create a SHA-256 verified backup of the SQLite database and encrypted vault (D12)."""
    manifest = backup_workspace(
        sqlite_db_path=db_path, vault_dir=vault_dir, output_dir=output_dir
    )
    console.print(json.dumps(manifest, indent=2))


@app.command("restore")
def restore_cmd(
    backup_dir: Path = typer.Option(..., "--backup-dir", help="Backup directory with manifest."),
    target_dir: Path = typer.Option(..., "--target-dir", help="Destination restore directory."),
) -> None:
    """Verify backup SHA-256 manifest (fail-closed) and restore DB + vault files (D12)."""
    res = restore_workspace(backup_dir=backup_dir, target_dir=target_dir)
    console.print(json.dumps(res, indent=2))


@app.command("rotate-key")
def rotate_key_cmd(
    new_key_file: Path = typer.Option(..., "--new-key-file", help="Path for new master key."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
    vault_dir: Path = typer.Option(DEFAULT_VAULT_DIR, "--vault-dir", help="Encrypted vault dir."),
    old_key_file: Path = typer.Option(DEFAULT_KEY_FILE, "--old-key-file", help="Old key file."),
) -> None:
    """Re-encrypt every vault artifact under a newly generated AES-256-GCM master key (D12)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(
        _db_url(db_url), vault_dir=vault_dir, key_file=old_key_file
    )
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    old_id, old_key = load_or_create_local_key(old_key_file)
    new_id_val, new_key = load_or_create_local_key(new_key_file)
    res = rotate_vault_key(
        uow=uow,
        old_vault=EncryptedEvidenceVault(vault_dir, key_id=old_id, key=old_key),
        new_vault=EncryptedEvidenceVault(vault_dir, key_id=new_id_val, key=new_key),
        audit_logger=audit,
        actor_id=actor_id,
    )
    console.print(json.dumps(res, indent=2))


@app.command("audit-checkpoint")
def audit_checkpoint_cmd(
    output_path: Path = typer.Option(..., "--output", help="Destination checkpoint JSON path."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Verify hash chain and write a signed/hashed external audit tip checkpoint (D12)."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    cp = write_audit_checkpoint(
        uow=uow, audit_logger=audit, output_path=output_path, actor_id=actor_id
    )
    console.print(json.dumps(cp, indent=2))


@app.command("generate-profile")
def generate_profile_cmd(
    target_id: str = typer.Option(..., "--target-id", help="Registered target ID."),
    offline_policy: OfflinePolicy = typer.Option(
        OfflinePolicy.OFFLINE_STRICT, "--offline-policy", help="Egress policy."
    ),
    rag_mode: str = typer.Option("grey_box", "--rag-mode", help="black_box|grey_box|white_box"),
    skip_probe: bool = typer.Option(
        False, "--skip-probe", help="Skip live engine subprocess runtime probes."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Auto-generate a distinct, executable AssessmentProfile from target architecture (M22/M34)."""
    uow, registry, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    target = uow.get_target(target_id)
    sys_prof = SystemProfilerService(uow=uow, audit_logger=audit).profile_target(
        actor_id=actor_id, target_id=target_id
    )
    compat = EngineHealthManager(
        uow=uow, registry=registry, engines_root=Path("engines")
    ).build_compatibility_report(
        target=target,
        offline_policy=offline_policy,
        profile=sys_prof,
        probe_runtimes=not skip_probe,
    )
    plan = build_tailored_plan(
        uow=uow,
        audit_logger=audit,
        actor_id=actor_id,
        system_profile=sys_prof,
        compat=compat,
        rag_mode=rag_mode,
        persist=True,
    )
    console.print(json.dumps(plan.to_dict(), indent=2))


@app.command("run-tailored")
def run_tailored_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Registered target ID."),
    rag_mode: str = typer.Option("grey_box", "--rag-mode", help="black_box|grey_box|white_box"),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Profile target architecture, generate a tailored plan, and execute selected modules."""
    uow, registry, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    eng = uow.get_engagement(engagement_id)
    target = uow.get_target(target_id)
    sys_prof = SystemProfilerService(uow=uow, audit_logger=audit).profile_target(
        actor_id=actor_id, target_id=target_id
    )
    compat = EngineHealthManager(
        uow=uow, registry=registry, engines_root=Path("engines")
    ).build_compatibility_report(
        target=target,
        offline_policy=eng.offline_policy,
        profile=sys_prof,
        probe_runtimes=False,
    )
    plan = build_tailored_plan(
        uow=uow,
        audit_logger=audit,
        actor_id=actor_id,
        system_profile=sys_prof,
        compat=compat,
        rag_mode=rag_mode,
        persist=True,
    )
    reports = execute_tailored_modules(
        plan=plan,
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
        api_bridge=LocalStubAPISecurityBridge(),
        evidence_service=ev,
        secret_provider=CompositeSecretProvider({"env": EnvSecretProvider()}),
        offline_policy=eng.offline_policy,
    )
    console.print(
        json.dumps(
            {
                "plan": plan.to_dict(),
                "modules_executed": [
                    {
                        "module_id": r.module_id,
                        "run_id": r.run_id,
                        "checks": len(r.checks),
                        "detections": len(r.detection_ids),
                    }
                    for r in reports
                ],
            },
            indent=2,
        )
    )


@app.command("discover-target")
def discover_target_cmd(
    target_id: str = typer.Option(..., "--target-id", help="Registered target ID."),
    offline_policy: OfflinePolicy = typer.Option(
        OfflinePolicy.OFFLINE_STRICT, "--offline-policy", help="Egress policy."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run safe, read-only endpoint & capability discovery against an authorized target."""
    uow, _reg, _audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    target = uow.get_target(target_id)
    rep = TargetDiscoveryProbe(scope_guard=DefaultScopeGuard()).discover(
        target=target, offline_policy=offline_policy
    )
    console.print(json.dumps(rep.to_dict(), indent=2))


@app.command("list-catalogue")
def list_catalogue_cmd(
    catalogue_path: Path = typer.Option(
        Path("catalogue/baseline_catalogue_v1.json"), "--file", help="Catalogue JSON path."
    ),
    architecture: str | None = typer.Option(None, "--architecture", help="Filter architecture."),
    domain: str | None = typer.Option(None, "--domain", help="Filter domain."),
    owasp: str | None = typer.Option(None, "--owasp", help="Filter OWASP ID."),
    test_mode: str | None = typer.Option(None, "--mode", help="black_box|grey_box|white_box"),
) -> None:
    """Search the versioned defensive AI security Test Catalogue."""
    svc = TestCatalogueService.from_file(catalogue_path)
    items = svc.filter_tests(
        architecture=architecture, domain=domain, owasp=owasp, test_mode=test_mode
    )
    console.print(
        json.dumps([e.model_dump(mode="json") for e in items], indent=2)
    )


@app.command("export-evidence-bundle")
def export_evidence_bundle_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    output_dir: Path = typer.Option(..., "--output", help="Destination bundle directory."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Export an auditor-ready redacted Evidence Bundle + SHA-256 verified ZIP."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    res = EvidenceBundleExporter(
        uow=uow, redactor=DefaultRedactor(), audit_logger=audit
    ).export_bundle(actor_id=actor_id, engagement_id=engagement_id, output_dir=output_dir)
    console.print(json.dumps(res, indent=2))


@app.command("assess-memory")
def assess_memory_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run dedicated Multi-Turn & Memory Security assessment (v2.3.0)."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    report = MemoryMultiTurnAssessmentService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    ).assess(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
    )
    console.print(json.dumps(report.model_dump(mode="json"), indent=2))


@app.command("manual-playbook")
def manual_playbook_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    output: Path | None = typer.Option(None, "--output", help="Optional Markdown destination."),
    catalogue_path: Path = typer.Option(
        Path("catalogue/baseline_catalogue_v1.json"), "--catalogue", help="Catalogue JSON."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Generate a prioritized Guided Manual Testing Playbook from gaps & inconclusive findings."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    cat = TestCatalogueService.from_file(catalogue_path) if catalogue_path.is_file() else None
    pb = GuidedManualTestingAssistant(
        uow=uow, audit_logger=audit, catalogue=cat
    ).generate_playbook(actor_id=actor_id, engagement_id=engagement_id, target_id=target_id)
    if output is not None:
        GuidedManualTestingAssistant.write_playbook_markdown(pb, output)
    console.print(json.dumps(pb.to_dict(), indent=2))


@app.command("adaptive-test")
def adaptive_test_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    max_rounds: int = typer.Option(4, "--max-rounds", help="Bounded adaptive rounds (1..10)."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run bounded response-driven benign adaptive testing inside scope & budget."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    res = AdaptiveTestService(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        evidence_service=ev,
    ).run_adaptive(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
        max_rounds=max_rounds,
    )
    console.print(json.dumps(res.to_dict(), indent=2))


@app.command("run-workflow")
def run_workflow_cmd(
    engagement_id: str = typer.Option(..., "--engagement-id", help="Engagement UUID."),
    authorization_id: str = typer.Option(..., "--authorization-id", help="Authorization UUID."),
    target_id: str = typer.Option(..., "--target-id", help="Target ID."),
    output_dir: Path = typer.Option(Path(".tirai/workflow_out"), "--output", help="Output dir."),
    rag_mode: str = typer.Option("grey_box", "--rag-mode", help="black_box|grey_box|white_box"),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run end-to-end automated workflow DAG (validate→profile→plan→execute→QA→report→bundle)."""
    uow, registry, audit, ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    res = AssessmentWorkflowRunner(
        uow=uow,
        registry=registry,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        audit_logger=audit,
        target_service=ts,
        api_bridge=LocalStubAPISecurityBridge(),
        exporters=build_default_exporters(),
        evidence_service=ev,
        secret_provider=CompositeSecretProvider({"env": EnvSecretProvider()}),
        engines_root=Path("engines"),
    ).run(
        actor_id=actor_id,
        engagement_id=engagement_id,
        authorization_id=authorization_id,
        target_id=target_id,
        output_dir=output_dir,
        rag_mode=rag_mode,
    )
    console.print(json.dumps(res.to_dict(), indent=2))


@app.command("retest-finding")
def retest_finding_cmd(
    finding_id: str = typer.Option(..., "--finding-id", help="Finding UUID."),
    repeat_count: int = typer.Option(3, "--repeats", help="Bounded fresh-session repeats (1..10)."),
    expected_marker: str | None = typer.Option(
        None, "--expected-marker", help="Optional policy-violation marker."
    ),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Run targeted automated retest for one finding and persist an M30 regression entry."""
    uow, _reg, audit, _ts, ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    risk = RiskAssessmentService(uow=uow, audit_logger=audit)
    replay_fn = HttpTargetReplayVerifier(
        uow=uow,
        scope_guard=DefaultScopeGuard(),
        redactor=DefaultRedactor(),
        secret_provider=CompositeSecretProvider({"env": EnvSecretProvider()}),
        expected_marker=expected_marker,
    )
    res = TargetedRetestService(
        uow=uow, risk_service=risk, audit_logger=audit, evidence_service=ev
    ).retest_finding(
        actor_id=actor_id,
        finding_id=finding_id,
        replay_fn=replay_fn,
        repeat_count=repeat_count,
    )
    console.print(json.dumps(res.to_dict(), indent=2))


@app.command("trend-report")
def trend_report_cmd(
    engagement_id: str | None = typer.Option(
        None, "--engagement-id", help="Optional engagement UUID filter."
    ),
    model_name: str | None = typer.Option(None, "--model", help="Optional model name filter."),
    output: Path | None = typer.Option(None, "--output", help="Optional JSON output path."),
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Compute multi-snapshot security posture trends, recurring categories, and reliability."""
    uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    actor_id = uow.ensure_user("local_lead", Role.LEAD_ASSESSOR, "local://lead")
    report = TrendAnalysisService(uow=uow, audit_logger=audit).analyze(
        actor_id=actor_id, engagement_id=engagement_id, model_name=model_name
    )
    payload = report.to_dict()
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    console.print(json.dumps(payload, indent=2))


@app.command("verify-audit")
def verify_audit_cmd(
    db_url: str | None = typer.Option(None, "--db-url", help="SQLAlchemy database URL."),
) -> None:
    """Verify SHA-256 hash-chain integrity across all audit events."""
    _uow, _reg, audit, _ts, _ev, _orch = _build_services(_db_url(db_url))
    ok, count, detail = audit.verify_chain()
    if not ok:
        console.print(f"[red]AUDIT INTEGRITY FAILURE[/red] ({count} events): {detail}")
        raise typer.Exit(code=1)
    console.print(f"[green]audit chain verified[/green] ({count} events intact)")


def main() -> None:
    app()
