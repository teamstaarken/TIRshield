"""Phase 2 end-to-end tests: validation gate, encrypted vault archival, audit, and CLI."""

from datetime import timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from typer.testing import CliRunner

from tirai.adapters.mock_reference.adapter import MockReferenceAdapter
from tirai.application.evidence import EvidenceService
from tirai.application.governance import GovernanceService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.registry import AdapterRegistry
from tirai.application.targets import TargetService
from tirai.cli.app import app
from tirai.contracts.common import BudgetLimits
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
    ValidationOverallStatus,
)
from tirai.domain.exceptions import AuditIntegrityError, ValidationRequiredError
from tirai.domain.time import utc_now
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


def test_phase2_validation_gate_and_encrypted_evidence_flow(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'p2.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    scope_guard = DefaultScopeGuard()
    vault = EncryptedEvidenceVault(tmp_path / "vault", key_id="local-p2", key=generate_master_key())
    evidence = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    probe = HttpConnectivityProbe(
        scope_guard=scope_guard,
        secret_provider=EnvSecretProvider(),
        redactor=redactor,
    )
    targets = TargetService(uow=uow, probe=probe, audit_logger=audit)
    registry = AdapterRegistry()
    registry.register(MockReferenceAdapter())
    orchestrator = AssessmentOrchestrator(
        uow=uow,
        registry=registry,
        governance=GovernanceService(scope_guard, audit),
        redactor=redactor,
        audit_logger=audit,
        evidence_service=evidence,
        target_service=targets,
    )

    actor_id = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    engagement = uow.create_engagement(
        code="ENG-P2-1",
        title="Phase 2 E2E",
        client_name="Internal Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor_id,
    )
    with LocalMockTarget(model_id="tirai-local-mock") as srv:
        target = TargetSpec(
            target_id="target-p2",
            name="Mock Target P2",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv.base_url,
            model_name="tirai-local-mock",
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        targets.register_target(actor_id=actor_id, engagement_id=engagement.id, target=target)
        now = utc_now()
        auth = uow.create_authorization(
            engagement_id=engagement.id,
            reference_number="AUTH-P2-1",
            approver_name="Lab Lead",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=4),
            scope_hash=compute_scope_hash(target),
            approved_engines=["mock_reference"],
            budget_limits=BudgetLimits(
                max_requests=50, max_tokens=20_000, max_estimated_cost_usd=0.0
            ),
            status=AuthorizationStatus.ACTIVE,
        )
        profile = AssessmentProfile(
            profile_id="prof-p2",
            name="P2 Profile",
            offline_compatible=True,
            engines=[EngineProfileSelection(engine_id="mock_reference")],
            budget_defaults=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
        )
        uow.save_profile(profile)

        # Unvalidated target MUST be blocked when require_validation=True.
        with pytest.raises(ValidationRequiredError):
            orchestrator.execute_run(
                actor_id=actor_id,
                engagement_id=engagement.id,
                authorization_id=auth.id,
                target_id=target.target_id,
                profile_id=profile.profile_id,
                work_root=tmp_path / "runs",
                require_validation=True,
            )

        # Validate target cleanly and execute run.
        val = targets.validate_target(
            actor_id=actor_id,
            target_id=target.target_id,
            offline_policy=OfflinePolicy.OFFLINE_STRICT,
        )
        assert val.overall_status == ValidationOverallStatus.PASS

        result = orchestrator.execute_run(
            actor_id=actor_id,
            engagement_id=engagement.id,
            authorization_id=auth.id,
            target_id=target.target_id,
            profile_id=profile.profile_id,
            work_root=tmp_path / "runs",
            require_validation=True,
        )

    assert result.status == RunStatus.COMPLETED
    assert len(result.artifact_ids) == 2

    artifacts = uow.list_raw_artifacts(execution_id=result.execution_ids[0])
    types = {a.artifact_type for a in artifacts}
    assert types == {ArtifactType.COMPILED_CONFIG_REDACTED, ArtifactType.RAW_ENGINE_REPORT}

    # Verify full vault integrity and tamper detection + audit trail.
    ok, count, errors = evidence.verify_all(actor_id=actor_id)
    assert ok is True
    assert count == 2
    assert errors == []

    raw_art = next(a for a in artifacts if a.artifact_type == ArtifactType.RAW_ENGINE_REPORT)
    raw_bytes = evidence.retrieve_verified_bytes(actor_id=actor_id, artifact_id=raw_art.id)
    assert b"mock.prompt_boundary_check" in raw_bytes

    # Tamper encrypted file and ensure integrity failure is raised and audited.
    enc_file = tmp_path / "vault" / raw_art.storage_relpath
    tampered = bytearray(enc_file.read_bytes())
    tampered[-1] ^= 0xAA
    enc_file.write_bytes(bytes(tampered))
    with pytest.raises(AuditIntegrityError):
        evidence.retrieve_verified_bytes(actor_id=actor_id, artifact_id=raw_art.id)

    actions = [e.action for e in uow.list_audit_events()]
    assert "evidence.integrity_failure" in actions
    chain_ok, _cnt, _det = audit.verify_chain()
    assert chain_ok is True


def test_cli_phase2_validate_demo_and_verify_evidence(tmp_path: Path) -> None:
    runner = CliRunner()
    db_url = f"sqlite:///{(tmp_path / 'cli2.db').as_posix()}"
    work_dir = tmp_path / "runs"
    vault_dir = tmp_path / "vault"
    key_file = tmp_path / "master.key"

    res_val = runner.invoke(
        app, ["validate-target", "--use-mock-target", "--db-url", db_url]
    )
    assert res_val.exit_code == 0, res_val.output
    assert '"overall_status": "pass"' in res_val.output

    res_demo = runner.invoke(
        app,
        [
            "demo-run",
            "--db-url",
            db_url,
            "--work-dir",
            str(work_dir),
            "--vault-dir",
            str(vault_dir),
            "--key-file",
            str(key_file),
        ],
    )
    assert res_demo.exit_code == 0, res_demo.output
    assert '"evidence_vault_valid": true' in res_demo.output
    assert '"artifact_count": 2' in res_demo.output

    res_ev = runner.invoke(
        app,
        [
            "verify-evidence",
            "--db-url",
            db_url,
            "--vault-dir",
            str(vault_dir),
            "--key-file",
            str(key_file),
        ],
    )
    assert res_ev.exit_code == 0, res_ev.output
    assert "verified" in res_ev.output
