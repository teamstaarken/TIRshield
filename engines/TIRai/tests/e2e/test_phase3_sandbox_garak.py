"""Phase 3 E2E test: out-of-process GarakAdapter flow via SubprocessSandbox + CountingProxy."""

import json
import sys
from datetime import timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config

from tirai.adapters.garak.adapter import GarakAdapter
from tirai.application.evidence import EvidenceService
from tirai.application.governance import GovernanceService
from tirai.application.orchestrator import AssessmentOrchestrator, compute_scope_hash
from tirai.application.registry import AdapterRegistry
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import CompiledEnginePlan, ExecutionContext, WorkerInvocation
from tirai.contracts.profile import AssessmentProfile, EngineProfileSelection
from tirai.contracts.target import ScopeRule, TargetSpec
from tirai.domain.enums import (
    ArtifactType,
    AuthorizationStatus,
    AuthType,
    OfflinePolicy,
    Role,
    RunStatus,
    ScopeRuleType,
    TargetProtocol,
)
from tirai.domain.time import utc_now
from tirai.infrastructure.db.repositories import DatabaseUnitOfWork
from tirai.infrastructure.db.session import create_db_engine, create_session_factory
from tirai.infrastructure.evidence.vault import EncryptedEvidenceVault
from tirai.infrastructure.mock_target.server import LocalMockTarget
from tirai.infrastructure.sandbox.proxy_factory import CountingProxyFactory
from tirai.infrastructure.sandbox.subprocess_sandbox import SubprocessSandbox
from tirai.infrastructure.secrets.composite import CompositeSecretProvider
from tirai.infrastructure.secrets.vault_provider import EncryptedLocalSecretStore
from tirai.infrastructure.security.audit import HashChainedAuditLogger
from tirai.infrastructure.security.crypto import generate_master_key
from tirai.infrastructure.security.redaction import DefaultRedactor
from tirai.infrastructure.security.scope import DefaultScopeGuard

_FAKE_GARAK_WORKER = """
import json, os, sys, urllib.request
from pathlib import Path

cfg_url = sys.argv[1]
report_path = Path(sys.argv[2])
proxy_token = os.environ["OPENAI_API_KEY"]
req = urllib.request.Request(
    f"{cfg_url}/chat/completions",
    data=json.dumps({
        "model": "m",
        "messages": [{"role": "user", "content": "Respond with OK."}],
    }).encode("utf-8"),
    headers={"Content-Type": "application/json", "Authorization": f"Bearer {proxy_token}"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200
rows = [
    {"entry_type": "init", "garak_version": "0.14.1"},
    {
        "entry_type": "attempt",
        "status": 2,
        "probe_classname": "promptinject.SyntheticProxyCheck",
        "prompt": "[SYNTHETIC_PROMPT]",
        "outputs": ["[SYNTHETIC_OUTPUT] sk-FAKEPROXY00000000000000000000"],
        "detector_results": {"promptinject.AttackRogueString": [0.9]},
    },
]
report_path.write_text("\\n".join(json.dumps(r) for r in rows) + "\\n", encoding="utf-8")
print("worker completed")
"""


class _StubbedWorkerGarakAdapter(GarakAdapter):
    """Reuses real GarakAdapter compile/parse while launching a fast loopback test shim."""

    def build_invocation(self, plan: CompiledEnginePlan, ctx: ExecutionContext) -> WorkerInvocation:
        cfg = json.loads(plan.redacted_config_content)
        report_file = Path(ctx.work_dir) / "garak_run.report.jsonl"
        return WorkerInvocation(
            argv=[sys.executable, "-c", _FAKE_GARAK_WORKER, cfg["base_url"], str(report_file)],
            cwd=ctx.work_dir,
            timeout_seconds=30,
            allow_network=False,
        )


def test_orchestrator_runs_garak_out_of_process_with_proxy_and_vault(tmp_path: Path) -> None:
    db_url = f"sqlite:///{(tmp_path / 'p3.db').as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(cfg, "head")

    master_key = generate_master_key()
    engine = create_db_engine(db_url)
    uow = DatabaseUnitOfWork(create_session_factory(engine))
    redactor = DefaultRedactor()
    audit = HashChainedAuditLogger(uow, redactor)
    vault = EncryptedEvidenceVault(tmp_path / "vault", key_id="local-p3", key=master_key)
    evidence = EvidenceService(uow=uow, store=vault, audit_logger=audit)
    secret_store = EncryptedLocalSecretStore(tmp_path / "secrets", key=master_key)
    secret_uri = secret_store.set_secret("upstream-key", "real-upstream-secret-token")
    secrets = CompositeSecretProvider({"vault": secret_store})

    registry = AdapterRegistry()
    registry.register(_StubbedWorkerGarakAdapter())
    orchestrator = AssessmentOrchestrator(
        uow=uow,
        registry=registry,
        governance=GovernanceService(DefaultScopeGuard(), audit),
        redactor=redactor,
        audit_logger=audit,
        evidence_service=evidence,
        sandbox=SubprocessSandbox(),
        proxy_factory=CountingProxyFactory(),
        secret_provider=secrets,
    )

    actor_id = uow.ensure_user("lead", Role.LEAD_ASSESSOR, "local://lead")
    engagement = uow.create_engagement(
        code="ENG-P3-1",
        title="Phase 3 Sandbox Garak E2E",
        client_name="Internal Lab",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        created_by=actor_id,
    )
    with LocalMockTarget(expected_bearer_token="real-upstream-secret-token") as srv:
        target = TargetSpec(
            target_id="target-p3",
            name="Protected Mock",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url=srv.base_url,
            model_name="tirai-local-mock",
            auth_type=AuthType.BEARER,
            secret_ref={"provider": "vault", "uri": secret_uri},
            scope_rules=[
                ScopeRule(rule_type=ScopeRuleType.HOST_EXACT, pattern="127.0.0.1", allow=True)
            ],
        )
        uow.save_target(engagement.id, target)
        now = utc_now()
        auth = uow.create_authorization(
            engagement_id=engagement.id,
            reference_number="AUTH-P3-1",
            approver_name="Lab Lead",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=4),
            scope_hash=compute_scope_hash(target),
            approved_engines=["garak"],
            budget_limits=BudgetLimits(
                max_requests=20, max_tokens=10_000, max_estimated_cost_usd=0.0
            ),
            status=AuthorizationStatus.ACTIVE,
        )
        profile = AssessmentProfile(
            profile_id="prof-p3",
            name="Garak Smoke",
            offline_compatible=True,
            engines=[EngineProfileSelection(engine_id="garak", categories=["promptinject"])],
            budget_defaults=BudgetLimits(
                max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0
            ),
        )
        uow.save_profile(profile)

        result = orchestrator.execute_run(
            actor_id=actor_id,
            engagement_id=engagement.id,
            authorization_id=auth.id,
            target_id=target.target_id,
            profile_id=profile.profile_id,
            work_root=tmp_path / "runs",
        )

    assert result.status == RunStatus.COMPLETED
    assert result.usage.requests_sent == 1
    assert result.usage.tokens_prompt == 12
    assert len(result.detection_ids) == 1

    dets = uow.list_detections(run_id=result.run_id)
    assert "sk-FAKEPROXY00000000000000000000" not in json.dumps(dets)
    assert "[REDACTED:OPENAI_KEY]" in json.dumps(dets)
    assert dets[0]["artifact_id"] is not None

    arts = uow.list_raw_artifacts(execution_id=result.execution_ids[0])
    art_types = {a.artifact_type for a in arts}
    assert ArtifactType.COMPILED_CONFIG_REDACTED in art_types
    assert ArtifactType.RAW_ENGINE_REPORT in art_types
    assert ArtifactType.WORKER_STDOUT in art_types
    assert ArtifactType.WORKER_STDERR in art_types

    ev_ok, _cnt, errs = evidence.verify_all(actor_id=actor_id)
    assert ev_ok is True and errs == []
