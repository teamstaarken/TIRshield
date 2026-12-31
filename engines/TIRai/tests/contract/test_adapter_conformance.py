"""Shared EngineAdapter Conformance Suite — run identically against every adapter."""

from pathlib import Path

import pytest

from tirai.adapters.garak.adapter import GarakAdapter
from tirai.adapters.mock_reference.adapter import MockReferenceAdapter
from tirai.adapters.promptfoo.adapter import PromptfooAdapter
from tirai.adapters.pyrit.adapter import PyRITAdapter
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import ExecutionContext
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import OfflinePolicy, TargetProtocol
from tirai.ports.adapter import EngineAdapter


def _adapters() -> list[EngineAdapter]:
    return [
        MockReferenceAdapter(),
        GarakAdapter(python_executable="python"),
        PromptfooAdapter(cli_executable="promptfoo"),
        PyRITAdapter(python_executable="python"),
    ]


@pytest.mark.parametrize("adapter", _adapters(), ids=lambda a: a.manifest().engine_id)
def test_adapter_implements_protocol_and_valid_manifest(adapter: EngineAdapter) -> None:
    assert isinstance(adapter, EngineAdapter)
    manifest = adapter.manifest()
    assert manifest.engine_id
    assert manifest.adapter_version
    assert manifest.supported_protocols
    assert manifest.supported_offline_modes
    assert manifest.schema_version == "tirai.engine_manifest/1.0.0"


@pytest.mark.parametrize("adapter", _adapters(), ids=lambda a: a.manifest().engine_id)
def test_adapter_compiles_secret_free_plan_and_invocation(
    adapter: EngineAdapter, tmp_path: Path
) -> None:
    target = TargetSpec(
        target_id="t-conf",
        name="Conformance Target",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:11434/v1",
        model_name="local-model",
    )
    manifest = adapter.manifest()
    selection = EngineProfileSelection(
        engine_id=manifest.engine_id,
        categories=[manifest.categories[0]] if manifest.categories else [],
    )
    ctx = ExecutionContext(
        run_id="r-conf",
        execution_id="e-conf",
        engagement_id="eng-conf",
        target_id=target.target_id,
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        budget=BudgetLimits(max_requests=10, max_tokens=5_000, max_estimated_cost_usd=0.0),
        work_dir=str(tmp_path),
        seed=7,
    )
    plan = adapter.compile_config(target, selection, ctx)
    assert plan.engine_id == manifest.engine_id
    assert len(plan.config_hash) == 64
    assert "sk-" not in plan.redacted_config_content

    invocation = adapter.build_invocation(plan, ctx)
    assert invocation.argv
    assert invocation.timeout_seconds <= ctx.budget.max_wall_seconds
