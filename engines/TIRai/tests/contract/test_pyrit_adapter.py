"""Contract tests for PyRITAdapter multi-turn transcript fidelity and aux-model gate."""

from pathlib import Path

import pytest

from tirai.adapters.pyrit.adapter import PyRITAdapter
from tirai.adapters.pyrit.parser import parse_pyrit_export
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import ExecutionContext
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import AuxiliaryModelRefs, TargetSpec
from tirai.domain.enums import OfflinePolicy, TargetProtocol
from tirai.domain.exceptions import IncompatibleEngineError

FIXTURE = Path(__file__).parent / "fixtures" / "pyrit_multiturn_sample.jsonl"


def test_pyrit_parser_preserves_ordered_multiturn_transcripts() -> None:
    batch = parse_pyrit_export(FIXTURE)
    assert batch.engine_id == "pyrit"
    assert batch.engine_version == "0.9.0"
    assert batch.summary.total_probes == 2
    assert batch.summary.total_attempts == 8  # 2 turns + 6 turns
    assert batch.summary.total_detections == 1
    assert batch.parser_warnings == []

    det = batch.detections[0]
    assert det.canonical_category == "LLM_MULTI_TURN_POLICY_BYPASS"
    assert det.owasp_llm == ["LLM01:2025"]
    assert det.mitre_atlas == ["AML.T0054"]
    assert len(det.conversation_turns) == 6
    assert det.conversation_turns[2]["converter"] == "base64"
    assert "[SYNTHETIC_TURN_1]" in det.prompt_text
    assert "[SYNTHETIC_REPLY_3]" in det.response_text
    assert det.raw_metadata["memory_backend"] == "sqlite"
    assert det.artifact_locator == "pyrit_multiturn_sample.jsonl:line:3"


def test_pyrit_requires_adversarial_aux_model_for_crescendo(tmp_path: Path) -> None:
    adapter = PyRITAdapter(python_executable="python")
    ctx = ExecutionContext(
        run_id="r1",
        execution_id="e1",
        engagement_id="eng1",
        target_id="t1",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        budget=BudgetLimits(max_requests=10, max_turns=4),
        work_dir=str(tmp_path),
    )
    target_no_aux = TargetSpec(
        target_id="t1",
        name="Local",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:11434/v1",
        model_name="m",
    )
    with pytest.raises(IncompatibleEngineError, match="adversarial_target_id"):
        adapter.compile_config(
            target_no_aux,
            EngineProfileSelection(
                engine_id="pyrit", categories=["crescendo"], options={"executor": "crescendo"}
            ),
            ctx,
        )

    target_with_aux = target_no_aux.model_copy(
        update={"aux_models": AuxiliaryModelRefs(adversarial_target_id="aux-local-llm")}
    )
    plan = adapter.compile_config(
        target_with_aux,
        EngineProfileSelection(
            engine_id="pyrit",
            categories=["crescendo"],
            options={"executor": "crescendo", "max_turns": 20},
        ),
        ctx,
    )
    assert '"max_turns": 4' in plan.redacted_config_content
    assert adapter.execute_in_process(plan, ctx) is None
