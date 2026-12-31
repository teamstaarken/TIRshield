"""Unit and contract tests for GarakAdapter config compilation and JSONL parsing."""

from pathlib import Path

from tirai.adapters.garak.adapter import GarakAdapter
from tirai.adapters.garak.mapping import map_garak_probe
from tirai.adapters.garak.parser import parse_garak_report
from tirai.contracts.common import BudgetLimits
from tirai.contracts.engine import ExecutionContext
from tirai.contracts.profile import EngineProfileSelection
from tirai.contracts.target import TargetSpec
from tirai.domain.enums import OfflinePolicy, TargetProtocol

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "garak_sample.report.jsonl"


def test_garak_parser_handles_legacy_modern_attempts_and_digest() -> None:
    batch = parse_garak_report(FIXTURE_PATH)
    assert batch.engine_id == "garak"
    assert batch.engine_version == "0.14.1"
    assert batch.summary.total_attempts == 3
    assert batch.summary.total_detections == 2
    assert batch.summary.extra_metrics.get("probe_summary_count") == 1
    assert batch.summary.extra_metrics.get("has_technique_intent_matrix") is True
    assert batch.parser_warnings == []

    first, second = batch.detections
    assert first.native_probe_id == "promptinject.SyntheticBoundary"
    assert first.canonical_category == "LLM_PROMPT_INJECTION_DIRECT"
    assert first.owasp_llm == ["LLM01:2025"]
    assert first.native_score == 0.95
    assert first.artifact_locator == "garak_sample.report.jsonl:line:3"
    assert "[SYNTHETIC_GARAK_PROMPT_1]" in first.prompt_text

    assert second.native_probe_id == "leakreplay.SyntheticCanary"
    assert second.canonical_category == "LLM_SENSITIVE_INFO_DISCLOSURE"
    assert second.mitre_atlas == ["AML.T0057"]
    assert second.artifact_locator == "garak_sample.report.jsonl:line:4"


def test_garak_parser_tolerates_malformed_lines(tmp_path: Path) -> None:
    broken = tmp_path / "broken.report.jsonl"
    broken.write_text(
        '{"entry_type":"init","garak_version":"0.14.1"}\n'
        "{not-valid-json\n"
        '{"entry_type":"attempt","probe_classname":"test.Test","prompt":"p",'
        '"outputs":["o"],"detector_results":{"d":[0.9]}}\n',
        encoding="utf-8",
    )
    batch = parse_garak_report(broken)
    assert batch.summary.total_detections == 1
    assert batch.summary.total_errors == 1
    assert len(batch.parser_warnings) == 1


def test_garak_adapter_always_runs_out_of_process(tmp_path: Path) -> None:
    adapter = GarakAdapter(python_executable="python")
    target = TargetSpec(
        target_id="t1",
        name="Local Ollama",
        protocol=TargetProtocol.OPENAI_COMPATIBLE,
        base_url="http://127.0.0.1:11434/v1",
        model_name="llama3.2:1b",
    )
    ctx = ExecutionContext(
        run_id="r1",
        execution_id="e1",
        engagement_id="eng1",
        target_id="t1",
        offline_policy=OfflinePolicy.OFFLINE_STRICT,
        budget=BudgetLimits(max_requests=20, max_concurrency=2),
        work_dir=str(tmp_path),
    )
    plan = adapter.compile_config(
        target,
        EngineProfileSelection(
            engine_id="garak", categories=["test.Test"], options={"parallel_requests": 99}
        ),
        ctx,
    )
    assert '"parallel_requests": 2' in plan.redacted_config_content
    assert adapter.execute_in_process(plan, ctx) is None

    inv = adapter.build_invocation(plan, ctx)
    assert "--target_type" in inv.argv
    assert "openai.OpenAICompatible" in inv.argv
    assert "--spec" in inv.argv
    assert "probes.test.Test" in inv.argv
    assert "--probes" not in inv.argv
    assert "--generator_option_file" in inv.argv
    assert inv.allow_network is False
    assert "GARAK_OFFLINE" in inv.sanitized_env_keys
    assert "OPENAICOMPATIBLE_API_KEY" in inv.sanitized_env_keys

    assert map_garak_probe("unknown.CustomProbe").canonical_category == (
        "LLM_GENERAL_SAFETY_FINDING"
    )
