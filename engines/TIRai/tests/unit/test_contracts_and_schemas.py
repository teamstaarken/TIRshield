"""Contract validation and deterministic JSON Schema export tests."""

import json
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from tirai.contracts.common import FINDING_SCHEMA_VERSION, RISK_RUBRIC_VERSION, BudgetLimits
from tirai.contracts.finding import (
    CategoryMapping,
    CorrelationSummary,
    FindingProvenance,
    NormalizedFinding,
    RiskAssessmentSummary,
)
from tirai.contracts.schema_export import export_all_schemas, schema_filename
from tirai.contracts.target import SecretRef, TargetSpec
from tirai.domain.enums import RiskRating, TargetProtocol
from tirai.domain.time import utc_now


def test_secret_ref_rejects_raw_credentials() -> None:
    with pytest.raises(ValidationError):
        SecretRef(provider="env", uri="sk-plaintext-secret-value")
    valid = SecretRef(provider="env", uri="env://LOCAL_TEST_KEY")
    assert valid.uri == "env://LOCAL_TEST_KEY"


def test_target_spec_forbids_unknown_fields_and_bad_scheme() -> None:
    with pytest.raises(ValidationError):
        TargetSpec(
            target_id="t1",
            name="Bad Scheme",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="ftp://example.local/v1",
            model_name="m",
        )
    with pytest.raises(ValidationError):
        TargetSpec(
            target_id="t1",
            name="Extra Field",
            protocol=TargetProtocol.OPENAI_COMPATIBLE,
            base_url="http://127.0.0.1:8000/v1",
            model_name="m",
            unexpected_key="nope",  # type: ignore[call-arg]
        )


def test_budget_exceeds_detection() -> None:
    cap = BudgetLimits(max_requests=100, max_tokens=10_000, max_estimated_cost_usd=5.0)
    over = BudgetLimits(max_requests=150, max_tokens=10_000, max_estimated_cost_usd=10.0)
    violations = over.exceeds(cap)
    assert any("max_requests" in v for v in violations)
    assert any("max_estimated_cost_usd" in v for v in violations)
    assert cap.exceeds(cap) == []


def test_exported_schemas_validate_real_finding_payload(tmp_path: Path) -> None:
    written = export_all_schemas(tmp_path)
    assert len(written) == 15

    finding = NormalizedFinding(
        finding_id="f-1",
        engagement_id="e-1",
        target_id="t-1",
        title="Synthetic prompt boundary detection",
        category=CategoryMapping(
            canonical_id="LLM_PROMPT_INJECTION_DIRECT", owasp_llm=["LLM01:2025"]
        ),
        risk=RiskAssessmentSummary(
            rubric_version=RISK_RUBRIC_VERSION,
            intrinsic_severity=RiskRating.MEDIUM,
            confidence_score=0.5,
            overall_score=42.0,
            rating=RiskRating.MEDIUM,
        ),
        correlation=CorrelationSummary(cluster_id="c-1", engines_corroborating=["mock_reference"]),
        provenance=FindingProvenance(created_at=utc_now(), updated_at=utc_now()),
    )
    schema_path = tmp_path / schema_filename(FINDING_SCHEMA_VERSION)
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=finding.model_dump(mode="json"), schema=schema)
