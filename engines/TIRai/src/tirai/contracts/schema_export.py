"""Deterministic exporter for versioned TIRai JSON Schemas."""

import json
from pathlib import Path

from pydantic import BaseModel

from tirai.contracts.ai_report import AI_REPORT_SCHEMA_VERSION, TIRaiAIReport
from tirai.contracts.assessments import (
    MODULE_ASSESSMENT_SCHEMA_VERSION,
    ModuleAssessmentReport,
)
from tirai.contracts.catalogue import TEST_CATALOGUE_SCHEMA_VERSION, TestCatalogueBundle
from tirai.contracts.common import (
    ENGINE_MANIFEST_SCHEMA_VERSION,
    FINDING_SCHEMA_VERSION,
    PROFILE_SCHEMA_VERSION,
    REPORT_SCHEMA_VERSION,
    TARGET_SPEC_SCHEMA_VERSION,
)
from tirai.contracts.coverage import COVERAGE_SCHEMA_VERSION, CoverageMatrixSummary
from tirai.contracts.engine import EngineCapabilityManifest
from tirai.contracts.finding import NormalizedFinding
from tirai.contracts.intel import INTEL_BUNDLE_SCHEMA_VERSION, ThreatIntelBundle
from tirai.contracts.policies import CLIENT_POLICY_SCHEMA_VERSION, ClientSecurityPolicy
from tirai.contracts.profile import AssessmentProfile
from tirai.contracts.profiler import (
    COMPATIBILITY_SCHEMA_VERSION,
    TARGET_PROFILE_SCHEMA_VERSION,
    AIArchitectureProfile,
    TargetCompatibilityReport,
)
from tirai.contracts.regression import (
    BENCHMARK_SCHEMA_VERSION,
    REGRESSION_SCHEMA_VERSION,
    BenchmarkSnapshot,
    RegressionComparisonReport,
)
from tirai.contracts.report import TIRReportPayload
from tirai.contracts.target import TargetSpec

SCHEMA_REGISTRY: dict[str, type[BaseModel]] = {
    TARGET_SPEC_SCHEMA_VERSION: TargetSpec,
    PROFILE_SCHEMA_VERSION: AssessmentProfile,
    ENGINE_MANIFEST_SCHEMA_VERSION: EngineCapabilityManifest,
    FINDING_SCHEMA_VERSION: NormalizedFinding,
    REPORT_SCHEMA_VERSION: TIRReportPayload,
    AI_REPORT_SCHEMA_VERSION: TIRaiAIReport,
    TARGET_PROFILE_SCHEMA_VERSION: AIArchitectureProfile,
    COMPATIBILITY_SCHEMA_VERSION: TargetCompatibilityReport,
    COVERAGE_SCHEMA_VERSION: CoverageMatrixSummary,
    MODULE_ASSESSMENT_SCHEMA_VERSION: ModuleAssessmentReport,
    CLIENT_POLICY_SCHEMA_VERSION: ClientSecurityPolicy,
    INTEL_BUNDLE_SCHEMA_VERSION: ThreatIntelBundle,
    REGRESSION_SCHEMA_VERSION: RegressionComparisonReport,
    BENCHMARK_SCHEMA_VERSION: BenchmarkSnapshot,
    TEST_CATALOGUE_SCHEMA_VERSION: TestCatalogueBundle,
}


def schema_filename(schema_version: str) -> str:
    """Convert e.g. 'tirai.finding/1.0.0' -> 'tirai.finding.1.0.0.json'."""
    return f"{schema_version.replace('/', '.')}.json"


def export_all_schemas(output_dir: Path) -> list[Path]:
    """Write sorted, deterministic JSON Schema files to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for version_id, model_cls in sorted(SCHEMA_REGISTRY.items()):
        schema = model_cls.model_json_schema()
        schema["$id"] = f"https://staarken.internal/schemas/{schema_filename(version_id)}"
        target_path = output_dir / schema_filename(version_id)
        target_path.write_text(
            json.dumps(schema, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        written.append(target_path)
    return written
