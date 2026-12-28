from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.app.api.routes.assessments import (
    AssessmentRunRequest,
    AssessmentRunResponse,
    BatchAssessmentRequest,
    ExceptionCreateRequest,
    OrchestrateRequest,
)
from backend.app.main import app
from backend.app.models.finding import Finding
from backend.app.services.evaluators.base import ResourceRecord


def export_openapi_and_schemas(out_dir: Path) -> dict[str, Path]:
    """Export FastAPI OpenAPI specification and core Pydantic JSON schemas."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    openapi_path = out_dir / "openapi.json"
    openapi_spec: dict[str, Any] = app.openapi()
    openapi_path.write_text(json.dumps(openapi_spec, indent=2), encoding="utf-8")
    written["openapi"] = openapi_path

    models = {
        "Finding": Finding,
        "ResourceRecord": ResourceRecord,
        "AssessmentRunRequest": AssessmentRunRequest,
        "AssessmentRunResponse": AssessmentRunResponse,
        "OrchestrateRequest": OrchestrateRequest,
        "BatchAssessmentRequest": BatchAssessmentRequest,
        "ExceptionCreateRequest": ExceptionCreateRequest,
    }
    schema_dir = out_dir / "schemas"
    schema_dir.mkdir(parents=True, exist_ok=True)

    for name, model_cls in models.items():
        target = schema_dir / f"{name}.schema.json"
        target.write_text(
            json.dumps(model_cls.model_json_schema(), indent=2),
            encoding="utf-8",
        )
        written[name] = target

    return written
