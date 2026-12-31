"""Post-installation health & integrity verifier for TIRai v1.0.0."""

import json
import sys
from pathlib import Path

from tirai import __version__
from tirai.adapters.garak.adapter import GarakAdapter
from tirai.adapters.mock_reference.adapter import MockReferenceAdapter
from tirai.adapters.promptfoo.adapter import PromptfooAdapter
from tirai.adapters.pyrit.adapter import PyRITAdapter
from tirai.contracts.schema_export import SCHEMA_REGISTRY, schema_filename

REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    checks: dict[str, object] = {
        "tirai_version": __version__,
        "python_version": sys.version.split()[0],
    }
    failures: list[str] = []

    if sys.version_info < (3, 11):  # noqa: UP036 - runtime check for older hosts
        failures.append(f"Python >= 3.11 required, got {sys.version.split()[0]}")

    schemas_dir = REPO_ROOT / "schemas" / "json"
    missing_schemas = [
        schema_filename(ver)
        for ver in SCHEMA_REGISTRY
        if not (schemas_dir / schema_filename(ver)).exists()
    ]
    checks["schemas_present"] = len(SCHEMA_REGISTRY) - len(missing_schemas)
    if missing_schemas:
        failures.append(f"Missing JSON Schemas: {missing_schemas}")

    adapter_status: dict[str, dict[str, object]] = {}
    for adapter in (
        MockReferenceAdapter(),
        GarakAdapter(),
        PromptfooAdapter(),
        PyRITAdapter(),
    ):
        health = adapter.probe_runtime()
        adapter_status[health.engine_id] = {
            "available": health.available,
            "version": health.engine_version,
            "warnings": health.warnings,
            "error": health.error,
        }
    checks["adapters"] = adapter_status
    checks["ok"] = len(failures) == 0
    checks["failures"] = failures

    print(json.dumps(checks, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
