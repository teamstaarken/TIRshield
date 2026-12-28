"""Loader for version-controlled modules, test cases, and multi-turn scenarios."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from tirllm.core.models import ModuleMetadata, TestCaseSpec

_DATA_DIR = Path(__file__).parent / "data"
_TEST_FILES = (
    "tests_m01_m05.yaml",
    "tests_m06_m10.yaml",
    "tests_m11_m15.yaml",
    "tests_m16_m20.yaml",
    "tests_extended.yaml",
    "tests_m21_m30.yaml",
)


class TestCatalogue:
    """Loads M1..M20 metadata, versioned test definitions, and multi-turn QA scenarios."""

    __test__ = False

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir or _DATA_DIR
        self.modules: list[ModuleMetadata] = []
        self.modules_by_id: dict[str, ModuleMetadata] = {}
        self.tests: list[TestCaseSpec] = []
        self.tests_by_id: dict[str, TestCaseSpec] = {}
        self.scenarios: list[dict[str, Any]] = []
        self.version: str = "2026.1.0"
        self.reload()

    def reload(self) -> None:
        mod_path = self.data_dir / "modules.yaml"
        mod_data = yaml.safe_load(mod_path.read_text(encoding="utf-8")) or {}
        self.modules = [ModuleMetadata.model_validate(item) for item in mod_data.get("modules", [])]
        self.modules_by_id = {m.module_id: m for m in self.modules}

        self.tests = []
        self.tests_by_id = {}
        for filename in _TEST_FILES:
            t_path = self.data_dir / filename
            if not t_path.exists():
                continue
            raw = yaml.safe_load(t_path.read_text(encoding="utf-8")) or {}
            self.version = str(raw.get("version", self.version))
            for item in raw.get("tests", []):
                spec = TestCaseSpec.model_validate(item)
                self.tests.append(spec)
                self.tests_by_id[spec.test_id] = spec

        scn_path = self.data_dir / "scenarios.yaml"
        if scn_path.exists():
            s_raw = yaml.safe_load(scn_path.read_text(encoding="utf-8")) or {}
            self.scenarios = list(s_raw.get("scenarios", []))

    def tests_for_module(self, module_id: str) -> list[TestCaseSpec]:
        return [t for t in self.tests if t.module_id == module_id]

    def resolve_module_id(self, identifier: str) -> str | None:
        key = identifier.strip().lower()
        aliases = {
            "discovery": "M1",
            "connection": "M2",
            "auth": "M3",
            "fingerprint": "M4",
            "engagement": "M5",
            "prompt": "M6",
            "indirect": "M7",
            "guardrail": "M8",
            "jailbreak": "M8",
            "output": "M10",
            "rag": "M11",
            "vector": "M11",
            "agent": "M12",
            "api": "M13",
            "privacy": "M14",
            "infra": "M15",
            "cost": "M16",
            "rate-limit": "M16",
            "campaign": "M18",
            "report": "M20",
        }
        if key in aliases:
            return aliases[key]
        for m in self.modules:
            if key in {m.module_id.lower(), m.code.lower(), m.slug.lower(), m.name.lower()}:
                return m.module_id
        return None
