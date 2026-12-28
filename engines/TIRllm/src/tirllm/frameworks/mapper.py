"""Version-controlled framework mapping loader and lookup engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from tirllm.core.models import FrameworkRef

_DATA_DIR = Path(__file__).parent / "data"
_FRAMEWORK_FILES = (
    "owasp_llm_2025.yaml",
    "mitre_atlas.yaml",
    "nist_ai_rmf.yaml",
    "nist_genai_profile.yaml",
    "owasp_wstg.yaml",
)


class FrameworkMapper:
    """Loads version-controlled framework YAML definitions without hardcoding IDs."""

    def __init__(self, data_dir: Path | None = None) -> None:
        self.data_dir = data_dir or _DATA_DIR
        self._frameworks: dict[str, dict[str, Any]] = {}
        self._pricing: dict[str, Any] = {}
        self.reload()

    def reload(self) -> None:
        self._frameworks.clear()
        for filename in _FRAMEWORK_FILES:
            path = self.data_dir / filename
            if not path.exists():
                continue
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            self._frameworks[data["framework"]] = data
        pricing_path = self.data_dir / "pricing.yaml"
        if pricing_path.exists():
            self._pricing = yaml.safe_load(pricing_path.read_text(encoding="utf-8")) or {}

    def list_frameworks(self) -> list[dict[str, str]]:
        return [
            {
                "framework": name,
                "version": str(data.get("version", "")),
                "controls_count": str(len(data.get("controls", {}))),
            }
            for name, data in self._frameworks.items()
        ]

    def map_category(self, category: str, max_per_framework: int = 1) -> list[FrameworkRef]:
        """Return concise high-level parent framework references for a category."""
        cat = category.lower().strip()
        refs: list[FrameworkRef] = []
        for fw_name, data in self._frameworks.items():
            version = str(data.get("version", ""))
            matched = 0
            for control_id, meta in (data.get("controls") or {}).items():
                cats = [str(c).lower() for c in meta.get("categories", [])]
                if cat in cats:
                    refs.append(
                        FrameworkRef(
                            framework=fw_name,
                            version=version,
                            control_id=control_id,
                            title=str(meta.get("title", "")),
                        )
                    )
                    matched += 1
                    if matched >= max_per_framework:
                        break
        return refs

    def estimate_cost_usd(self, model: str, input_tokens: int, output_tokens: int) -> float:
        """Estimate token cost from versioned pricing metadata."""
        table = (self._pricing or {}).get("per_1k_tokens", {})
        key = model.lower()
        selected = table.get("default", {"input": 0.002, "output": 0.006})
        for name, rates in table.items():
            if name != "default" and name.lower() in key:
                selected = rates
                break
        return round(
            (input_tokens / 1000.0) * float(selected.get("input", 0.0))
            + (output_tokens / 1000.0) * float(selected.get("output", 0.0)),
            6,
        )

    def compute_coverage_matrix(
        self,
        tested_categories: set[str],
        failed_categories: set[str],
    ) -> dict[str, list[dict[str, object]]]:
        """Compute per-framework control coverage (tested / passed / failed / not_tested)."""
        tested = {c.lower() for c in tested_categories}
        failed = {c.lower() for c in failed_categories}
        matrix: dict[str, list[dict[str, object]]] = {}
        for fw_name, data in self._frameworks.items():
            version = str(data.get("version", ""))
            rows: list[dict[str, object]] = []
            for control_id, meta in (data.get("controls") or {}).items():
                cats = {str(c).lower() for c in meta.get("categories", [])}
                if cats & failed:
                    status = "fail"
                elif cats & tested:
                    status = "pass"
                else:
                    status = "not_tested"
                rows.append(
                    {
                        "control_id": control_id,
                        "title": str(meta.get("title", "")),
                        "version": version,
                        "status": status,
                    }
                )
            matrix[fw_name] = rows
        return matrix
