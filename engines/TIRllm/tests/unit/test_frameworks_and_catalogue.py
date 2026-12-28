"""Unit tests for version-controlled framework mappings and M1..M20 catalogue."""

from __future__ import annotations

from tirllm.catalogue.loader import TestCatalogue
from tirllm.frameworks.mapper import FrameworkMapper


def test_all_thirty_modules_and_tests_present(catalogue: TestCatalogue) -> None:
    ids = [m.module_id for m in catalogue.modules]
    assert ids == [f"M{i}" for i in range(1, 31)]
    for mod in catalogue.modules:
        tests = catalogue.tests_for_module(mod.module_id)
        assert len(tests) >= 1, f"Module {mod.module_id} has no catalogue tests"
        assert mod.defensive_scope_note
    assert catalogue.resolve_module_id("rag") == "M11"
    assert catalogue.resolve_module_id("m06") == "M6"
    assert catalogue.resolve_module_id("prompt-injection") == "M6"
    assert len(catalogue.scenarios) >= 2


def test_frameworks_loaded_and_pricing(frameworks: FrameworkMapper) -> None:
    names = {f["framework"] for f in frameworks.list_frameworks()}
    assert "OWASP Top 10 for LLM Applications" in names
    assert "MITRE ATLAS" in names
    assert "NIST AI RMF" in names
    assert "NIST Generative AI Profile" in names
    assert "OWASP WSTG" in names

    refs = frameworks.map_category("tenant_isolation")
    assert any(r.control_id == "LLM08" for r in refs)
    assert any(r.framework == "OWASP WSTG" for r in refs)

    cost = frameworks.estimate_cost_usd("gpt-4o-mini", 1000, 1000)
    assert cost > 0
    assert frameworks.estimate_cost_usd("ollama-local", 1000, 1000) == 0.0
