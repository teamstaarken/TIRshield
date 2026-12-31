"""Searchable versioned AI security Test Catalogue service (v2.2.0)."""

import json
from pathlib import Path

from tirai.contracts.catalogue import TestCatalogueBundle, TestCatalogueEntry


class TestCatalogueService:
    """Loads and filters defensive AI security test specifications by architecture/domain/OWASP."""

    __test__ = False

    def __init__(self, bundle: TestCatalogueBundle) -> None:
        self._bundle = bundle

    @classmethod
    def from_file(cls, path: Path) -> "TestCatalogueService":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(TestCatalogueBundle.model_validate(data))

    @property
    def bundle(self) -> TestCatalogueBundle:
        return self._bundle

    def filter_tests(
        self,
        *,
        architecture: str | None = None,
        modality: str | None = None,
        domain: str | None = None,
        owasp: str | None = None,
        test_mode: str | None = None,
    ) -> list[TestCatalogueEntry]:
        results: list[TestCatalogueEntry] = []
        for entry in self._bundle.entries:
            if architecture and architecture not in entry.architectures:
                continue
            if modality and modality not in entry.modalities:
                continue
            if domain and entry.domain != domain:
                continue
            if owasp and owasp not in entry.owasp_llm and owasp not in entry.owasp_api:
                continue
            if test_mode and entry.test_mode != test_mode:
                continue
            results.append(entry)
        return results
