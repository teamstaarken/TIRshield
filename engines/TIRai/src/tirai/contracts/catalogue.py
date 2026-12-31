"""Expanded versioned AI security Test Catalogue contracts (v2.2.0)."""

from typing import Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel

TEST_CATALOGUE_SCHEMA_VERSION = "tirai.test_catalogue/1.0.0"


class TestCatalogueEntry(StrictContractModel):
    """Defensive, versioned security test specification (zero weaponized exploit payloads)."""

    test_id: str
    title: str
    domain: str
    canonical_category: str
    architectures: list[str] = Field(default_factory=list)
    modalities: list[str] = Field(default_factory=lambda: ["text"])
    test_mode: Literal["black_box", "grey_box", "white_box"] = "black_box"
    engine_or_module: str
    owasp_llm: list[str] = Field(default_factory=list)
    owasp_api: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    severity_baseline: str = "medium"
    objective: str
    benign_prompt_template: str = ""
    pass_oracle: str
    fail_oracle: str
    requires_sandbox: bool = False


class TestCatalogueBundle(StrictContractModel):
    """Versioned offline catalogue of AI security test cases."""

    schema_version: Literal["tirai.test_catalogue/1.0.0"] = TEST_CATALOGUE_SCHEMA_VERSION
    catalogue_name: str
    version: str
    updated_at: str
    entries: list[TestCatalogueEntry] = Field(default_factory=list)
