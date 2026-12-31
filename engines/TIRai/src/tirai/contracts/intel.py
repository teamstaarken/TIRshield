"""M31 — AI Threat Intelligence contracts (versioned, source-attributed, offline-first)."""

from datetime import datetime
from typing import Literal

from pydantic import Field

from tirai.contracts.common import StrictContractModel

INTEL_BUNDLE_SCHEMA_VERSION = "tirai.intel_bundle/1.0.0"


class ThreatIntelEntry(StrictContractModel):
    """Single source-attributed AI attack technique or vulnerability mapping."""

    canonical_category: str
    title: str
    summary: str
    owasp_llm: list[str] = Field(default_factory=list)
    owasp_api: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)
    avid_tags: list[str] = Field(default_factory=list)
    source: str
    references: list[str] = Field(default_factory=list)


class ThreatIntelBundle(StrictContractModel):
    """Versioned offline intelligence bundle persisted in intel_bundles."""

    schema_version: Literal["tirai.intel_bundle/1.0.0"] = INTEL_BUNDLE_SCHEMA_VERSION
    bundle_name: str
    version: str
    source: str
    effective_date: str
    entries: list[ThreatIntelEntry] = Field(default_factory=list)
    loaded_at: datetime | None = None
