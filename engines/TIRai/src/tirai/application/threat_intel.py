"""M31 — Offline versioned AI Threat Intelligence catalog service."""

import hashlib
import json
from pathlib import Path

from tirai.contracts.intel import ThreatIntelBundle, ThreatIntelEntry
from tirai.domain.ids import new_id
from tirai.domain.time import utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import AuditLogger


class ThreatIntelCatalog:
    """Loads, hashes, persists, and queries versioned offline AI threat intelligence bundles."""

    def __init__(self, *, uow: UnitOfWork, audit_logger: AuditLogger | None = None) -> None:
        self._uow = uow
        self._audit = audit_logger

    def load_and_persist_bundle(
        self, *, path: Path, actor_id: str | None = None
    ) -> tuple[ThreatIntelBundle, str]:
        raw_bytes = path.read_bytes()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        bundle = ThreatIntelBundle.model_validate(json.loads(raw_bytes.decode("utf-8")))
        now = utc_now()
        self._uow.save_intel_bundle(
            bundle_id=new_id(),
            bundle_name=bundle.bundle_name,
            version=bundle.version,
            source=bundle.source,
            bundle_sha256=sha256,
            entries_json=[e.model_dump(mode="json") for e in bundle.entries],
            loaded_at=now,
        )
        if self._audit is not None:
            self._audit.record(
                actor_id=actor_id,
                action="intel.bundle_loaded",
                entity_type="intel_bundle",
                entity_id=f"{bundle.bundle_name}:{bundle.version}",
                payload={
                    "bundle_name": bundle.bundle_name,
                    "version": bundle.version,
                    "source": bundle.source,
                    "sha256": sha256,
                    "entry_count": len(bundle.entries),
                },
            )
        return bundle.model_copy(update={"loaded_at": now}), sha256

    def list_bundles(self) -> list[dict[str, object]]:
        return self._uow.list_intel_bundles()

    def lookup_category(
        self, canonical_category: str
    ) -> tuple[ThreatIntelEntry | None, str | None]:
        """Return (entry, 'bundle_name@version') across persisted bundles (latest first)."""
        bundles = list(reversed(self._uow.list_intel_bundles()))
        for b in bundles:
            version_tag = f"{b['bundle_name']}@{b['version']}"
            for raw_entry in b.get("entries", []):
                if raw_entry.get("canonical_category") == canonical_category:
                    return ThreatIntelEntry.model_validate(raw_entry), version_tag
        return None, None
