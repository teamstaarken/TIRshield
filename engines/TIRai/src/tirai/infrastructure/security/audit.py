"""Append-only SHA-256 hash-chained audit logger."""

import hashlib
import json
from typing import Any

from tirai.domain.exceptions import AuditIntegrityError
from tirai.domain.ids import new_id
from tirai.domain.time import ensure_utc, utc_now
from tirai.ports.repositories import UnitOfWork
from tirai.ports.security import Redactor

GENESIS_HASH = "0" * 64


def compute_event_hash(
    *,
    event_id: str,
    prev_hash: str,
    actor_id: str | None,
    action: str,
    entity_type: str,
    entity_id: str,
    payload_redacted_json: dict[str, Any],
    occurred_at_iso: str,
) -> str:
    canonical = json.dumps(
        {
            "event_id": event_id,
            "prev_hash": prev_hash,
            "actor_id": actor_id,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "payload": payload_redacted_json,
            "occurred_at": occurred_at_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class HashChainedAuditLogger:
    """Persists tamper-evident, secret-redacted audit events."""

    def __init__(self, uow: UnitOfWork, redactor: Redactor) -> None:
        self._uow = uow
        self._redactor = redactor

    def record(
        self,
        actor_id: str | None,
        action: str,
        entity_type: str,
        entity_id: str,
        payload: dict[str, Any] | None = None,
    ) -> str:
        event_id = new_id()
        occurred_at = utc_now()
        occurred_at_iso = occurred_at.isoformat()
        raw_payload = payload or {}
        redacted_payload, redaction_hits = self._redactor.redact_mapping(raw_payload)
        if redaction_hits:
            redacted_payload["_redaction_hits"] = redaction_hits
        prev_hash = self._uow.get_latest_audit_hash()
        event_hash = compute_event_hash(
            event_id=event_id,
            prev_hash=prev_hash,
            actor_id=actor_id,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            payload_redacted_json=redacted_payload,
            occurred_at_iso=occurred_at_iso,
        )
        self._uow.append_audit_event(
            event_id=event_id,
            actor_id=actor_id,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            prev_hash=prev_hash,
            event_hash=event_hash,
            payload_redacted_json=redacted_payload,
            occurred_at=occurred_at,
        )
        return event_id

    def verify_chain(self) -> tuple[bool, int, str | None]:
        events = self._uow.list_audit_events()
        expected_prev = GENESIS_HASH
        for idx, event in enumerate(events):
            if event.prev_hash != expected_prev:
                return (
                    False,
                    len(events),
                    f"Chain link broken at index {idx} (event {event.id}): "
                    f"expected prev_hash={expected_prev}, got {event.prev_hash}",
                )
            recomputed = compute_event_hash(
                event_id=event.id,
                prev_hash=event.prev_hash,
                actor_id=event.actor_id,
                action=event.action,
                entity_type=event.entity_type,
                entity_id=event.entity_id,
                payload_redacted_json=event.payload_redacted_json,
                occurred_at_iso=ensure_utc(event.occurred_at).isoformat(),
            )
            if recomputed != event.event_hash:
                return (
                    False,
                    len(events),
                    f"Hash mismatch at index {idx} (event {event.id}): payload or metadata altered",
                )
            expected_prev = event.event_hash
        return True, len(events), None

    def assert_integrity(self) -> int:
        ok, count, detail = self.verify_chain()
        if not ok:
            raise AuditIntegrityError(detail or "Audit hash chain verification failed")
        return count
