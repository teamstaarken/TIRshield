"""Hash-chained tamper-evident audit logger backed by SQLite."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tirinfra.core.models import AuditEvent, utc_iso
from tirinfra.core.redaction import redact_object
from tirinfra.core.security import canonical_json_bytes, sha256_bytes

if TYPE_CHECKING:
    from tirinfra.core.db import Database

GENESIS_HASH = "0" * 64


def compute_event_hash(event: AuditEvent) -> str:
    payload = {
        "timestamp_utc": event.timestamp_utc,
        "actor": event.actor,
        "engagement_id": event.engagement_id,
        "action": event.action,
        "target": event.target,
        "decision": event.decision,
        "details": event.details,
        "prev_hash": event.prev_hash,
    }
    return sha256_bytes(canonical_json_bytes(payload))


class AuditLogger:
    """Append-only, secret-redacted, SHA-256 hash-chained audit trail."""

    def __init__(self, db: Database, default_actor: str = "cli") -> None:
        self.db = db
        self.default_actor = default_actor

    def record(
        self,
        action: str,
        *,
        engagement_id: str = "",
        target: str = "",
        decision: str = "ok",
        details: dict[str, Any] | None = None,
        actor: str | None = None,
    ) -> AuditEvent:
        safe_details = redact_object(details or {})
        prev_hash = self.db.get_last_audit_hash() or GENESIS_HASH
        event = AuditEvent(
            timestamp_utc=utc_iso(),
            actor=actor or self.default_actor,
            engagement_id=engagement_id,
            action=action,
            target=target,
            decision=decision,
            details=safe_details,
            prev_hash=prev_hash,
        )
        event.event_hash = compute_event_hash(event)
        event.seq = self.db.insert_audit_event(event)
        return event

    def verify_chain(self) -> tuple[bool, int, str]:
        """Verify integrity of the entire hash-chained audit log."""
        events = self.db.list_audit_events(limit=100_000, ascending=True)
        expected_prev = GENESIS_HASH
        for ev in events:
            if ev.prev_hash != expected_prev:
                return False, ev.seq, f"prev_hash mismatch at seq={ev.seq}"
            recomputed = compute_event_hash(ev)
            if ev.event_hash != recomputed:
                return False, ev.seq, f"event_hash tampering detected at seq={ev.seq}"
            expected_prev = ev.event_hash
        return True, len(events), "Audit hash chain intact"
