"""Resumable assessment checkpoint helper."""

from __future__ import annotations

from tirinfra.core.db import Database
from tirinfra.core.enums import CheckpointStatus


class CheckpointManager:
    def __init__(self, db: Database, run_id: str, engagement_id: str) -> None:
        self.db = db
        self.run_id = run_id
        self.engagement_id = engagement_id
        self._done = db.get_completed_checkpoints(run_id)

    def is_done(self, item_key: str) -> bool:
        return item_key in self._done

    def mark(self, item_key: str, status: CheckpointStatus, detail: str = "") -> None:
        self.db.set_checkpoint(self.run_id, self.engagement_id, item_key, status.value, detail)
        if status in {CheckpointStatus.COMPLETED, CheckpointStatus.SKIPPED}:
            self._done.add(item_key)
