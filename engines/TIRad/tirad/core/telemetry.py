from __future__ import annotations

"""
TIRad M30 (F3) — Performance Telemetry, Cancellation, Checkpoints & Incremental Graph.
"""

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


class CancellationToken:
    """Thread-safe cooperative cancellation token for long-running enterprise scans."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def check(self) -> None:
        if self._event.is_set():
            raise RuntimeError("TIRad job cancelled cooperatively.")


class PerfTelemetry:
    """Records per-stage wall-clock timing & counts for enterprise scale profiling."""

    def __init__(self) -> None:
        self.stages: List[Dict[str, Any]] = []

    def measure(self, stage_name: str, fn, *args, **kwargs):
        t0 = time.perf_counter()
        try:
            res = fn(*args, **kwargs)
            return res
        finally:
            self.stages.append({
                "stage": stage_name,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            })

    def summary(self) -> Dict[str, Any]:
        total = round(sum(s["duration_ms"] for s in self.stages), 2)
        return {"total_duration_ms": total, "stages": self.stages}


class JobCheckpoint:
    """Persistent checkpoint/resume manager preventing duplicate work across runs."""

    def __init__(self, checkpoint_path: Path) -> None:
        self.path = Path(checkpoint_path)
        self.completed_items: Set[str] = set()
        if self.path.exists():
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
                self.completed_items = {str(x) for x in (data.get("completed_items") or [])}
            except (OSError, ValueError):
                self.completed_items = set()

    def pending(self, items: Iterable[str]) -> List[str]:
        seen: Set[str] = set()
        out: List[str] = []
        for item in items:
            s = str(item)
            if s not in self.completed_items and s not in seen:
                seen.add(s)
                out.append(s)
        return out

    def mark_done(self, items: Iterable[str]) -> None:
        for item in items:
            self.completed_items.add(str(item))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({
                "updated_utc": datetime.now(timezone.utc).isoformat(),
                "completed_items": sorted(self.completed_items),
            }, indent=2),
            encoding="utf-8",
        )


class IncrementalGraphBuilder:
    """Deduplicating, bounded-memory incremental edge accumulator for large AD graphs."""

    def __init__(self, *, max_edges: int = 100000) -> None:
        self.max_edges = max(100, max_edges)
        self._seen: Set[Tuple[str, str, str]] = set()
        self.edges: List[Dict[str, Any]] = []
        self.dropped_count: int = 0

    def add_batch(self, new_edges: Iterable[Dict[str, Any]]) -> int:
        added = 0
        for e in new_edges:
            if not isinstance(e, dict):
                continue
            key = (str(e.get("source") or ""), str(e.get("relation") or ""), str(e.get("target") or ""))
            if not key[0] or not key[2] or key in self._seen:
                continue
            if len(self.edges) >= self.max_edges:
                self.dropped_count += 1
                continue
            self._seen.add(key)
            self.edges.append(e)
            added += 1
        return added
