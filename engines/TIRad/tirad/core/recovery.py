from __future__ import annotations

"""
TIRad E35 — Enterprise Recovery & Reliability Utilities.

Provides atomic file writes (temp file + `os.replace`), verified SQLite WAL
checkpointing (checking the `(busy, log, checkpointed)` return tuple instead of
silently swallowing failures), SQLite integrity checking, safe live backups,
and corrupt-database quarantine/recovery.
"""

import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple


def atomic_write_bytes(dest_path: Path, data: bytes) -> Path:
    """Atomically write bytes to `dest_path` using a same-directory temp file + os.replace."""
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest


def atomic_write_text(dest_path: Path, text: str, *, encoding: str = "utf-8") -> Path:
    return atomic_write_bytes(dest_path, text.encode(encoding))


def sqlite_integrity_check(db_path: Path) -> Tuple[bool, str]:
    p = Path(db_path)
    if not p.exists():
        return False, "database_missing"
    try:
        conn = sqlite3.connect(str(p), timeout=5.0)
        try:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
            msg = str(row[0]) if row else "unknown"
            return msg.lower() == "ok", msg
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return False, f"{type(exc).__name__}: {exc}"


def sqlite_checkpoint_verified(db_path: Path) -> Dict[str, Any]:
    """
    Run `PRAGMA wal_checkpoint(TRUNCATE);` and return explicit status including
    `(busy, log, checkpointed)` frames so callers never seal a partially flushed DB.
    """
    p = Path(db_path)
    if not p.exists():
        return {"path": str(p), "ok": False, "busy": False, "error": "database_missing"}
    try:
        conn = sqlite3.connect(str(p), timeout=5.0)
        try:
            row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            busy, log_frames, ckpt_frames = (int(row[0]), int(row[1]), int(row[2])) if row else (1, -1, -1)
            return {
                "path": str(p),
                "ok": busy == 0,
                "busy": busy != 0,
                "log_frames": log_frames,
                "checkpointed_frames": ckpt_frames,
            }
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"path": str(p), "ok": False, "busy": False, "error": f"{type(exc).__name__}: {exc}"}


def sqlite_safe_backup(src_db: Path, dst_db: Path) -> Dict[str, Any]:
    """Create a consistent SQLite backup using SQLite's online backup API."""
    src = Path(src_db)
    dst = Path(dst_db)
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(str(src), timeout=5.0)
    dst_conn = sqlite3.connect(str(dst), timeout=5.0)
    try:
        src_conn.backup(dst_conn)
        ok, msg = sqlite_integrity_check(dst)
        return {"source": str(src), "backup": str(dst), "integrity_ok": ok, "detail": msg}
    finally:
        dst_conn.close()
        src_conn.close()


def recover_corrupt_sqlite(db_path: Path, init_fn) -> Dict[str, Any]:
    """
    Detect corrupt SQLite DB, quarantine it alongside `-wal`/`-shm` sidecars with
    a UTC timestamp suffix, and re-initialize a clean schema via `init_fn`.
    """
    p = Path(db_path)
    if not p.exists():
        ver = init_fn(p)
        return {"recovered": False, "action": "initialized_new", "schema_version": ver}

    ok, msg = sqlite_integrity_check(p)
    if ok:
        return {"recovered": False, "action": "healthy", "detail": msg}

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    quarantined = []
    for candidate in (p, Path(str(p) + "-wal"), Path(str(p) + "-shm")):
        if candidate.exists():
            q_dst = candidate.with_name(f"{candidate.name}.corrupt.{ts}")
            os.replace(candidate, q_dst)
            quarantined.append(str(q_dst))

    ver = init_fn(p)
    return {
        "recovered": True,
        "action": "quarantined_and_reinitialized",
        "previous_error": msg,
        "quarantined_files": quarantined,
        "schema_version": ver,
    }
