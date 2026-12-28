"""Standalone database backup, integrity verification, and restore utility for TIRweb v1.0.0."""

from __future__ import annotations

import argparse
from pathlib import Path

from tirweb.platform.db import DEFAULT_DB_PATH, TIRwebDatabase


def main() -> int:
    parser = argparse.ArgumentParser(description="TIRweb SQLite Backup & Restore Utility")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="SQLite database path")
    parser.add_argument("--backup", type=Path, help="Destination backup file path")
    parser.add_argument("--restore", type=Path, help="Source backup file path to restore")
    args = parser.parse_args()

    store = TIRwebDatabase(args.db)
    try:
        if args.backup:
            saved = store.backup_to(args.backup)
            print(f"Verified backup created: {saved.resolve()}")
        if args.restore:
            store.restore_from(args.restore)
            print(f"Database restored from: {args.restore.resolve()}")
        print("Stats:", store.get_stats())
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
