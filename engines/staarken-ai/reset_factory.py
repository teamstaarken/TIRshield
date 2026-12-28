import shutil
from pathlib import Path

from backend.app.core.config import SUBFOLDERS, settings

DATA_DIR = Path(settings.DOCUMENTS_DIR)
QDRANT_DIR = Path(settings.QDRANT_PATH)
DB_FILE = Path(settings.DB_PATH)


def wipe_all():
    print("=" * 60)
    print("  STAARKEN AI — COMPLETE DATABASE & STORAGE FACTORY RESET")
    print("=" * 60)

    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{DB_FILE}{suffix}")
        if candidate.exists():
            try:
                candidate.unlink()
                print(f"[✓] Deleted SQLite file: {candidate.name}")
            except Exception as e:
                print(f"[!] Could not delete {candidate.name}: {e}")

    if QDRANT_DIR.exists():
        try:
            shutil.rmtree(QDRANT_DIR)
            print(f"[✓] Purged Qdrant vector storage: {QDRANT_DIR.name}/")
        except Exception as e:
            print(f"[!] Could not purge Qdrant folder: {e}")
    else:
        print("[i] Qdrant folder not found (already clean).")

    if DATA_DIR.exists():
        try:
            shutil.rmtree(DATA_DIR)
            print(f"[✓] Cleared physical document repository: {DATA_DIR}")
        except Exception as e:
            print(f"[!] Error clearing documents: {e}")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for folder in SUBFOLDERS:
        (DATA_DIR / folder).mkdir(exist_ok=True)
    print("[✓] Re-initialized empty document folders.")
    print("\n[+] Reset complete.")


if __name__ == "__main__":
    confirm = input("Are you sure you want to PERMANENTLY ERASE all chats, vectors, and documents? (y/N): ")
    if confirm.strip().lower() == "y":
        wipe_all()
    else:
        print("Reset aborted.")
