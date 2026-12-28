import os
import threading
from typing import Any, Dict, Optional

from qdrant_client import QdrantClient
from qdrant_client.http.models import Distance, VectorParams

from backend.app.core.config import settings

COLLECTION_NAME = settings.COLLECTION_NAME
DB_DIR = settings.QDRANT_PATH

# Shared lock guarding local Qdrant storage access (Qdrant local mode uses exclusive file locks)
qdrant_lock = threading.RLock()

_shared_client: Optional[QdrantClient] = None
_index_version: int = 0
_version_lock = threading.Lock()


def bump_index_version() -> int:
    """Increment version counter whenever vectors are added, updated, or deleted."""
    global _index_version
    with _version_lock:
        _index_version += 1
        return _index_version


def get_index_version() -> int:
    with _version_lock:
        return _index_version


def get_qdrant_client() -> QdrantClient:
    """Return a standalone disk-persisted client (for one-shot CLI tools only)."""
    os.makedirs(settings.QDRANT_PATH, exist_ok=True)
    return QdrantClient(path=settings.QDRANT_PATH)


def get_shared_qdrant_client() -> QdrantClient:
    """Return the process-wide singleton Qdrant client to prevent local file-lock collisions."""
    global _shared_client
    with qdrant_lock:
        if _shared_client is None:
            os.makedirs(settings.QDRANT_PATH, exist_ok=True)
            _shared_client = QdrantClient(path=settings.QDRANT_PATH)
        return _shared_client


def init_qdrant() -> QdrantClient:
    return get_shared_qdrant_client()


def close_qdrant() -> None:
    global _shared_client
    with qdrant_lock:
        if _shared_client is not None:
            try:
                _shared_client.close()
            finally:
                _shared_client = None


def ensure_collection(
    client: QdrantClient,
    vector_size: int,
    collection_name: str = COLLECTION_NAME,
) -> bool:
    """Create the unnamed Cosine collection if absent (compatible with existing indexes).

    Returns True if newly created, False if it already existed.
    """
    with qdrant_lock:
        existing_collections = [c.name for c in client.get_collections().collections]
        if collection_name not in existing_collections:
            print(f"[*] Creating Qdrant collection: '{collection_name}' (vector_size={vector_size})...")
            client.create_collection(
                collection_name=collection_name,
                vectors_config=VectorParams(
                    size=vector_size,
                    distance=Distance.COSINE,
                ),
            )
            bump_index_version()
            print(f"[+] Collection '{collection_name}' ready.")
            return True
        return False


def get_qdrant_stats(collection_name: str = COLLECTION_NAME) -> Dict[str, Any]:
    """Return health/stats summary for the local Qdrant collection."""
    try:
        client = get_shared_qdrant_client()
        with qdrant_lock:
            existing = [c.name for c in client.get_collections().collections]
            if collection_name not in existing:
                return {"ready": True, "collection_exists": False, "points_count": 0}
            info = client.get_collection(collection_name)
            return {
                "ready": True,
                "collection_exists": True,
                "collection_name": collection_name,
                "points_count": int(info.points_count or 0),
                "index_version": get_index_version(),
            }
    except Exception as e:
        return {"ready": False, "collection_exists": False, "points_count": 0, "error": str(e)}
