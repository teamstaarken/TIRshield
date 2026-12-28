from typing import Any, Dict, List
import httpx

from backend.app.core.config import settings

OLLAMA_BASE_URL = settings.OLLAMA_BASE_URL
EMBEDDING_MODEL = settings.EMBEDDING_MODEL


def _make_client(timeout: float = 60.0) -> httpx.Client:
    return httpx.Client(
        base_url=settings.OLLAMA_BASE_URL,
        timeout=timeout,
        trust_env=False,
    )


def create_embedding(text: str) -> List[float]:
    """Generate a single embedding vector via Ollama /api/embed."""
    with _make_client(timeout=60.0) as client:
        res = client.post(
            "/api/embed",
            json={"model": settings.EMBEDDING_MODEL, "input": text},
        )
        res.raise_for_status()
        return res.json()["embeddings"][0]


def create_embeddings_batch(texts: List[str], batch_size: int | None = None) -> List[List[float]]:
    """Generate embeddings in batches via Ollama /api/embed with single-item fallback."""
    if not texts:
        return []

    size = max(1, batch_size or settings.EMBED_BATCH_SIZE)
    all_vectors: List[List[float]] = []

    with _make_client(timeout=120.0) as client:
        for start in range(0, len(texts), size):
            batch = texts[start:start + size]
            try:
                res = client.post(
                    "/api/embed",
                    json={"model": settings.EMBEDDING_MODEL, "input": batch},
                )
                res.raise_for_status()
                vectors = res.json().get("embeddings", [])
                if len(vectors) != len(batch):
                    raise ValueError(
                        f"Expected {len(batch)} embeddings, got {len(vectors)}"
                    )
                all_vectors.extend(vectors)
            except Exception as batch_err:
                print(f"[!] Batch embedding failed ({len(batch)} items): {batch_err}. Retrying individually...")
                for item in batch:
                    res = client.post(
                        "/api/embed",
                        json={"model": settings.EMBEDDING_MODEL, "input": item},
                    )
                    res.raise_for_status()
                    all_vectors.append(res.json()["embeddings"][0])

    return all_vectors


def check_ollama_health() -> Dict[str, Any]:
    """Probe local Ollama daemon and verify required LLM & embedding models exist."""
    try:
        with _make_client(timeout=3.0) as client:
            res = client.get("/api/tags")
            res.raise_for_status()
            models = [m.get("name", "") for m in res.json().get("models", [])]

        def _has_model(target: str) -> bool:
            t_low = target.lower()
            t_base = t_low.split(":")[0]
            return any(
                m.lower() == t_low
                or m.lower().startswith(f"{t_low}:")
                or (":" not in t_low and m.lower().split(":")[0] == t_base)
                for m in models
            )

        return {
            "reachable": True,
            "base_url": settings.OLLAMA_BASE_URL,
            "models": models,
            "llm_ready": _has_model(settings.LLM_MODEL),
            "embedding_ready": _has_model(settings.EMBEDDING_MODEL),
        }
    except Exception as e:
        return {
            "reachable": False,
            "base_url": settings.OLLAMA_BASE_URL,
            "models": [],
            "llm_ready": False,
            "embedding_ready": False,
            "error": str(e),
        }
