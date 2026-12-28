from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.app.api.chat import router as chat_router
from backend.app.api.documents import router as documents_router
from backend.app.api.platform import router as platform_router
from backend.app.core.config import settings
from backend.app.database.session import SessionLocal, ensure_schema_migrations
from backend.app.ingestion.embeddings import check_ollama_health, create_embedding
from backend.app.ingestion.ingest import (
    backfill_fts_and_metadata,
    doc_watcher,
    ensure_document_folders,
    get_ingestion_status,
)
from backend.app.ingestion.intelligence import tabular_store
from backend.app.ingestion.vector_db import close_qdrant, ensure_collection, get_qdrant_stats, init_qdrant
from backend.app.rag.engine import rag_engine
from backend.app.rag.workflows import seed_default_eval_cases

FRONTEND_DIR = Path(settings.FRONTEND_DIR)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_schema_migrations()
    ensure_document_folders()
    client = init_qdrant()

    db = SessionLocal()
    try:
        seed_default_eval_cases(db)
    finally:
        db.close()

    try:
        # Backfill FTS5 & inferred standard/version metadata for existing Qdrant vectors
        backfill_fts_and_metadata(force=False)
        ollama_status = check_ollama_health()
        if ollama_status.get("reachable") and ollama_status.get("embedding_ready"):
            probe_dim = len(create_embedding("test"))
            ensure_collection(client, vector_size=probe_dim)
            print(f"[✓] Qdrant collection '{settings.COLLECTION_NAME}' verified and ready.")
        elif ollama_status.get("reachable"):
            print(
                f"[!] Warning: Embedding model '{settings.EMBEDDING_MODEL}' not found in Ollama. "
                f"Run: ollama pull {settings.EMBEDDING_MODEL}"
            )
        else:
            print(f"[!] Warning: Ollama not reachable at {settings.OLLAMA_BASE_URL}.")
    except Exception as e:
        print(f"[!] Warning during startup verification: {e}")

    if settings.AUTO_WATCH_ENABLED:
        doc_watcher.start()

    yield

    doc_watcher.stop()
    close_qdrant()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Local-First Cybersecurity & Compliance AI Copilot (Single-User Windows Workstation)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self';",
    )
    return response


app.include_router(chat_router)
app.include_router(documents_router)
app.include_router(platform_router)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    def serve_home():
        return FileResponse(str(FRONTEND_DIR / "index.html"))
else:
    print(f"[!] Warning: Frontend directory not found at {FRONTEND_DIR}")


@app.get("/api/health")
def health_check():
    ollama_health = check_ollama_health()
    qdrant_stats = get_qdrant_stats()
    ingestion = get_ingestion_status()
    reranker = rag_engine.get_reranker_status()
    fts_stats = rag_engine.fts.get_stats()
    tables_count = len(tabular_store.list_tables())

    overall = "healthy"
    if not qdrant_stats.get("ready"):
        overall = "degraded"
    elif not ollama_health.get("reachable"):
        overall = "ollama_offline"
    elif not (ollama_health.get("llm_ready") and ollama_health.get("embedding_ready")):
        overall = "missing_model"

    return {
        "status": overall,
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "llm_model": rag_engine.llm_model,
        "embedding_model": rag_engine.embedding_model,
        "active_profile": rag_engine.active_profile,
        "hybrid_enabled": settings.HYBRID_ENABLED,
        "ollama": ollama_health,
        "qdrant": qdrant_stats,
        "bm25": fts_stats,
        "reranker": reranker,
        "tabular_tables": tables_count,
        "watcher": doc_watcher.status(),
        "ingestion": ingestion,
    }
