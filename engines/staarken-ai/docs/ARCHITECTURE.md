# Staarken AI — Technical Architecture

**Version**: 2.0.0 · Single-user, local-first Windows workstation architecture.

---

## 1. High-Level System Overview

```mermaid
flowchart LR
    UI["Browser UI (Vanilla JS, Zero CDN)"] --> API["FastAPI App (127.0.0.1:8000)"]
    API --> DOCS["/api/documents/*"]
    API --> CHAT["/api/chat/* (SSE)"]
    API --> HEALTH["/api/health"]

    DOCS --> ING["Ingestion Pipeline (ingest.py)"]
    ING --> EXT["Extractors (pymupdf4llm, OCR, DOCX, XLSX, CSV, Archives)"]
    EXT --> CHK["Structure-Aware Chunker"]
    CHK --> EMB["Ollama /api/embed (batched)"]
    EMB --> QDRANT["Qdrant Local (qdrant_data/)"]
    ING --> SQLITE["SQLite WAL (staarken.db)"]

    CHAT --> RAG["RAGEngine (engine.py)"]
    RAG --> QDRANT
    RAG --> BM25["In-Memory BM25Okapi Index"]
    RAG --> RERANK["Lazy Cross-Encoder (optional offline fallback)"]
    RAG --> OLLAMA["Ollama /api/chat (llama3:8b)"]
    CHAT --> SQLITE
```

---

## 2. Module Map

| Path | Responsibility |
| --- | --- |
| `launcher.py` | Windows entrypoint; sets loopback env vars, polls `/api/health`, launches default browser |
| `StaarkenAI.spec` | PyInstaller one-dir Windows build specification |
| `reset_factory.py` | Interactive full reset utility (`staarken.db*`, `qdrant_data/`, `data/documents/`) |
| `backend/app/main.py` | FastAPI `lifespan` (migrations, folders, singleton Qdrant), loopback CORS, CSP/security headers, `/api/health`, static mount |
| `backend/app/core/config.py` | Single source of truth for frozen vs dev paths, `.env` loading, folder maps, and all tunable limits |
| `backend/app/database/session.py` | SQLAlchemy 2.0 engine, SQLite WAL/`busy_timeout`/`foreign_keys` pragmas, idempotent schema migrations |
| `backend/app/database/models.py` | ORM schemas: `DocumentRecord`, `Conversation`, `Message`, `CitationRecord` |
| `backend/app/database/inspect_db.py` | Read-only CLI audit tool for `staarken.db` |
| `backend/app/ingestion/vector_db.py` | Singleton `QdrantClient` guarded by `threading.RLock`, collection initializer, index version counter |
| `backend/app/ingestion/embeddings.py` | Single & batched Ollama `/api/embed` client + `/api/tags` health probe |
| `backend/app/ingestion/file_extractors.py` | Hardened archive unpacker + extractors (PDF Markdown/OCR, DOCX reading-order, XLSX, CSV/TSV, images, configs/code) |
| `backend/app/ingestion/chunker.py` | Structure-aware chunker preserving headings, fenced code blocks, and tabular column headers |
| `backend/app/ingestion/ingest.py` | Serialized ingestion (`_ingestion_lock`), SHA-256 dedup, update replacement, lifecycle status tracking, scoped purge |
| `backend/app/rag/engine.py` | BM25Okapi index, dense + lexical RRF fusion, lazy Cross-Encoder, query rewriting, token budgeting, XML-delimited prompts, SSE streaming |
| `backend/app/api/documents.py` | Hardened document REST API (folders, status, list, download, upload, upload-batch, reindex, purge) |
| `backend/app/api/chat.py` | Chat REST/SSE API, conversation CRUD, rename, Markdown audit export |
| `frontend/index.html` | Single-page workspace UI (sidebar, topbar health badge, evidence drawer, upload/library/delete modals) |
| `frontend/css/styles.css` | Unified CSS-variable Dark/Light themes, responsive layouts, table & drawer styling |
| `frontend/js/app.js` | Safe zero-dependency Markdown renderer, buffered SSE reader, evidence drawer, library manager, drag-and-drop uploader |
| `tests/test_platform.py` | Automated `unittest` suite (config, chunker, extractors, archive security, migrations, API security & CRUD) |

---

## 3. Frozen `.exe` vs Development Path Model

`backend/app/core/config.py` separates read-only assets from writable user data:

- **`RESOURCE_DIR`**: `sys._MEIPASS` when frozen, otherwise repository root. Used for `frontend/`.
- **`DATA_ROOT`**: `Path(sys.executable).parent` when frozen, otherwise repository root. Used for `.env`, `staarken.db`, `qdrant_data/`, and `data/documents/`.

This ensures upgrading `StaarkenAI.exe` and `_internal\` never overwrites or loses workstation data.

---

## 4. Two-Stage Hybrid RAG & Streaming Sequence

```mermaid
sequenceDiagram
    participant U as Browser UI
    participant C as POST /api/chat/stream
    participant E as RAGEngine (asyncio.to_thread)
    participant Q as Qdrant + BM25
    participant X as Cross-Encoder
    participant L as Ollama /api/chat
    participant D as SQLite

    U->>C: { query, conversation_id, category, top_k }
    C->>D: Load history & persist user message
    C-->>U: SSE { type: "session", conversation_id }
    C->>E: prepare_rag_turn()
    opt Follow-up detected
        E->>L: Query rewrite (temp=0, num_predict=80)
    end
    E->>Q: Dense top-30 + BM25 top-30 (category-scoped)
    E->>E: Reciprocal Rank Fusion (k=60) -> top-35
    opt Reranker available
        E->>X: Score pairs -> sigmoid prob & exact-match grace
    end
    E->>E: Token budget inside NUM_CTX (evidence prioritized)
    C-->>U: SSE { type: "citations", citations[] }
    C-->>U: SSE { type: "meta", evidence_strength, retrieval_mode, rewritten_query }
    C->>L: Stream /api/chat tokens
    loop Streaming
        L-->>C: NDJSON token
        C-->>U: SSE { type: "token", content }
    end
    C-->>U: SSE { type: "done" }
    C->>D: Persist assistant message, strength & citation excerpts
```

### Key Retrieval Algorithms

- **BM25Okapi (`k1=1.5, b=0.75`)**: Rebuilt lazily from Qdrant payloads whenever `get_index_version()` changes. Preserves compound security/compliance tokens (`iso-27001`, `a.8.24`, `cve-2024-1234`, `43a`) plus split subtokens (`27001`, `8`, `24`, `cve`, `2024`, `1234`). Works directly on existing unnamed-vector collections.
- **RRF Score**: `sum(1 / (RRF_K + rank))` with `RRF_K=60`.
- **Calibrated Reranker Cutoff**: Applies sigmoid to Cross-Encoder raw logits. Default threshold `0.05` (`logit ≈ -2.94`), with a grace threshold of `0.02` for chunks ranked in the BM25 top 3 so rare clause numbers are retained.
- **Evidence Strength**: `Strong` (top score `>= 0.50`), `Moderate` (`>= 0.12`), `Weak` (`< 0.12`), `No Evidence` (empty citations).
- **Context Budgeting**: Estimates `ceil(len(text) / 3.5) + 6` tokens per block, reserves `NUM_PREDICT + 256 + system + query`, allocates up to `78%` of remaining budget to `<source>` evidence chunks, and fills the remainder with most recent chat turns.

---

## 5. Storage Schemas

### 5.1 SQLite (`staarken.db`, WAL mode)

- **`documents`**: `id`, `filename`, `relative_path`, `file_hash` (unique SHA-256), `category`, `classification`, `status` (`QUEUED`/`INDEXING`/`INDEXED`/`FAILED`; legacy `ACTIVE` displayed as `INDEXED`), `chunks_count`, `file_size`, `error_message`, `created_at`, `updated_at`.
- **`conversations`**: `id` (UUID string), `title`, `created_at`, `updated_at`.
- **`messages`**: `id`, `conversation_id` (FK cascade), `role` (`user`/`assistant`), `content`, `evidence_strength`, `created_at`.
- **`citations`**: `id`, `message_id` (FK cascade), `source_id`, `document_name`, `category`, `page_number`, `score`, `excerpt`.

### 5.2 Qdrant (`staarken_knowledge`)

- **Vector Config**: Unnamed dense vector, Cosine distance (dimension probed dynamically from `EMBEDDING_MODEL`, `768` for `embeddinggemma`).
- **Payload Fields**: `document_name`, `relative_path`, `file_hash`, `category`, `page_number`, `section`, `chunk_number`, `text`, `classification`, `tenant_id`, `indexed_at`.
