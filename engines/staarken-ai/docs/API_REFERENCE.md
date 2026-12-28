# Staarken AI — API Reference

Base URL: `http://127.0.0.1:8000` (single-user loopback only).

---

## 1. System

### `GET /`
Serves `frontend/index.html`.

### `GET /api/health`
Reports workstation readiness across Ollama, Qdrant, BM25, reranker, and background ingestion.

**Response (`200 OK`)**
```json
{
  "status": "healthy",
  "service": "Staarken AI Knowledge Platform",
  "version": "2.0.0",
  "llm_model": "llama3:8b",
  "embedding_model": "embeddinggemma",
  "hybrid_enabled": true,
  "ollama": {
    "reachable": true,
    "base_url": "http://127.0.0.1:11434",
    "models": ["llama3:8b", "embeddinggemma:latest"],
    "llm_ready": true,
    "embedding_ready": true
  },
  "qdrant": {
    "ready": true,
    "collection_exists": true,
    "collection_name": "staarken_knowledge",
    "points_count": 3234,
    "index_version": 0
  },
  "bm25": {
    "ready": true,
    "indexed_chunks": 3234,
    "unique_terms": 16182,
    "version": 0
  },
  "reranker": {
    "enabled": true,
    "model": "cross-encoder/ms-marco-MiniLM-L-6-v2",
    "state": "unloaded"
  },
  "ingestion": {
    "running": false,
    "current_file": null,
    "processed": 0,
    "total": 0,
    "last_error": null,
    "last_finished_at": null
  }
}
```
Possible `status` values: `healthy`, `ollama_offline`, `missing_model`, `degraded`.

---

## 2. Chat & Conversations

### `GET /api/chat/conversations`
Returns up to 100 recent sessions ordered by `updated_at DESC`.

### `GET /api/chat/conversations/{conversation_id}`
Returns `{ conversation_id, title, messages: [{ id, role, content, evidence_strength, citations[] }] }`. Returns `404` if missing.

### `PATCH /api/chat/conversations/{conversation_id}`
Renames a conversation.
- **Body**: `{ "title": "DPDP Audit Notes" }` (`1..120` chars)
- **Response**: `{ "conversation_id": "...", "title": "DPDP Audit Notes" }`

### `GET /api/chat/conversations/{conversation_id}/export`
Downloads a Markdown audit trail (`text/markdown`, `Content-Disposition: attachment`) containing all messages, evidence strengths, and citation metadata.

### `DELETE /api/chat/conversations/{conversation_id}`
Deletes the conversation and cascades removal of all messages and citations.

### `POST /api/chat`
Non-streaming RAG query with SQLite persistence.
- **Body**:
  ```json
  {
    "query": "Summarize Section 43A obligations.",
    "conversation_id": null,
    "category": "Compliance",
    "top_k": 8
  }
  ```
  `top_k` must be `1..20` (optional).
- **Response**: `{ conversation_id, answer, citations[], evidence_strength, retrieval_mode, rewritten_query }`.

### `POST /api/chat/stream`
Server-Sent Events (`text/event-stream`) RAG query. Accepts the same JSON body as `POST /api/chat`.

Each SSE frame uses `data: <JSON>\n\n` with one of these `type` values:

| `type` | Payload Fields | Purpose |
| --- | --- | --- |
| `session` | `conversation_id` | Active/newly created session ID |
| `citations` | `citations[]` | Retrieved sources (`source_id`, `document_name`, `relative_path`, `category`, `page_number`, `section`, `score`, `raw_score`, `excerpt`) |
| `meta` | `evidence_strength`, `retrieval_mode`, `rewritten_query` | Retrieval diagnostics & confidence tier |
| `token` | `content` | Streamed text token fragment |
| `error` | `message` | Non-fatal retrieval or Ollama error details |
| `done` | *(none)* | End of stream marker |

---

## 3. Documents & Library

All folder names are validated against `FOLDER_MAP` (`vapt`, `compliance`, `cloud-security`, `cloud`, `vciso`, `redteam`, `policies`, `sops`, `other`), and all filenames/paths are strictly confined inside `data/documents/`.

### `GET /api/documents/folders`
Returns canonical UI folder metadata: `[{ key, category, label }]`.

### `GET /api/documents/status`
Returns `{ total_documents, counts: { INDEXED, INDEXING, QUEUED, FAILED }, ingestion }`.

### `GET /api/documents/by-folder/{folder_name}`
Returns sorted array of non-hidden filenames directly inside that folder. Returns `400` for invalid folder names.

### `GET /api/documents/list`
Optional query param: `category` (e.g., `?category=Compliance` or `ALL`).
Returns array of `{ id, filename, relative_path, folder, category, chunks_count, file_size, status, error_message, created_at, updated_at }`.

### `GET /api/documents/download`
Accepts one of:
- `?relative_path=compliance/DPDPA%20Act.pdf` (preferred)
- `?folder=compliance&filename=DPDPA%20Act.pdf`
- `?filename=DPDPA%20Act.pdf` (legacy citation lookup)

Serves safe inline types (`.pdf`, images, `.txt`, `.md`, `.log`) inline; all other files as `attachment`. Returns `400` on traversal attempts, `404` if missing.

### `POST /api/documents/upload`
Single-file multipart upload (`file`, `target_folder="other"`, `trigger_index=true`). Enforces extension allowlist and `MAX_UPLOAD_BYTES` (`413` if exceeded).

### `POST /api/documents/upload-batch`
Multi-file multipart upload (`files[]`, `target_folder="other"`). Saves all valid files, reports per-file errors, and triggers a single background ingestion pass.

### `POST /api/documents/{doc_id}/reindex`
Marks the record `QUEUED` and schedules forced re-extraction and re-embedding for that document.

### `DELETE /api/documents/purge`
Query params: `folder`, `filename`. Deletes the physical file, Qdrant vectors (scoped by `file_hash`/category), and SQLite record.

---

## 4. PowerShell Quick Examples

```powershell
# Health check
Invoke-RestMethod http://127.0.0.1:8000/api/health

# List indexed documents
Invoke-RestMethod http://127.0.0.1:8000/api/documents/list

# Non-streaming chat query
$body = @{ query = "What are DPDP penalties?"; category = "Compliance"; top_k = 6 } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/chat -ContentType "application/json" -Body $body
```
