# Staarken AI — Local-First Cybersecurity & Compliance AI Copilot

**Staarken AI v3.0** is a single-user, local-first AI copilot and RAG platform tailored for Windows cybersecurity and compliance workstations. It runs private LLMs and embeddings locally via Ollama and stores vectors, full-text indexes, tabular sheets, evaluations, and chats entirely on disk with zero cloud or CDN dependencies.

---

## Documentation

| Document | Contents |
| --- | --- |
| [Operational Manual](docs/OPERATIONAL_MANUAL.md) | Setup, `.env` reference, start/stop, document SOP, backup/restore, audits, troubleshooting |
| [Technical Architecture](docs/ARCHITECTURE.md) | System diagrams, module map, retrieval pipeline, SQLite/FTS5 & Qdrant schemas |
| [API Reference](docs/API_REFERENCE.md) | All REST endpoints, SSE event contract, PowerShell examples |
| [Security & Compliance](docs/SECURITY_AND_COMPLIANCE.md) | Trust boundaries, implemented controls, residual risks & workstation hygiene |

---

## Key Capabilities (v3.0)

- **Hybrid Retrieval & Document Intelligence**:
  - **Dense Vector Search** (Qdrant local) + persistent **SQLite FTS5 (`bm25()`)** preserving exact identifiers (`ISO-27001`, `A.8.24`, `Section 43A`, `DPDP Rule 7`, `CVE-*`).
  - **Parent–Child ("Small-to-Big") Chunking**: Sharp child chunks for precision matching, full parent sections for grounded context.
  - **Standard / Version / Clause Metadata & Supersession Filtering**: Auto-tags edition years and marks obsolete editions (e.g., `ISO 9001:2008`) as `SUPERSEDED`; defaults to active editions with a one-click UI toggle.
  - **Multi-Query Decomposition & 1-Hop Cross-Reference Expansion**: Breaks comparative multi-standard questions into sub-queries and follows referenced clauses automatically.
  - **Corpus Noise Cleanup & OCR Escalation**: Removes repeating headers/footers and garbled legacy-font gazette artifacts (`jftLVªh lañ...`), escalating low-quality pages to Tesseract OCR.
  - **ONNX Runtime Reranker Path**: Auto-prefers quantized INT8 ONNX Cross-Encoder under `models/reranker/` (`scripts/export_onnx_reranker.py`), falling back to `sentence-transformers` or Hybrid RRF offline.
- **Groundedness, Verification & Audit Provenance**:
  - Post-generation verification checking inline `[SOURCE X]` tags, clause IDs, penalty amounts, and timeframes against cited excerpts.
  - Automatic **Source Conflict** detection (e.g., differing standard edition years or notification deadlines).
  - Cryptographic **SHA-256 provenance seal** on answers and exported reports + collapsible **Pipeline Trace Inspector**.
- **Copilot Studio (Workflows, Tabular SQL, Eval & Models)**:
  - **5 Structured Workflows**: Policy Gap Assessment, Cross-Framework Mapping, Policy/SOP Drafter, Audit PBC Checklist, and VAPT Finding Enricher — exportable to styled **`.xlsx`**, **`.docx`**, and **`.md`**.
  - **Read-Only Spreadsheet SQL**: Isolated `tabular_data.db` (`mode=ro`) for exact counting, filtering, and aggregation on `.xlsx`/`.csv`/`.tsv` registers.
  - **Golden RAG Evaluation Harness**: Tracks Recall@K, MRR, NDCG@K, Term Coverage, Abstention Accuracy, and latency — fed directly by `👎` feedback promotion.
  - **Model Routing & Profile Selector**: Switch Ollama models and profiles (`Fast`, `Balanced`, `Audit`) with live CPU/RAM visibility.
- **Workspaces, Privacy & Workstation UX**:
  - Logical **Client Engagement Workspaces** overlaid on the shared **Standards Baseline** (single-user, zero auth overhead).
  - Optional local **PII & Secret Redaction** (Aadhaar, PAN, emails, phones, AWS/GitHub/API tokens, private keys, passwords) on upload and Markdown export, plus a standalone scanner in Studio.
  - Lightweight **Folder Auto-Watcher** toggle, **PDF `#page=N` deep-links**, safe zero-dependency local Markdown renderer with `requestAnimationFrame`-throttled streaming, and Dark/Light themes.

---

## Directory Structure

```text
staarken-ai/
├── backend/app/
│   ├── api/
│   │   ├── chat.py           # Chat, SSE streaming, rename & Markdown export
│   │   ├── documents.py      # Upload (single/batch), list, status, download, reindex & purge
│   │   └── platform.py       # Workspaces, models, feedback, workflows, SQL, eval, watcher, PII
│   ├── core/config.py        # Unified dev/frozen paths, .env loading & feature settings
│   ├── database/
│   │   ├── inspect_db.py     # CLI registry audit utility
│   │   ├── models.py         # Workspaces, Documents, ParentChunks, Chats, Feedback, Eval, Workflows
│   │   └── session.py        # SQLite WAL engine, FTS5 table & idempotent migrations
│   ├── ingestion/
│   │   ├── chunker.py        # Structure-aware & parent-child chunking
│   │   ├── embeddings.py     # Batched Ollama embedding client + health probe
│   │   ├── file_extractors.py# PDF (Markdown + OCR), DOCX, XLSX, CSV, images, configs, archives
│   │   ├── ingest.py         # Serialized ingestion, FTS5 sync, lifecycle toggle & folder watcher
│   │   ├── intelligence.py   # Noise cleaner, metadata/cross-ref extractor, PII redactor, TabularStore
│   │   └── vector_db.py      # Singleton QdrantClient + RLock + index version counter
│   ├── rag/
│   │   ├── engine.py         # FTS5 + Qdrant RRF, decomposition, cross-ref, ONNX rerank, trace
│   │   ├── verifier.py       # ONNX CrossEncoder, citation/conflict verifier & SHA-256 provenance
│   │   └── workflows.py      # Structured workflows, XLSX/DOCX exporters & golden eval harness
│   └── main.py               # FastAPI lifespan, security headers, CORS & /api/health
├── docs/                     # Operational Manual, Architecture, API Ref, Security Guide
├── frontend/                 # Offline Vanilla JS/CSS UI + Copilot Studio
├── scripts/
│   └── export_onnx_reranker.py # Optional one-time INT8 ONNX reranker exporter
├── tests/test_platform.py    # Automated unittest suite
├── .env.example              # Configuration template
├── launcher.py               # Readiness-polling Windows launcher
├── reset_factory.py          # Full factory reset utility
├── StaarkenAI.spec           # PyInstaller spec (auto-excludes PyTorch when ONNX bundled)
├── requirements.txt          # Dependencies
└── README.md
```

---

## Quick Start (Windows PowerShell)

```powershell
# 1. Activate venv & install dependencies
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Configure Ollama loopback host & pull models
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "http://127.0.0.1:11434", "User")
$env:OLLAMA_HOST = "http://127.0.0.1:11434"
ollama pull llama3:8b
ollama pull embeddinggemma

# 3. Run
python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
# or: python launcher.py
```

Open `http://127.0.0.1:8000`.

## Common Commands

```powershell
python -m backend.app.ingestion.ingest                        # Bulk CLI ingestion
python -m backend.app.database.inspect_db                     # Audit SQLite registry
python -m unittest discover -s tests -p "test_platform.py" -v # Run automated tests
python scripts/export_onnx_reranker.py                        # Optional INT8 ONNX export (online once)
pyinstaller --noconfirm StaarkenAI.spec                       # Build Windows .exe
```
