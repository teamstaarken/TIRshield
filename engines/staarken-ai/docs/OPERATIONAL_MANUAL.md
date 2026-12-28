# Staarken AI — Operational Manual

**Version**: 2.0.0
**Deployment Model**: Single-user, local-first Windows workstation (no cloud/CDN runtime dependencies)

---

## 1. Purpose & Scope

This manual covers day-to-day setup, startup, document ingestion, chat workflows, backup/restore, maintenance, and troubleshooting for **Staarken AI** on a single-user Windows 10/11 workstation.

Related documentation:
- [README.md](../README.md) — Quick-start overview
- [ARCHITECTURE.md](ARCHITECTURE.md) — System design, retrieval pipeline, and storage schemas
- [API_REFERENCE.md](API_REFERENCE.md) — REST endpoints and SSE event contract
- [SECURITY_AND_COMPLIANCE.md](SECURITY_AND_COMPLIANCE.md) — Security controls, threat model, and residual risks

---

## 2. Workstation Prerequisites

| Requirement | Specification | Notes |
| --- | --- | --- |
| OS | Windows 10 / 11 (x64) | Enable BitLocker full-disk encryption for sensitive corpora |
| Python | 3.10 – 3.14 (x64) | Needed only for source/dev execution (not standalone `.exe`) |
| Ollama | Latest Windows release | Must listen on loopback `http://127.0.0.1:11434` |
| Required Models | `llama3:8b`, `embeddinggemma` | Pull once while online before air-gapped use |
| Optional OCR | Tesseract-OCR (`eng`) | Default lookup: `C:\Program Files\Tesseract-OCR\tesseract.exe` |
| Hardware | >= 16 GB RAM, SSD; GPU recommended | CPU-only works but generation and Cross-Encoder reranking are slower |
| Optional Archive | `rarfile` + `unrar` binary | Needed only if unpacking `.rar` archives |

---

## 3. Installation & Initial Configuration

### 3.1 Source Workstation Setup (PowerShell)

```powershell
cd C:\1\research-tools\staarken-ai\staarken-ai

# Create and activate virtual environment (skip if .venv already exists)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# Enforce loopback binding for Ollama on Windows
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "http://127.0.0.1:11434", "User")
$env:OLLAMA_HOST = "http://127.0.0.1:11434"

# Pull required local models
ollama pull llama3:8b
ollama pull embeddinggemma
```

### 3.2 Optional `.env` Configuration

Copy `.env.example` to `.env` in the repository root (or beside `StaarkenAI.exe`). All settings have safe defaults:

| Variable | Default | Purpose |
| --- | --- | --- |
| `STAARKEN_HOST` | `127.0.0.1` | FastAPI bind host (keep loopback-only) |
| `STAARKEN_PORT` | `8000` | HTTP server port |
| `CORS_ORIGINS` | `http://127.0.0.1:8000,http://localhost:8000` | Comma-separated allowed browser origins |
| `OLLAMA_HOST` | `http://127.0.0.1:11434` | Local Ollama endpoint (`0.0.0.0`/`localhost` normalized to `127.0.0.1`) |
| `LLM_MODEL` | `llama3:8b` | Ollama chat model |
| `EMBEDDING_MODEL` | `embeddinggemma` | Ollama embedding model |
| `RERANKER_ENABLED` | `true` | Enable lazy-loaded Cross-Encoder reranking |
| `RERANKER_MODEL` | `cross-encoder/ms-marco-MiniLM-L-6-v2` | Hugging Face Cross-Encoder identifier or local path |
| `RERANKER_LOCAL_ONLY` | `false` | Set `true` for strict offline mode (uses cached weights only) |
| `HYBRID_ENABLED` | `true` | Enable BM25Okapi + dense RRF hybrid retrieval |
| `QUERY_REWRITE_ENABLED` | `true` | Rewrite pronoun-heavy follow-ups before retrieval |
| `CANDIDATE_K` | `30` | Candidates fetched per retriever (dense and BM25) |
| `RERANK_CANDIDATES` | `35` | Max fused RRF candidates passed to Cross-Encoder |
| `TOP_K` | `8` | Default evidence chunks returned per query |
| `RRF_K` | `60` | Reciprocal Rank Fusion damping constant |
| `RERANKER_MIN_PROB` | `0.05` | Minimum calibrated sigmoid probability for standard hits |
| `RERANKER_EXACT_MATCH_MIN_PROB` | `0.02` | Grace threshold for top-3 BM25 exact identifier hits |
| `NUM_CTX` | `8192` | Ollama context window token budget |
| `NUM_PREDICT` | `2048` | Max generated tokens per response |
| `TEMPERATURE` | `0.15` | LLM sampling temperature |
| `TOP_P` | `0.9` | LLM nucleus sampling parameter |
| `HISTORY_MAX_MESSAGES` | `8` | Max prior chat messages considered inside context budget |
| `CHUNK_SIZE` | `900` | Target chunk size (characters) |
| `CHUNK_OVERLAP` | `150` | Overlap between adjacent chunks (characters; must be `< CHUNK_SIZE`) |
| `EMBED_BATCH_SIZE` | `16` | Texts per batched `/api/embed` call during ingestion |
| `MAX_UPLOAD_BYTES` | `104857600` | Single-file upload cap (100 MB) |
| `MAX_ARCHIVE_EXTRACT_BYTES` | `262144000` | Max extracted total bytes per archive (250 MB) |
| `MAX_ARCHIVE_FILES` | `500` | Max extracted files per archive |
| `QDRANT_COLLECTION` | `staarken_knowledge` | Qdrant collection name |
| `QDRANT_PATH` | `<DATA_ROOT>/qdrant_data` | Override local Qdrant storage directory |
| `STAARKEN_DB_PATH` | `<DATA_ROOT>/staarken.db` | Override SQLite database path |
| `DATABASE_URL` | `sqlite:///<DATA_ROOT>/staarken.db` | Override SQLAlchemy connection URL |

> Restart the server after changing `.env`.

---

## 4. Starting, Stopping & Health Checks

### 4.1 Start Modes

1. **Development Server**:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   python -m uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
   ```
2. **Launcher (polls `/api/health`, then opens browser)**:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   python launcher.py
   ```
3. **Standalone Executable (`StaarkenAI.exe`)**:
   - Build once: `pyinstaller --noconfirm StaarkenAI.spec`
   - Place persistent data **alongside** `StaarkenAI.exe` (never inside `_internal\`):
     ```text
     dist\StaarkenAI\
     ├── StaarkenAI.exe
     ├── .env                (optional)
     ├── staarken.db         (auto-created if absent)
     ├── qdrant_data\        (auto-created if absent)
     └── data\documents\     (subfolders auto-created if absent)
     ```
   - Double-click `StaarkenAI.exe`.

### 4.2 Stop Procedure

Press `Ctrl+C` in the terminal/console window. Always let shutdown complete cleanly so Qdrant releases its local storage lock and SQLite checkpoints WAL buffers.

### 4.3 Interpreting `/api/health` and the Topbar Status Badge

| `status` | Badge | Meaning & Action |
| --- | --- | --- |
| `healthy` | Green (`Ready · N chunks`) | Qdrant, Ollama, LLM, and embedding model are ready |
| `ollama_offline` | Red (`Ollama Offline`) | Start Ollama desktop/service; verify `http://127.0.0.1:11434/api/tags` |
| `missing_model` | Amber (`Model Missing`) | Pull the missing model reported in popover (`ollama pull ...`) |
| `degraded` | Red (`Degraded`) | Local Qdrant could not initialize; check lock ownership / disk space |
| *(indexing active)* | Amber (`Indexing X/Y...`) | Background ingestion is running; wait for completion before querying new docs |

Click the topbar health badge at any time to inspect version, Ollama models, Qdrant chunk count, BM25 chunk count, and reranker state (`unloaded` → `loaded` / `unavailable` / `disabled`).

---

## 5. Document Lifecycle SOP

### 5.1 Domain Folder Taxonomy

| Folder (`data/documents/...`) | UI Category / Scope | Typical Content |
| --- | --- | --- |
| `vapt/` | `VAPT` | Pentest methodologies, checklists, OWASP/API test cases |
| `compliance/` | `Compliance` | DPDP Act/Rules, ISO 27001/27002, IT Act, SOC 2, HIPAA |
| `cloud-security/` | `Cloud Security` | AWS/Azure/GCP hardening guides, IAM/Terraform checks |
| `vciso/` | `vCISO` | Governance, advisory notes, audit roadmaps |
| `redteam/` | `Red Team` | Adversary emulation plans, attack runbooks |
| `policies/` | `Policies` | Internal policies, standards, SOPs |
| `other/` | `Other` | Miscellaneous manuals and reference notes |

*(Aliases `cloud/` → `Cloud Security` and `sops/` → `Policies` are also accepted by the backend.)*

### 5.2 Supported File Formats

- **Documents**: `.pdf` (Markdown/table extraction + OCR fallback), `.docx` (reading-order headings & inline tables). Legacy binary `.doc` / `.xls` must be converted to `.docx` / `.xlsx`.
- **Spreadsheets / Tabular**: `.xlsx`, `.csv`, `.tsv` (column headers repeated across chunks).
- **Images (OCR)**: `.png`, `.jpg`, `.jpeg`, `.tiff`, `.bmp` (requires Tesseract).
- **Text, Configs & Code**: `.txt`, `.md`, `.json`, `.yaml`, `.yml`, `.xml`, `.py`, `.sh`, `.log`, `.conf`, `.ini`.
- **Archives (auto-unpacked safely)**: `.zip`, `.tar`, `.tar.gz`, `.tar.bz2`, `.tgz`, `.7z` (optional `.rar`). Archives are deleted **only** after extraction completes cleanly without hitting limits or errors.

### 5.3 Uploading & Indexing

- **Browser (Recommended)**:
  1. Click **Upload Documents** in the sidebar.
  2. Pick the target domain folder.
  3. Drag-and-drop or browse one or more files (up to 100 MB each).
  4. Click **Upload & Index**. Monitor live progress in the topbar badge or **Manage Library**.
- **Bulk CLI Ingestion**:
  1. Copy files directly into `data/documents/<folder>/`.
  2. Run:
     ```powershell
     python -m backend.app.ingestion.ingest
     ```
  - Duplicate files (matching SHA-256 hash) are skipped automatically.
  - Replaced files (same path, new SHA-256 hash) purge old Qdrant vectors before indexing the new version.

### 5.4 Inspecting, Re-indexing, Opening & Purging

Open **Manage Library** in the sidebar to:
- **Search** by filename or **filter** by category.
- Check status pills: `INDEXED`, `QUEUED`, `INDEXING`, `FAILED` (hover over `FAILED` to view `error_message`).
- Click **Open** to view/download the source file safely.
- Click **Re-index** to force re-extraction and re-embedding (e.g., after installing Tesseract for a scanned PDF or changing `CHUNK_SIZE`).
- Click **Delete** to purge the physical file, Qdrant vectors (scoped by `file_hash`/category), and SQLite metadata.

*(The standalone **Delete Document** button in the sidebar remains available for quick folder-scoped deletion.)*

---

## 6. Daily Chat & Citation Verification Workflow

1. **Set Scope** (`All Knowledge` or a specific domain such as `Compliance`). Narrowing scope prevents cross-domain noise.
2. **Adjust Sources (`top_k`)**: Default `8`; lower (`4–6`) for crisp factual questions, raise (`12`) for cross-document synthesis.
3. **Ask Questions** (`Enter` sends, `Shift+Enter` adds a newline, `Stop` aborts streaming).
4. **Verify Every Answer**:
   - Check the **Evidence** badge (`Strong` ≥ 50% calibrated probability, `Moderate` 12–49%, `Weak` < 12%, `No Evidence`).
   - If a follow-up triggered query rewriting, inspect the **`Searched: "..."`** pill to confirm the intended terms were retrieved.
   - Click any inline **`SOURCE X`** badge or bottom citation chip to open the **Citation Evidence Drawer**, read the exact retrieved chunk excerpt, and click **Open Source File** if needed.
5. **Manage Sessions**:
   - Hover a sidebar chat to **Rename (`✎`)** or **Delete (`×`)**.
   - Click **Export `.md`** in the topbar to save a complete Markdown audit trail including citations and relevance scores.
   - Toggle **Dark / Light Mode** from the bottom of the sidebar; preference persists in browser `localStorage`.

---

## 7. Backup, Restore & Upgrade Procedures

### 7.1 Backup (Stop Staarken AI First)

Stop the server so SQLite WAL buffers and Qdrant locks are flushed, then copy these four items to encrypted offline storage:

```powershell
$backupDir = "D:\Backups\staarken-ai-$(Get-Date -Format 'yyyyMMdd-HHmm')"
New-Item -ItemType Directory -Path $backupDir | Out-Null
Copy-Item -Recurse data\documents "$backupDir\documents"
Copy-Item -Recurse qdrant_data "$backupDir\qdrant_data"
Copy-Item staarken.db* "$backupDir\"
if (Test-Path .env) { Copy-Item .env "$backupDir\.env" }
```

### 7.2 Restore

Stop Staarken AI, replace `data\documents\`, `qdrant_data\`, `staarken.db*`, and `.env` from the backup directory, and restart. On startup, `ensure_schema_migrations()` upgrades older SQLite schemas in place without deleting rows.

### 7.3 Upgrading `StaarkenAI.exe`

1. Build the new package: `pyinstaller --noconfirm StaarkenAI.spec`.
2. Back up your existing `dist\StaarkenAI\{staarken.db*, qdrant_data\, data\, .env}`.
3. Replace the application binaries (`StaarkenAI.exe` and `_internal\`).
4. Copy your persistent data back alongside `StaarkenAI.exe` (never inside `_internal\`).
5. Launch `StaarkenAI.exe` and verify `/api/health`.

---

## 8. Routine Maintenance & Audits

| Task | Command | Notes |
| --- | --- | --- |
| Audit DB registry & chats | `python -m backend.app.database.inspect_db` | Read-only dump of documents, statuses, errors, chats, and citations |
| Run automated verification suite | `python -m unittest discover -s tests -p "test_platform.py" -v` | Uses isolated temp DB/folders; does not touch live data |
| Verify Ollama models | `ollama list` | Confirm `llama3:8b` and `embeddinggemma` exist |
| Re-index all changed/failed docs | `python -m backend.app.ingestion.ingest` | Serialized safely via `_ingestion_lock` |
| Full factory reset (destructive!) | `python reset_factory.py` | Prompts `y/N`; erases `staarken.db*`, `qdrant_data/`, and `data/documents/` |

---

## 9. Troubleshooting Playbook

| Symptom | Likely Cause | Resolution |
| --- | --- | --- |
| `Ollama Offline` in topbar | Ollama daemon stopped or bound to `0.0.0.0` | Start Ollama; set `OLLAMA_HOST=http://127.0.0.1:11434`; verify `ollama list` |
| `Model Missing` in topbar | Required model not pulled | Run `ollama pull llama3:8b` and/or `ollama pull embeddinggemma` |
| Port `8000` already in use | Previous process still running | Run `netstat -ano | findstr :8000` then `Stop-Process -Id <PID> -Force`, or set `STAARKEN_PORT=8080` and add `http://127.0.0.1:8080` to `CORS_ORIGINS` |
| `FAILED`: "No readable text" | Scanned PDF/image without Tesseract | Install Tesseract-OCR, verify path, then click **Re-index** in Manage Library |
| `FAILED`: legacy `.doc` / `.xls` | Binary Office 97–2003 format | Resave as `.docx` or `.xlsx` and re-upload |
| Reranker says `unavailable` | No internet and HF weights not cached | Normal offline fallback: Hybrid BM25 + Dense RRF still runs. Set `RERANKER_LOCAL_ONLY=true` or `RERANKER_ENABLED=false` to silence download attempts |
| Qdrant "already accessed by another instance" | Two Staarken AI processes running simultaneously | Close duplicate terminal / `StaarkenAI.exe` instances; do not run CLI `ingest.py` while the server is actively running |
| Empty answers / `No Evidence` | Scope too narrow or doc not indexed | Switch Scope to `All Knowledge`, verify doc shows `INDEXED` in Manage Library, check chunks > 0 |
| Old `.exe` ignores `staarken.db` | Pre-v2.0 placed data under `_internal\` | Move `staarken.db*` and `qdrant_data\` up next to `StaarkenAI.exe` after upgrading to v2.0 |
