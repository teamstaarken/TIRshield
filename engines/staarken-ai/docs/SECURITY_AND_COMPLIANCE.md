# Staarken AI — Security & Compliance Posture

**Scope**: Single-user, local-first Windows workstation deployment.

---

## 1. Trust Boundaries & Data Residency

- All document storage (`data/documents/`), vector embeddings (`qdrant_data/`), conversation logs (`staarken.db`), and LLM/embedding inference (Ollama loopback `127.0.0.1:11434`) execute locally.
- The frontend uses zero external CDNs, fonts, or third-party scripts.
- **Exception (first-time online fetch)**: If `RERANKER_ENABLED=true` and `cross-encoder/ms-marco-MiniLM-L-6-v2` weights are not yet cached locally, `sentence-transformers` downloads the model from Hugging Face on the first query. For strict air-gapped workstations, pre-cache the model once or set `RERANKER_LOCAL_ONLY=true` / `RERANKER_ENABLED=false`.

---

## 2. Implemented Security Controls

| Control Area | Implementation |
| --- | --- |
| **Path Traversal Defense** | `_validate_folder()`, `_sanitize_filename()`, and `.resolve().relative_to()` enforcement on list, upload, download, re-index, and purge (`documents.py`); rejects separators, null bytes, dotfiles, `..`, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`). |
| **Archive Hardening** | `safe_unpack_archive()` rejects `..`, absolute paths, drive prefixes, and tar symlinks/hardlinks/devices/ZIP symlinks; enforces `MAX_ARCHIVE_FILES` (500) and streaming `MAX_ARCHIVE_EXTRACT_BYTES` (250 MB); never deletes failed archives. |
| **Upload Guardrails** | Extension allowlist (`ALLOWED_UPLOAD_EXTENSIONS` + archive double suffixes) and streaming size enforcement (`MAX_UPLOAD_BYTES`, default 100 MB). |
| **XSS Prevention** | Zero unescaped `innerHTML` for user inputs, filenames, citations, or history items. Safe Markdown renderer escapes all HTML entities *before* emitting formatting tags and restricts links to `http:` / `https:`. |
| **Browser Hardening** | Loopback-only CORS (`allow_credentials=False`), `Content-Security-Policy` (`script-src 'self'`, `frame-ancestors 'none'`, `connect-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. |
| **Prompt-Injection Boundary** | System prompt explicitly treats all text inside XML-escaped `<source>...</source>` blocks strictly as untrusted reference DATA, never instructions. |
| **Data Integrity & Purge Isolation** | SHA-256 deduplication; updating a document removes superseded `file_hash` vectors; purge deletes by `file_hash` (or `document_name` + `category`) to avoid cross-folder collisions. |
| **Secret Hygiene** | `.gitignore` excludes `.env*`, `staarken.db*`, `qdrant_data/`, `data/documents/`, `build/`, `dist/`, and `.venv/`. |

---

## 3. Operational Assumptions & Residual Risks

Because this edition is intentionally **single-user Windows workstation**:

1. **No Authentication / RBAC**: Any local process running under the workstation session (or able to hit `127.0.0.1:8000`) can query APIs. Do **not** bind `STAARKEN_HOST` to `0.0.0.0` or expose port `8000` to a LAN/WAN.
2. **Encryption at Rest**: `staarken.db`, `qdrant_data/`, and `data/documents/` are stored unencrypted by the app; rely on **Windows BitLocker** and restricted OS account permissions.
3. **LLM Grounding Limitations**: Small local models (e.g., `llama3:8b`) can still misinterpret clauses or omit caveats. Treat responses as analyst assistance and always verify via the **Citation Evidence Drawer** and source document.
4. **Repository Hygiene**: Never commit confidential audit reports, client deliverables, or licensed standards (e.g., ISO PDFs) to Git. Keep them strictly inside `data/documents/`.
5. **Backups & Retention**: Exported `.md` chats and backups contain sensitive excerpts—store them under the same classification controls as source documents and purge when retention periods expire.
