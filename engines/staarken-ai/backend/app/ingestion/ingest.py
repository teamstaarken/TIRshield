import hashlib
import re
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from qdrant_client.http import models as qmodels
from qdrant_client.http.models import PointStruct
from sqlalchemy import text

from backend.app.core.config import (
    ARCHIVE_EXTENSIONS,
    DEFAULT_WORKSPACE_ID,
    FOLDER_MAP,
    SUBFOLDERS,
    SUPPORTED_EXTENSIONS,
    settings,
)
from backend.app.database.models import DocumentRecord, ParentChunk, utc_now
from backend.app.database.session import SessionLocal, ensure_schema_migrations
from backend.app.ingestion.chunker import build_parent_child_chunks, chunk_pages
from backend.app.ingestion.embeddings import create_embedding, create_embeddings_batch
from backend.app.ingestion.file_extractors import extract_file_content, safe_unpack_archive
from backend.app.ingestion.intelligence import (
    extract_document_metadata,
    scan_and_redact_pii,
    tabular_store,
)
from backend.app.ingestion.vector_db import (
    COLLECTION_NAME,
    bump_index_version,
    ensure_collection,
    get_shared_qdrant_client,
    qdrant_lock,
)

DOCUMENTS_DIR = Path(settings.DOCUMENTS_DIR)

_ingestion_lock = threading.Lock()
_status_lock = threading.Lock()
_fts_sync_lock = threading.Lock()
_fts_last_version: int = -1

_ingestion_status: Dict[str, Any] = {
    "running": False,
    "current_file": None,
    "processed": 0,
    "total": 0,
    "last_error": None,
    "last_finished_at": None,
}


def get_ingestion_status() -> Dict[str, Any]:
    with _status_lock:
        return dict(_ingestion_status)


def _update_status(**kwargs) -> None:
    with _status_lock:
        _ingestion_status.update(kwargs)


def calculate_sha256(filepath: str | Path) -> str:
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def ensure_document_folders() -> None:
    DOCUMENTS_DIR.mkdir(parents=True, exist_ok=True)
    for folder in SUBFOLDERS:
        (DOCUMENTS_DIR / folder).mkdir(exist_ok=True)


def detect_category(file_path: Path) -> str:
    parent_name = file_path.parent.name.lower()
    if parent_name in FOLDER_MAP:
        return FOLDER_MAP[parent_name]

    lower = file_path.name.lower()
    if any(k in lower for k in ("vapt", "network", "attack", "pentest", "api", "burp", "zap")):
        return "VAPT"
    if any(k in lower for k in ("iso", "soc2", "gdpr", "hipaa", "compliance", "dpdp", "pci")):
        return "Compliance"
    if any(k in lower for k in ("aws", "azure", "gcp", "cloud", "iam", "terraform")):
        return "Cloud Security"
    if any(k in lower for k in ("vciso", "governance", "advisory", "audit")):
        return "vCISO"
    if any(k in lower for k in ("redteam", "c2", "adversary", "exploit", "payload")):
        return "Red Team"
    if any(k in lower for k in ("policy", "guideline", "sop")):
        return "Policies"
    return "Other"


def _relative_doc_path(file_path: Path) -> str:
    try:
        return file_path.resolve().relative_to(DOCUMENTS_DIR.resolve()).as_posix()
    except ValueError:
        return file_path.name


def _delete_qdrant_points_by_filter(client, qfilter: qmodels.Filter) -> None:
    with qdrant_lock:
        existing = [c.name for c in client.get_collections().collections]
        if COLLECTION_NAME not in existing:
            return
        client.delete(
            collection_name=COLLECTION_NAME,
            points_selector=qmodels.FilterSelector(filter=qfilter),
        )
    bump_index_version()


def _upsert_fts_rows(db, rows: List[Dict[str, Any]]) -> None:
    if not rows:
        return
    try:
        db.execute(
            text(
                """
                INSERT INTO chunks_fts
                (point_id, document_name, category, workspace_id, standard, clause_id,
                 version_year, lifecycle_status, page_number, section, file_hash, parent_id, text)
                VALUES
                (:point_id, :document_name, :category, :workspace_id, :standard, :clause_id,
                 :version_year, :lifecycle_status, :page_number, :section, :file_hash, :parent_id, :text)
                """
            ),
            rows,
        )
    except Exception as e:
        print(f"[!] FTS5 insert warning: {e}")


def _delete_fts_by_hash(db, file_hash: str) -> None:
    try:
        db.execute(text("DELETE FROM chunks_fts WHERE file_hash = :fh"), {"fh": file_hash})
    except Exception:
        pass


def _delete_fts_by_doc(db, document_name: str, category: Optional[str] = None) -> None:
    try:
        if category:
            db.execute(
                text("DELETE FROM chunks_fts WHERE document_name = :dn AND category = :cat"),
                {"dn": document_name, "cat": category},
            )
        else:
            db.execute(text("DELETE FROM chunks_fts WHERE document_name = :dn"), {"dn": document_name})
    except Exception:
        pass


def backfill_fts_and_metadata(force: bool = False) -> Dict[str, Any]:
    """Backfill SQLite FTS5 & document metadata from existing Qdrant points (non-destructive)."""
    from backend.app.ingestion.vector_db import get_index_version

    global _fts_last_version
    current_ver = get_index_version()
    with _fts_sync_lock:
        db = SessionLocal()
        try:
            existing_count = db.execute(text("SELECT COUNT(*) FROM chunks_fts")).scalar() or 0
            if not force and existing_count > 0 and _fts_last_version == current_ver:
                return {"synced": False, "fts_count": int(existing_count)}

            # Ensure existing SQLite document records have inferred standard/version metadata
            docs = db.query(DocumentRecord).all()
            doc_meta_map: Dict[str, Dict[str, Any]] = {}
            changed_docs = False
            for d in docs:
                meta = extract_document_metadata(d.filename, "")
                if not d.standard and meta["standard"]:
                    d.standard = meta["standard"]
                    changed_docs = True
                if not d.doc_type and meta["doc_type"]:
                    d.doc_type = meta["doc_type"]
                    changed_docs = True
                if not d.version_year and meta["version_year"]:
                    d.version_year = meta["version_year"]
                    changed_docs = True
                if not d.lifecycle_status or (d.lifecycle_status == "ACTIVE" and meta["lifecycle_status"] == "SUPERSEDED"):
                    d.lifecycle_status = meta["lifecycle_status"]
                    changed_docs = True
                if not d.workspace_id:
                    d.workspace_id = DEFAULT_WORKSPACE_ID
                    changed_docs = True
                doc_meta_map[d.file_hash or d.filename] = {
                    "standard": d.standard or "",
                    "version_year": str(d.version_year) if d.version_year else "",
                    "lifecycle_status": d.lifecycle_status or "ACTIVE",
                    "workspace_id": d.workspace_id or DEFAULT_WORKSPACE_ID,
                }
            if changed_docs:
                db.commit()

            # Rebuild FTS5 if empty or version changed
            client = get_shared_qdrant_client()
            batch_rows: List[Dict[str, Any]] = []
            with qdrant_lock:
                existing_cols = [c.name for c in client.get_collections().collections]
                if COLLECTION_NAME not in existing_cols:
                    _fts_last_version = current_ver
                    return {"synced": True, "fts_count": 0}

                db.execute(text("DELETE FROM chunks_fts"))
                offset = None
                while True:
                    points, next_offset = client.scroll(
                        collection_name=COLLECTION_NAME,
                        limit=512,
                        offset=offset,
                        with_payload=True,
                        with_vectors=False,
                    )
                    for p in points:
                        payload = p.payload or {}
                        txt = (payload.get("text") or "").strip()
                        if not txt:
                            continue
                        fname = payload.get("document_name", "Unknown")
                        fhash = payload.get("file_hash", "")
                        meta = doc_meta_map.get(fhash) or doc_meta_map.get(fname) or extract_document_metadata(fname, txt[:600])
                        clause_ids = payload.get("clause_id") or ""
                        if not clause_ids:
                            inferred = extract_document_metadata(fname, txt[:400]).get("clause_id") or ""
                            clause_ids = inferred
                        batch_rows.append({
                            "point_id": str(p.id),
                            "document_name": fname,
                            "category": payload.get("category", "Other"),
                            "workspace_id": payload.get("workspace_id") or meta.get("workspace_id") or DEFAULT_WORKSPACE_ID,
                            "standard": payload.get("standard") or meta.get("standard") or "",
                            "clause_id": clause_ids,
                            "version_year": str(payload.get("version_year") or meta.get("version_year") or ""),
                            "lifecycle_status": payload.get("lifecycle_status") or meta.get("lifecycle_status") or "ACTIVE",
                            "page_number": int(payload.get("page_number", 1) or 1),
                            "section": payload.get("section") or "",
                            "file_hash": fhash,
                            "parent_id": payload.get("parent_id") or "",
                            "text": txt,
                        })
                        if len(batch_rows) >= 500:
                            _upsert_fts_rows(db, batch_rows)
                            batch_rows.clear()
                    if next_offset is None or not points:
                        break
                    offset = next_offset
                if batch_rows:
                    _upsert_fts_rows(db, batch_rows)
                db.commit()

            final_count = db.execute(text("SELECT COUNT(*) FROM chunks_fts")).scalar() or 0
            _fts_last_version = current_ver
            return {"synced": True, "fts_count": int(final_count)}
        except Exception as e:
            db.rollback()
            print(f"[!] FTS5 backfill warning: {e}")
            return {"synced": False, "error": str(e)}
        finally:
            db.close()


def _index_single_file(
    file_path: Path,
    client,
    db,
    *,
    force: bool = False,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    redact_pii: Optional[bool] = None,
) -> bool:
    file_name = file_path.name
    rel_path = _relative_doc_path(file_path)
    file_size = file_path.stat().st_size if file_path.exists() else 0
    file_hash = calculate_sha256(file_path)
    category = detect_category(file_path)
    do_redact = settings.PII_REDACTION_DEFAULT if redact_pii is None else redact_pii

    existing_by_path = db.query(DocumentRecord).filter_by(relative_path=rel_path).first()
    existing_by_hash = db.query(DocumentRecord).filter_by(file_hash=file_hash).first()

    if not force and existing_by_hash and existing_by_hash.status in ("INDEXED", "ACTIVE"):
        updated = False
        if not existing_by_hash.relative_path and existing_by_hash.filename == file_name:
            existing_by_hash.relative_path = rel_path
            updated = True
        if not existing_by_hash.file_size and file_size:
            existing_by_hash.file_size = file_size
            updated = True
        if not existing_by_hash.standard:
            m = extract_document_metadata(file_name, "")
            existing_by_hash.standard = m["standard"]
            existing_by_hash.doc_type = m["doc_type"]
            existing_by_hash.version_year = m["version_year"]
            existing_by_hash.lifecycle_status = m["lifecycle_status"]
            updated = True
        if updated:
            db.commit()
        print(f"[i] Already indexed: {file_name} [{category}]. Skipping.")
        return False

    old_hash_to_purge: Optional[str] = None
    doc_record = existing_by_path or existing_by_hash
    if doc_record is None:
        legacy = (
            db.query(DocumentRecord)
            .filter_by(filename=file_name, category=category)
            .filter(DocumentRecord.relative_path.is_(None))
            .first()
        )
        if legacy:
            doc_record = legacy

    effective_workspace = workspace_id or (doc_record.workspace_id if doc_record else DEFAULT_WORKSPACE_ID) or DEFAULT_WORKSPACE_ID

    if doc_record is not None:
        if doc_record.file_hash and (doc_record.file_hash != file_hash or force):
            old_hash_to_purge = doc_record.file_hash
        doc_record.filename = file_name
        doc_record.relative_path = rel_path
        doc_record.category = category
        doc_record.workspace_id = effective_workspace
        doc_record.file_size = file_size
        doc_record.status = "INDEXING"
        doc_record.error_message = None
        doc_record.checkpoint_page = 0
        doc_record.updated_at = utc_now()
    else:
        doc_record = DocumentRecord(
            filename=file_name,
            relative_path=rel_path,
            file_hash=file_hash,
            category=category,
            workspace_id=effective_workspace,
            file_size=file_size,
            status="INDEXING",
            chunks_count=0,
            checkpoint_page=0,
        )
        db.add(doc_record)

    db.commit()

    try:
        print(f"\n[*] Processing: {rel_path} [{category}] (ws={effective_workspace})")
        pages = extract_file_content(str(file_path))
        if not pages:
            doc_record.status = "FAILED"
            doc_record.error_message = "No readable text could be extracted from this file."
            doc_record.chunks_count = 0
            doc_record.updated_at = utc_now()
            db.commit()
            return False

        # Optional PII / secret redaction before chunking & embedding
        pii_total = 0
        if do_redact:
            redacted_pages = []
            for p in pages:
                new_text, findings = scan_and_redact_pii(p.get("text", ""), redact=True)
                pii_total += sum(findings.values())
                np_copy = dict(p)
                np_copy["text"] = new_text
                redacted_pages.append(np_copy)
            pages = redacted_pages

        # Infer standard, doc_type, version_year, lifecycle_status
        sample_text = "\n".join(p.get("text", "")[:500] for p in pages[:2])
        meta = extract_document_metadata(file_name, sample_text)

        # Ingest spreadsheet files into isolated read-only SQLite tabular store
        if file_path.suffix.lower() in (".xlsx", ".csv", ".tsv"):
            try:
                tbls = tabular_store.ingest_spreadsheet(
                    file_path,
                    document_name=file_name,
                    relative_path=rel_path,
                    category=category,
                    workspace_id=effective_workspace,
                )
                if tbls:
                    print(f"[+] Registered {len(tbls)} tabular sheet(s) for SQL Q&A: {tbls}")
            except Exception as te:
                print(f"[!] Tabular registration skipped for {file_name}: {te}")

        # Build parent-child hierarchy (or standard chunks when disabled)
        parent_rows: List[Dict[str, Any]] = []
        if settings.PARENT_CHILD_ENABLED:
            parent_rows, chunks = build_parent_child_chunks(
                pages,
                file_hash=file_hash,
                document_name=file_name,
                category=category,
                workspace_id=effective_workspace,
                standard=meta["standard"],
                version_year=meta["version_year"],
                parent_size=settings.PARENT_CHUNK_SIZE,
                child_size=settings.CHILD_CHUNK_SIZE,
                child_overlap=settings.CHILD_OVERLAP,
            )
        else:
            chunks = chunk_pages(
                pages,
                chunk_size=settings.CHUNK_SIZE,
                overlap=settings.CHUNK_OVERLAP,
                document_name=file_name,
            )

        if not chunks:
            doc_record.status = "FAILED"
            doc_record.error_message = "Document produced zero text chunks."
            doc_record.chunks_count = 0
            doc_record.updated_at = utc_now()
            db.commit()
            return False

        # Remove superseded vectors, parent rows & FTS entries before inserting new version
        hashes_to_clear = set()
        if old_hash_to_purge:
            hashes_to_clear.add(old_hash_to_purge)
        if force:
            hashes_to_clear.add(file_hash)
        for old_h in hashes_to_clear:
            _delete_qdrant_points_by_filter(
                client,
                qmodels.Filter(
                    must=[qmodels.FieldCondition(key="file_hash", match=qmodels.MatchValue(value=old_h))]
                ),
            )
            db.query(ParentChunk).filter_by(file_hash=old_h).delete()
            _delete_fts_by_hash(db, old_h)
        db.commit()

        # Persist parent chunks first
        for pr in parent_rows:
            db.merge(ParentChunk(**pr))
        db.commit()

        # Batched embeddings with per-batch checkpointing
        now_iso = datetime.now(timezone.utc).isoformat()
        batch_sz = max(1, settings.EMBED_BATCH_SIZE)
        total_points = 0
        fts_rows: List[Dict[str, Any]] = []

        for start in range(0, len(chunks), batch_sz):
            batch_chunks = chunks[start:start + batch_sz]
            vectors = create_embeddings_batch(
                [c["text"] for c in batch_chunks], batch_size=batch_sz
            )
            ensure_collection(client, vector_size=len(vectors[0]))

            points: List[PointStruct] = []
            max_page = doc_record.checkpoint_page or 0
            for idx, (c, vector) in enumerate(zip(batch_chunks, vectors)):
                pid = str(uuid.uuid4())
                page_num = int(c.get("page_number", 1) or 1)
                max_page = max(max_page, page_num)
                payload = {
                    "document_name": file_name,
                    "relative_path": rel_path,
                    "file_hash": file_hash,
                    "category": category,
                    "workspace_id": effective_workspace,
                    "standard": meta["standard"] or "",
                    "doc_type": meta["doc_type"] or "Document",
                    "version_year": meta["version_year"],
                    "lifecycle_status": meta["lifecycle_status"],
                    "clause_id": c.get("clause_id") or "",
                    "parent_id": c.get("parent_id") or "",
                    "page_number": page_num,
                    "section": c.get("section") or "",
                    "chunk_number": c.get("chunk_number", start + idx + 1),
                    "text": c["text"],
                    "classification": "INTERNAL",
                    "tenant_id": "STAARKEN",
                    "indexed_at": now_iso,
                }
                points.append(PointStruct(id=pid, vector=vector, payload=payload))
                fts_rows.append({
                    "point_id": pid,
                    "document_name": file_name,
                    "category": category,
                    "workspace_id": effective_workspace,
                    "standard": meta["standard"] or "",
                    "clause_id": c.get("clause_id") or "",
                    "version_year": str(meta["version_year"] or ""),
                    "lifecycle_status": meta["lifecycle_status"],
                    "page_number": page_num,
                    "section": c.get("section") or "",
                    "file_hash": file_hash,
                    "parent_id": c.get("parent_id") or "",
                    "text": c["text"],
                })

            with qdrant_lock:
                client.upsert(collection_name=COLLECTION_NAME, points=points)
            bump_index_version()
            total_points += len(points)
            doc_record.checkpoint_page = max_page
            doc_record.updated_at = utc_now()
            db.commit()

        _upsert_fts_rows(db, fts_rows)

        doc_record.file_hash = file_hash
        doc_record.standard = meta["standard"]
        doc_record.doc_type = meta["doc_type"]
        doc_record.version_year = meta["version_year"]
        doc_record.lifecycle_status = meta["lifecycle_status"]
        doc_record.pii_redacted = 1 if (do_redact and pii_total > 0) else 0
        doc_record.chunks_count = total_points
        doc_record.status = "INDEXED"
        doc_record.error_message = None
        doc_record.updated_at = utc_now()
        db.commit()
        print(f"[+] Indexed {total_points} child chunks ({len(parent_rows)} parents) for {rel_path}")
        return True

    except Exception as e:
        db.rollback()
        try:
            refreshed = db.query(DocumentRecord).filter_by(id=doc_record.id).first()
            if refreshed:
                refreshed.status = "FAILED"
                refreshed.error_message = str(e)[:1000]
                refreshed.updated_at = utc_now()
                db.commit()
        except Exception:
            db.rollback()
        _update_status(last_error=f"{file_name}: {e}")
        print(f"[!] Failed to index {rel_path}: {e}")
        return False


def _discover_documents() -> List[Path]:
    files: List[Path] = []
    for item in DOCUMENTS_DIR.rglob("*"):
        if not item.is_file() or item.name.startswith("."):
            continue
        if item.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(item)
    return sorted(files, key=lambda p: p.as_posix().lower())


def _unpack_pending_archives() -> None:
    for item in list(DOCUMENTS_DIR.rglob("*")):
        if not item.is_file():
            continue
        lower_name = item.name.lower()
        if any(lower_name.endswith(ext) for ext in ARCHIVE_EXTENSIONS):
            _extracted, ok, err = safe_unpack_archive(item, item.parent)
            if ok:
                try:
                    item.unlink()
                except OSError:
                    pass
            else:
                _update_status(last_error=f"Archive {item.name}: {err}")


def ingest_all_documents(
    force: bool = False,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    redact_pii: Optional[bool] = None,
) -> Dict[str, Any]:
    ensure_schema_migrations()
    ensure_document_folders()

    with _ingestion_lock:
        _update_status(running=True, current_file="Scanning folders...", processed=0, total=0, last_error=None)
        indexed = 0
        skipped = 0
        failed = 0

        try:
            _unpack_pending_archives()
            files = _discover_documents()
            _update_status(total=len(files))

            if not files:
                return {"indexed": 0, "skipped": 0, "failed": 0, "total": 0}

            client = get_shared_qdrant_client()
            try:
                probe_dim = len(create_embedding("test"))
                ensure_collection(client, vector_size=probe_dim)
            except Exception as e:
                err_msg = f"Embedding service unavailable during ingestion: {e}"
                print(f"[!] {err_msg}")
                _update_status(last_error=err_msg)
                return {"indexed": 0, "skipped": 0, "failed": len(files), "total": len(files), "error": err_msg}

            db = SessionLocal()
            try:
                for idx, file_path in enumerate(files, start=1):
                    _update_status(current_file=file_path.name, processed=idx - 1)
                    try:
                        did_index = _index_single_file(
                            file_path,
                            client,
                            db,
                            force=force,
                            workspace_id=workspace_id,
                            redact_pii=redact_pii,
                        )
                        if did_index:
                            indexed += 1
                        else:
                            rec = db.query(DocumentRecord).filter_by(relative_path=_relative_doc_path(file_path)).first()
                            if rec and rec.status == "FAILED":
                                failed += 1
                            else:
                                skipped += 1
                    except Exception as e:
                        failed += 1
                        _update_status(last_error=f"{file_path.name}: {e}")
                    _update_status(processed=idx)
            finally:
                db.close()

            return {"indexed": indexed, "skipped": skipped, "failed": failed, "total": len(files)}
        finally:
            _update_status(
                running=False,
                current_file=None,
                last_finished_at=datetime.now(timezone.utc).isoformat(),
            )


def reindex_document(
    file_path: Path,
    workspace_id: str = DEFAULT_WORKSPACE_ID,
    redact_pii: Optional[bool] = None,
) -> bool:
    ensure_schema_migrations()
    with _ingestion_lock:
        _update_status(running=True, current_file=file_path.name, processed=0, total=1, last_error=None)
        db = SessionLocal()
        try:
            client = get_shared_qdrant_client()
            probe_dim = len(create_embedding("test"))
            ensure_collection(client, vector_size=probe_dim)
            ok = _index_single_file(
                file_path,
                client,
                db,
                force=True,
                workspace_id=workspace_id,
                redact_pii=redact_pii,
            )
            _update_status(processed=1)
            return ok
        finally:
            db.close()
            _update_status(
                running=False,
                current_file=None,
                last_finished_at=datetime.now(timezone.utc).isoformat(),
            )


def purge_document_from_index(
    filename: str,
    category: Optional[str] = None,
    file_hash: Optional[str] = None,
    relative_path: Optional[str] = None,
) -> int:
    client = get_shared_qdrant_client()
    db = SessionLocal()
    try:
        record = None
        if file_hash:
            record = db.query(DocumentRecord).filter_by(file_hash=file_hash).first()
        elif relative_path:
            record = db.query(DocumentRecord).filter_by(relative_path=relative_path).first()
        if record is None:
            q = db.query(DocumentRecord).filter_by(filename=filename)
            if category:
                q = q.filter_by(category=category)
            record = q.first()

        effective_hash = file_hash or (record.file_hash if record else None)
        effective_category = category or (record.category if record else None)
        effective_ws = record.workspace_id if record else None

        if effective_hash:
            qfilter = qmodels.Filter(
                must=[qmodels.FieldCondition(key="file_hash", match=qmodels.MatchValue(value=effective_hash))]
            )
            db.query(ParentChunk).filter_by(file_hash=effective_hash).delete()
            _delete_fts_by_hash(db, effective_hash)
        else:
            must = [qmodels.FieldCondition(key="document_name", match=qmodels.MatchValue(value=filename))]
            if effective_category:
                must.append(qmodels.FieldCondition(key="category", match=qmodels.MatchValue(value=effective_category)))
            qfilter = qmodels.Filter(must=must)
            _delete_fts_by_doc(db, filename, effective_category)

        _delete_qdrant_points_by_filter(client, qfilter)
        tabular_store.remove_document(filename, effective_ws)

        if record is not None:
            db.delete(record)
            db.commit()
            deleted_count = 1
        else:
            q = db.query(DocumentRecord).filter_by(filename=filename)
            if effective_category:
                q = q.filter_by(category=effective_category)
            deleted_count = q.delete()
            db.commit()

        return deleted_count
    finally:
        db.close()


def update_lifecycle_in_index(doc_id: int, new_status: str) -> Dict[str, Any]:
    """Toggle document ACTIVE/SUPERSEDED status across SQLite, FTS5, and Qdrant payload."""
    status_norm = new_status.upper()
    if status_norm not in ("ACTIVE", "SUPERSEDED"):
        raise ValueError("lifecycle_status must be ACTIVE or SUPERSEDED")

    db = SessionLocal()
    try:
        record = db.query(DocumentRecord).filter_by(id=doc_id).first()
        if not record:
            raise FileNotFoundError("Document not found")
        record.lifecycle_status = status_norm
        record.updated_at = utc_now()
        if record.file_hash:
            db.execute(
                text("UPDATE chunks_fts SET lifecycle_status = :st WHERE file_hash = :fh"),
                {"st": status_norm, "fh": record.file_hash},
            )
            client = get_shared_qdrant_client()
            with qdrant_lock:
                existing = [c.name for c in client.get_collections().collections]
                if COLLECTION_NAME in existing:
                    client.set_payload(
                        collection_name=COLLECTION_NAME,
                        payload={"lifecycle_status": status_norm},
                        points=qmodels.Filter(
                            must=[
                                qmodels.FieldCondition(
                                    key="file_hash",
                                    match=qmodels.MatchValue(value=record.file_hash),
                                )
                            ]
                        ),
                    )
            bump_index_version()
        db.commit()
        return {"id": record.id, "filename": record.filename, "lifecycle_status": status_norm}
    finally:
        db.close()


# =====================================================================
# Lightweight Windows-Safe Folder Auto-Watcher (Zero Extra Dependencies)
# =====================================================================
class DocumentWatcher:
    def __init__(self, interval_seconds: int = 15):
        self.interval_seconds = max(5, interval_seconds)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._enabled = False
        self._last_snapshot: Dict[str, Tuple[int, int]] = {}
        self._last_scan_at: Optional[str] = None
        self._detected_changes = 0

    def _snapshot(self) -> Dict[str, Tuple[int, int]]:
        snap: Dict[str, Tuple[int, int]] = {}
        if not DOCUMENTS_DIR.exists():
            return snap
        for p in DOCUMENTS_DIR.rglob("*"):
            if not p.is_file() or p.name.startswith("."):
                continue
            if p.suffix.lower() in SUPPORTED_EXTENSIONS or any(p.name.lower().endswith(e) for e in ARCHIVE_EXTENSIONS):
                try:
                    st = p.stat()
                    snap[p.as_posix()] = (int(st.st_size), int(st.st_mtime_ns))
                except OSError:
                    continue
        return snap

    def _loop(self) -> None:
        self._last_snapshot = self._snapshot()
        while not self._stop_event.wait(self.interval_seconds):
            self._last_scan_at = datetime.now(timezone.utc).isoformat()
            curr = self._snapshot()
            added_or_mod = [k for k, v in curr.items() if self._last_snapshot.get(k) != v]
            removed = [k for k in self._last_snapshot.keys() if k not in curr]
            if added_or_mod:
                self._detected_changes += len(added_or_mod)
                if not get_ingestion_status().get("running"):
                    ingest_all_documents()
            elif removed:
                self._detected_changes += len(removed)
            self._last_snapshot = curr

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._enabled = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="staarken-doc-watcher")
        self._thread.start()

    def stop(self) -> None:
        self._enabled = False
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def status(self) -> Dict[str, Any]:
        return {
            "enabled": self._enabled,
            "running": bool(self._thread and self._thread.is_alive()),
            "interval_seconds": self.interval_seconds,
            "last_scan_at": self._last_scan_at,
            "detected_changes": self._detected_changes,
            "tracked_files": len(self._last_snapshot),
        }


doc_watcher = DocumentWatcher(interval_seconds=settings.WATCH_INTERVAL_SECONDS)


if __name__ == "__main__":
    print(f"[*] Ingestion summary: {ingest_all_documents()}")
