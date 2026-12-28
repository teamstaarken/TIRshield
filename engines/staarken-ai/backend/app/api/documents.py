import mimetypes
import re
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from backend.app.core.config import (
    ALLOWED_UPLOAD_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    DEFAULT_WORKSPACE_ID,
    FOLDER_MAP,
    UI_FOLDERS,
    settings,
)
from backend.app.database.models import DocumentRecord, utc_now
from backend.app.database.session import get_db
from backend.app.ingestion.ingest import (
    get_ingestion_status,
    ingest_all_documents,
    purge_document_from_index,
    reindex_document,
)

router = APIRouter(prefix="/api/documents", tags=["Documents"])

DOCUMENTS_BASE_DIR = Path(settings.DOCUMENTS_DIR).resolve()
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_SAFE_INLINE_EXTS = {".pdf", ".png", ".jpg", ".jpeg", ".tiff", ".bmp", ".txt", ".md", ".log"}
_STREAM_CHUNK = 64 * 1024


def _validate_folder(folder_name: str) -> tuple[str, Path]:
    folder_key = (folder_name or "").strip().lower()
    if folder_key not in FOLDER_MAP:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid folder. Supported: {sorted(set(FOLDER_MAP.keys()))}",
        )
    folder_path = (DOCUMENTS_BASE_DIR / folder_key).resolve()
    try:
        folder_path.relative_to(DOCUMENTS_BASE_DIR)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid folder path.")
    return folder_key, folder_path


def _sanitize_filename(raw_name: Optional[str]) -> str:
    if not raw_name or "\x00" in raw_name:
        raise HTTPException(status_code=400, detail="Invalid filename.")
    if "/" in raw_name or "\\" in raw_name:
        raise HTTPException(status_code=400, detail="Filename must not contain path separators.")
    name = raw_name.strip()
    if not name or name in (".", "..") or name.startswith("."):
        raise HTTPException(status_code=400, detail="Invalid filename.")
    if re.search(r'[<>:"|?*\x00-\x1f]', name):
        raise HTTPException(status_code=400, detail="Filename contains disallowed characters.")
    if Path(name).stem.upper() in _WINDOWS_RESERVED:
        raise HTTPException(status_code=400, detail="Filename uses a reserved system name.")
    return name


def _resolve_contained_file(folder_path: Path, filename: str) -> Path:
    target = (folder_path / filename).resolve()
    try:
        target.relative_to(folder_path)
        target.relative_to(DOCUMENTS_BASE_DIR)
    except ValueError:
        raise HTTPException(status_code=400, detail="Resolved path escapes documents directory.")
    return target


def _is_allowed_extension(filename: str) -> bool:
    lower = filename.lower()
    if any(lower.endswith(ext) for ext in ARCHIVE_EXTENSIONS):
        return True
    return Path(lower).suffix in ALLOWED_UPLOAD_EXTENSIONS


def _display_status(raw_status: Optional[str]) -> str:
    st = (raw_status or "INDEXED").upper()
    return "INDEXED" if st == "ACTIVE" else st


def _folder_from_record(record: DocumentRecord) -> str:
    if record.relative_path and "/" in record.relative_path:
        return record.relative_path.split("/", 1)[0].lower()
    for key, cat in FOLDER_MAP.items():
        if cat == record.category and key not in ("cloud", "sops"):
            return key
    return "other"


@router.get("/folders")
def list_folders():
    return UI_FOLDERS


@router.get("/status")
def get_documents_status(db: Session = Depends(get_db)):
    docs = db.query(DocumentRecord.status).all()
    counts = {"INDEXED": 0, "INDEXING": 0, "QUEUED": 0, "FAILED": 0}
    for (st,) in docs:
        norm = _display_status(st)
        counts[norm] = counts.get(norm, 0) + 1
    return {
        "total_documents": len(docs),
        "counts": counts,
        "ingestion": get_ingestion_status(),
    }


@router.get("/by-folder/{folder_name}")
def get_documents_by_folder(folder_name: str):
    _folder_key, folder_path = _validate_folder(folder_name)
    if not folder_path.exists():
        return []
    return sorted(f.name for f in folder_path.iterdir() if f.is_file() and not f.name.startswith("."))


@router.get("/list")
def list_documents(
    category: Optional[str] = Query(default=None),
    workspace_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(DocumentRecord)
    if category and category.upper() != "ALL":
        q = q.filter(DocumentRecord.category == category)
    if workspace_id and workspace_id.upper() != "ALL":
        q = q.filter(
            (DocumentRecord.workspace_id == workspace_id)
            | (DocumentRecord.workspace_id == DEFAULT_WORKSPACE_ID)
            | (DocumentRecord.workspace_id.is_(None))
        )
    docs = q.order_by(DocumentRecord.created_at.desc(), DocumentRecord.id.desc()).all()

    results = []
    for d in docs:
        created = d.created_at.strftime("%Y-%m-%d %H:%M") if d.created_at else ""
        updated = d.updated_at.strftime("%Y-%m-%d %H:%M") if d.updated_at else created
        results.append({
            "id": d.id,
            "filename": d.filename,
            "relative_path": d.relative_path or "",
            "folder": _folder_from_record(d),
            "category": d.category,
            "workspace_id": d.workspace_id or DEFAULT_WORKSPACE_ID,
            "standard": d.standard or "",
            "doc_type": d.doc_type or "Document",
            "version_year": d.version_year,
            "lifecycle_status": d.lifecycle_status or "ACTIVE",
            "pii_redacted": bool(d.pii_redacted),
            "chunks_count": d.chunks_count or 0,
            "file_size": d.file_size or 0,
            "status": _display_status(d.status),
            "error_message": d.error_message,
            "created_at": created,
            "updated_at": updated,
        })
    return results


@router.get("/download")
def download_document(
    folder: Optional[str] = Query(default=None),
    filename: Optional[str] = Query(default=None),
    relative_path: Optional[str] = Query(default=None),
):
    target: Optional[Path] = None
    if relative_path:
        cleaned = relative_path.replace("\\", "/").lstrip("/")
        if "\x00" in cleaned or ".." in Path(cleaned).parts:
            raise HTTPException(status_code=400, detail="Invalid document path.")
        candidate = (DOCUMENTS_BASE_DIR / cleaned).resolve()
        try:
            candidate.relative_to(DOCUMENTS_BASE_DIR)
        except ValueError:
            raise HTTPException(status_code=400, detail="Path escapes documents directory.")
        target = candidate
    elif folder and filename:
        _fkey, fpath = _validate_folder(folder)
        safe_name = _sanitize_filename(filename)
        target = _resolve_contained_file(fpath, safe_name)
    elif filename:
        safe_name = _sanitize_filename(filename)
        for match in DOCUMENTS_BASE_DIR.rglob("*"):
            if match.is_file() and match.name == safe_name:
                target = match.resolve()
                try:
                    target.relative_to(DOCUMENTS_BASE_DIR)
                except ValueError:
                    target = None
                break
    else:
        raise HTTPException(status_code=400, detail="Provide either relative_path or folder and filename.")

    if target is None or not target.is_file():
        raise HTTPException(status_code=404, detail="Document file not found on disk.")

    ext = target.suffix.lower()
    media_type, _ = mimetypes.guess_type(str(target))
    disposition = "inline" if ext in _SAFE_INLINE_EXTS else "attachment"
    return FileResponse(
        path=str(target),
        media_type=media_type or "application/octet-stream",
        filename=target.name,
        content_disposition_type=disposition,
    )


@router.delete("/purge")
def delete_document(
    folder: str = Query(...),
    filename: str = Query(...),
    db: Session = Depends(get_db),
):
    folder_key, folder_path = _validate_folder(folder)
    safe_name = _sanitize_filename(filename)
    target_file = _resolve_contained_file(folder_path, safe_name)
    rel_path = f"{folder_key}/{safe_name}"
    category = FOLDER_MAP[folder_key]

    record = db.query(DocumentRecord).filter_by(relative_path=rel_path).first()
    if record is None:
        record = db.query(DocumentRecord).filter_by(filename=safe_name, category=category).first()
    file_hash = record.file_hash if record else None

    if target_file.exists():
        try:
            target_file.unlink()
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Could not delete physical file: {e}")

    try:
        purge_document_from_index(
            filename=safe_name,
            category=category,
            file_hash=file_hash,
            relative_path=rel_path,
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"File removed, but index purge failed: {e}")

    return {
        "status": "success",
        "message": f"Purged '{safe_name}' from '{folder_key}', vector index, FTS5, and metadata catalog.",
    }


@router.post("/{doc_id}/reindex")
def reindex_single_document(
    doc_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    record = db.query(DocumentRecord).filter_by(id=doc_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Document record not found.")

    target: Optional[Path] = None
    if record.relative_path:
        cleaned = record.relative_path.replace("\\", "/").lstrip("/")
        if ".." not in Path(cleaned).parts:
            cand = (DOCUMENTS_BASE_DIR / cleaned).resolve()
            try:
                cand.relative_to(DOCUMENTS_BASE_DIR)
                if cand.is_file():
                    target = cand
            except ValueError:
                pass
    if target is None:
        cand = (DOCUMENTS_BASE_DIR / _folder_from_record(record) / record.filename).resolve()
        try:
            cand.relative_to(DOCUMENTS_BASE_DIR)
            if cand.is_file():
                target = cand
        except ValueError:
            pass
    if target is None:
        raise HTTPException(status_code=404, detail="Source file not found on disk for re-indexing.")

    record.status = "QUEUED"
    record.error_message = None
    record.updated_at = utc_now()
    db.commit()

    background_tasks.add_task(
        reindex_document,
        target,
        record.workspace_id or DEFAULT_WORKSPACE_ID,
        bool(record.pii_redacted),
    )
    return {"status": "queued", "id": record.id, "filename": record.filename}


async def _save_upload_file(file: UploadFile, destination_file: Path) -> int:
    total = 0
    try:
        with destination_file.open("wb") as out:
            while True:
                chunk = await file.read(_STREAM_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > settings.MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds max allowed size of {settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
                    )
                out.write(chunk)
    except HTTPException:
        destination_file.unlink(missing_ok=True)
        raise
    except Exception as e:
        destination_file.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=f"Failed to save file: {e}")
    return total


@router.post("/upload")
async def upload_document(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    target_folder: str = Form("other"),
    workspace_id: str = Form(DEFAULT_WORKSPACE_ID),
    redact_pii: bool = Form(False),
    trigger_index: bool = Form(True),
):
    folder_key, destination_dir = _validate_folder(target_folder)
    safe_name = _sanitize_filename(file.filename)
    if not _is_allowed_extension(safe_name):
        raise HTTPException(status_code=400, detail=f"Unsupported file type for '{safe_name}'.")

    destination_dir.mkdir(parents=True, exist_ok=True)
    destination_file = _resolve_contained_file(destination_dir, safe_name)
    bytes_written = await _save_upload_file(file, destination_file)

    if trigger_index:
        background_tasks.add_task(ingest_all_documents, False, workspace_id, redact_pii)

    return {
        "status": "success",
        "filename": safe_name,
        "folder": folder_key,
        "category": FOLDER_MAP[folder_key],
        "workspace_id": workspace_id,
        "redact_pii": redact_pii,
        "size": bytes_written,
        "message": "File saved successfully. Background indexing started." if trigger_index else "File saved.",
    }


@router.post("/upload-batch")
async def upload_documents_batch(
    background_tasks: BackgroundTasks,
    files: List[UploadFile] = File(...),
    target_folder: str = Form("other"),
    workspace_id: str = Form(DEFAULT_WORKSPACE_ID),
    redact_pii: bool = Form(False),
):
    folder_key, destination_dir = _validate_folder(target_folder)
    destination_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    errors = []

    for f in files:
        try:
            safe_name = _sanitize_filename(f.filename)
            if not _is_allowed_extension(safe_name):
                raise HTTPException(status_code=400, detail=f"Unsupported file type: {safe_name}")
            dest = _resolve_contained_file(destination_dir, safe_name)
            size = await _save_upload_file(f, dest)
            saved.append({"filename": safe_name, "size": size})
        except HTTPException as he:
            errors.append({"filename": f.filename or "unknown", "error": he.detail})

    if saved:
        background_tasks.add_task(ingest_all_documents, False, workspace_id, redact_pii)

    return {
        "status": "success" if saved else "error",
        "folder": folder_key,
        "category": FOLDER_MAP[folder_key],
        "workspace_id": workspace_id,
        "saved": saved,
        "errors": errors,
        "message": f"Saved {len(saved)} file(s). Background indexing started." if saved else "No files were uploaded.",
    }
