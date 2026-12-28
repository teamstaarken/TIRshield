import io
import json
import os
import re
import shutil
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import docx
import openpyxl
import pandas as pd
import pymupdf
import pytesseract
import yaml
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table
from docx.text.paragraph import Paragraph
from PIL import Image

from backend.app.core.config import settings
from backend.app.ingestion.intelligence import clean_document_pages, score_page_quality

try:
    import pymupdf4llm
    HAS_PYMUPDF4LLM = True
except Exception:
    HAS_PYMUPDF4LLM = False

# Single consolidated multi-platform Tesseract OCR discovery
if not shutil.which("tesseract"):
    for candidate in (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
        "/opt/homebrew/bin/tesseract",
        "/usr/local/bin/tesseract",
    ):
        if os.path.exists(candidate):
            pytesseract.pytesseract.tesseract_cmd = candidate
            break

_COMMENT_TAG_RE = re.compile(r"<!--\s*(?:Start|End) of picture text\s*-->", re.IGNORECASE)
_STREAM_CHUNK = 64 * 1024
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def is_tesseract_available() -> bool:
    try:
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False


def _safe_member_target(raw_name: str, target_dir: Path) -> Optional[Path]:
    """Sanitize archive member name and enforce strict containment within target_dir."""
    if not raw_name or "\x00" in raw_name:
        return None
    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("__MACOSX") or "/__MACOSX/" in normalized:
        return None
    parts = [p for p in normalized.split("/") if p]
    if ".." in parts or normalized.startswith("/") or re.match(r"^[a-zA-Z]:", normalized):
        return None

    name = Path(normalized).name.strip()
    if not name or name in (".", "..") or name.startswith("."):
        return None
    if Path(name).stem.upper() in _WINDOWS_RESERVED:
        return None

    base = target_dir.resolve()
    dest = (base / name).resolve()
    try:
        dest.relative_to(base)
    except ValueError:
        return None
    return dest


def _copy_limited(source, dest_path: Path, remaining_bytes: int) -> int:
    written = 0
    try:
        with open(dest_path, "wb") as dest:
            while True:
                chunk = source.read(_STREAM_CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if written > remaining_bytes:
                    raise ValueError("Archive exceeds maximum allowed extracted size limit.")
                dest.write(chunk)
    except Exception:
        if dest_path.exists():
            try:
                dest_path.unlink()
            except OSError:
                pass
        raise
    return written


def safe_unpack_archive(archive_path: Path, target_dir: Path) -> Tuple[List[Path], bool, Optional[str]]:
    """Safely extract archives with traversal, symlink, and zip-bomb defenses."""
    extracted_files: List[Path] = []
    suffix = archive_path.suffix.lower()
    double_suffix = "".join(archive_path.suffixes[-2:]).lower()
    max_bytes = settings.MAX_ARCHIVE_EXTRACT_BYTES
    max_files = settings.MAX_ARCHIVE_FILES
    total_written = 0

    try:
        if suffix == ".zip":
            with zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.infolist():
                    if member.is_dir():
                        continue
                    unix_mode = member.external_attr >> 16
                    if (unix_mode & 0o170000) == 0o120000:
                        continue
                    if len(extracted_files) >= max_files:
                        raise ValueError(f"Archive exceeds maximum file limit ({max_files}).")
                    dest = _safe_member_target(member.filename, target_dir)
                    if not dest:
                        continue
                    if member.file_size > (max_bytes - total_written):
                        raise ValueError("Archive exceeds maximum allowed extracted size limit.")
                    with zf.open(member) as source:
                        total_written += _copy_limited(source, dest, max_bytes - total_written)
                    extracted_files.append(dest)
            print(f"[✓] Extracted {len(extracted_files)} file(s) from ZIP: {archive_path.name}")
            return extracted_files, True, None

        if double_suffix in (".tar.gz", ".tar.bz2") or suffix in (".tar", ".tgz"):
            with tarfile.open(archive_path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    if len(extracted_files) >= max_files:
                        raise ValueError(f"Archive exceeds maximum file limit ({max_files}).")
                    dest = _safe_member_target(member.name, target_dir)
                    if not dest:
                        continue
                    if member.size > (max_bytes - total_written):
                        raise ValueError("Archive exceeds maximum allowed extracted size limit.")
                    source = tf.extractfile(member)
                    if source is None:
                        continue
                    with source:
                        total_written += _copy_limited(source, dest, max_bytes - total_written)
                    extracted_files.append(dest)
            print(f"[✓] Extracted {len(extracted_files)} file(s) from TAR: {archive_path.name}")
            return extracted_files, True, None

        if suffix == ".7z":
            import py7zr
            with py7zr.SevenZipFile(archive_path, mode="r") as sz:
                entries = [e for e in sz.list() if not e.is_directory]
                if len(entries) > max_files:
                    raise ValueError(f"Archive exceeds maximum file limit ({max_files}).")
                declared_total = sum(int(getattr(e, "uncompressed", 0) or 0) for e in entries)
                if declared_total > max_bytes:
                    raise ValueError("Archive exceeds maximum allowed extracted size limit.")
                for entry in entries:
                    dest = _safe_member_target(entry.filename, target_dir)
                    if not dest:
                        continue
                    tmp_dir = target_dir / f".extract_{archive_path.stem}"
                    tmp_dir.mkdir(parents=True, exist_ok=True)
                    try:
                        sz.extract(path=tmp_dir, targets=[entry.filename])
                        extracted_path = tmp_dir / entry.filename
                        if extracted_path.is_file():
                            size = extracted_path.stat().st_size
                            if total_written + size > max_bytes:
                                raise ValueError("Archive exceeds maximum allowed extracted size limit.")
                            shutil.move(str(extracted_path), str(dest))
                            total_written += size
                            extracted_files.append(dest)
                    finally:
                        shutil.rmtree(tmp_dir, ignore_errors=True)
            print(f"[✓] Extracted {len(extracted_files)} file(s) from 7Z: {archive_path.name}")
            return extracted_files, True, None

        if suffix == ".rar":
            try:
                import rarfile
            except ImportError:
                return [], False, "RAR support requires optional 'rarfile' package and unrar binary."
            with rarfile.RarFile(archive_path) as rf:
                for member in rf.infolist():
                    if member.is_dir():
                        continue
                    if len(extracted_files) >= max_files:
                        raise ValueError(f"Archive exceeds maximum file limit ({max_files}).")
                    dest = _safe_member_target(member.filename, target_dir)
                    if not dest:
                        continue
                    with rf.open(member) as source:
                        total_written += _copy_limited(source, dest, max_bytes - total_written)
                    extracted_files.append(dest)
            print(f"[✓] Extracted {len(extracted_files)} file(s) from RAR: {archive_path.name}")
            return extracted_files, True, None

        return [], False, f"Unsupported archive format: {suffix}"
    except Exception as e:
        print(f"[!] Archive extraction failed for {archive_path.name}: {e}")
        return extracted_files, False, str(e)


def unpack_archive(archive_path: Path, target_dir: Path) -> List[Path]:
    files, _ok, _err = safe_unpack_archive(archive_path, target_dir)
    return files


def _ocr_pdf_page(page, page_num: int) -> str:
    if not is_tesseract_available():
        return ""
    try:
        pix = page.get_pixmap(dpi=300)
        img = Image.open(io.BytesIO(pix.tobytes("png")))
        return pytesseract.image_to_string(img, lang="eng").strip()
    except Exception as e:
        print(f"     [!] OCR failed on Page {page_num}: {e}")
        return ""


def _clean_markdown_text(text: str) -> str:
    cleaned = _COMMENT_TAG_RE.sub("", text or "")
    cleaned = cleaned.replace("<br>", "\n")
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def extract_pdf(file_path: str) -> List[Dict]:
    """Extract PDF page-by-page using Markdown, quality scoring, noise cleanup, and OCR escalation."""
    md_pages: Dict[int, str] = {}

    if HAS_PYMUPDF4LLM:
        try:
            chunks = pymupdf4llm.to_markdown(file_path, page_chunks=True)
            for item in chunks:
                meta = item.get("metadata") or {}
                page_num = int(meta.get("page", 0))
                if page_num <= 0:
                    continue
                md_text = _clean_markdown_text(item.get("text", ""))
                if md_text:
                    md_pages[page_num] = md_text
        except Exception as e:
            print(f"     [i] pymupdf4llm fallback to native extraction for {Path(file_path).name}: {e}")

    doc = pymupdf.open(file_path)
    pages: List[Dict] = []
    try:
        for page_idx, page in enumerate(doc):
            page_num = page_idx + 1
            text = md_pages.get(page_num, "")
            non_ws_len = len(re.sub(r"\s+", "", text))
            quality = score_page_quality(text) if non_ws_len >= 30 else 0.0

            if non_ws_len < 30 or quality < 0.45:
                native = page.get_text().strip()
                native_len = len(re.sub(r"\s+", "", native))
                native_q = score_page_quality(native) if native_len >= 30 else 0.0
                if native_q > quality:
                    text = native
                    quality = native_q

                if len(re.sub(r"\s+", "", text)) < 30 or quality < 0.40:
                    if is_tesseract_available():
                        print(f"     [OCR] Low-quality/scanned Page {page_num} (q={quality:.2f}). Escalating to OCR...")
                        ocr_text = _ocr_pdf_page(page, page_num)
                        if ocr_text and score_page_quality(ocr_text) >= quality:
                            text = ocr_text

            if text.strip():
                pages.append({"page": page_num, "text": text.strip()})
    finally:
        doc.close()

    return clean_document_pages(pages)


def extract_docx(file_path: str) -> List[Dict]:
    """Extract DOCX paragraphs, headings, and tables in true document reading order."""
    doc = docx.Document(file_path)
    blocks: List[Dict[str, str]] = []

    for child in doc.element.body.iterchildren():
        if isinstance(child, CT_P):
            para = Paragraph(child, doc)
            text = para.text.strip()
            if not text:
                continue
            style_name = (para.style.name if para.style else "") or ""
            lower_style = style_name.lower()
            if lower_style.startswith("heading"):
                level_match = re.search(r"(\d+)", style_name)
                level = min(4, int(level_match.group(1))) if level_match else 2
                blocks.append({"kind": "heading", "text": f"{'#' * level} {text}", "heading": text})
            elif lower_style == "title":
                blocks.append({"kind": "heading", "text": f"# {text}", "heading": text})
            else:
                blocks.append({"kind": "text", "text": text})
        elif isinstance(child, CT_Tbl):
            table = Table(child, doc)
            rows_md = []
            for r_idx, row in enumerate(table.rows):
                cells = [c.text.replace("\n", " ").strip() for c in row.cells]
                if any(cells):
                    rows_md.append("| " + " | ".join(cells) + " |")
                    if r_idx == 0:
                        rows_md.append("| " + " | ".join("---" for _ in cells) + " |")
            if rows_md:
                blocks.append({"kind": "table", "text": "\n".join(rows_md)})

    pages: List[Dict] = []
    buf: List[str] = []
    page_num = 1
    current_section: Optional[str] = None
    char_count = 0

    for blk in blocks:
        if blk["kind"] == "heading" and buf:
            pages.append({"page": page_num, "section": current_section, "text": "\n\n".join(buf)})
            page_num += 1
            buf = []
            char_count = 0
        if blk["kind"] == "heading":
            current_section = blk["heading"][:120]

        buf.append(blk["text"])
        char_count += len(blk["text"])

        if char_count >= 2500:
            pages.append({"page": page_num, "section": current_section, "text": "\n\n".join(buf)})
            page_num += 1
            buf = []
            char_count = 0

    if buf:
        pages.append({"page": page_num, "section": current_section, "text": "\n\n".join(buf)})

    return clean_document_pages(pages)


def extract_xlsx(file_path: str) -> List[Dict]:
    wb = openpyxl.load_workbook(file_path, data_only=True, read_only=True)
    pages: List[Dict] = []
    try:
        for sheet_idx, sheetname in enumerate(wb.sheetnames, start=1):
            sheet = wb[sheetname]
            rows_text: List[str] = []
            header_line = ""
            for row in sheet.iter_rows(values_only=True):
                cleaned = [str(cell).strip() for cell in row if cell is not None and str(cell).strip()]
                if not cleaned:
                    continue
                line = " | ".join(cleaned)
                if not header_line:
                    header_line = f"Columns ({sheetname}): {line}"
                rows_text.append(line)
            if rows_text:
                pages.append({
                    "page": sheet_idx,
                    "section": f"Sheet: {sheetname}",
                    "header": header_line,
                    "text": f"## Sheet: {sheetname}\n" + "\n".join(rows_text),
                })
    finally:
        wb.close()
    return pages


def extract_csv(file_path: str) -> List[Dict]:
    ext = os.path.splitext(file_path)[1].lower()
    sep = "\t" if ext == ".tsv" else ","
    try:
        df = pd.read_csv(
            file_path,
            sep=sep,
            encoding="utf-8",
            encoding_errors="replace",
        ).dropna(how="all")
        if df.empty:
            return []

        header_line = "Columns: " + " | ".join(str(c).strip() for c in df.columns)
        rows_text: List[str] = []
        for row_idx, row in df.iterrows():
            row_items = [
                f"{col}: {str(val).strip()}"
                for col, val in row.items()
                if pd.notna(val) and str(val).strip()
            ]
            if row_items:
                rows_text.append(f"[Row {row_idx + 1}] " + " | ".join(row_items))
        if rows_text:
            return [{
                "page": 1,
                "section": Path(file_path).name,
                "header": header_line,
                "text": "\n".join(rows_text),
            }]
    except Exception as e:
        print(f"[!] CSV/TSV extraction failed for {file_path}: {e}")
    return []


def extract_image(file_path: str) -> List[Dict]:
    if not is_tesseract_available():
        print(f"[!] Tesseract not available for image {file_path}")
        return []
    try:
        with Image.open(file_path) as img:
            text = pytesseract.image_to_string(img, lang="eng").strip()
        if text:
            return [{"page": 1, "section": Path(file_path).name, "text": f"[Image: {Path(file_path).name}]\n{text}"}]
    except Exception as e:
        print(f"[!] Image extraction failed for {file_path}: {e}")
    return []


def extract_code_or_config(file_path: str) -> List[Dict]:
    ext = os.path.splitext(file_path)[1].lower()
    try:
        with open(file_path, "r", encoding="utf-8-sig", errors="replace") as f:
            content = f.read().strip()
        if not content:
            return []

        if ext == ".json":
            try:
                content = json.dumps(json.loads(content), indent=2)
            except Exception:
                pass
        elif ext in (".yaml", ".yml"):
            try:
                loaded = yaml.safe_load(content)
                if loaded is not None:
                    content = yaml.safe_dump(loaded, sort_keys=False)
            except Exception:
                pass

        return [{"page": 1, "section": Path(file_path).name, "text": content}]
    except Exception as e:
        print(f"[!] Config/Code extraction failed for {file_path}: {e}")
        return []


def extract_txt(file_path: str) -> List[Dict]:
    with open(file_path, "r", encoding="utf-8-sig", errors="replace") as f:
        content = f.read().strip()
    return [{"page": 1, "section": Path(file_path).name, "text": content}] if content else []


def extract_file_content(file_path: str) -> List[Dict]:
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".pdf":
        return extract_pdf(file_path)
    if ext == ".docx":
        return extract_docx(file_path)
    if ext == ".xlsx":
        return extract_xlsx(file_path)
    if ext == ".txt":
        return extract_txt(file_path)
    if ext in (".csv", ".tsv"):
        return extract_csv(file_path)
    if ext in (".png", ".jpg", ".jpeg", ".tiff", ".bmp"):
        return extract_image(file_path)
    if ext in (".md", ".json", ".yaml", ".yml", ".xml", ".py", ".sh", ".log", ".conf", ".ini"):
        return extract_code_or_config(file_path)
    if ext in (".doc", ".xls"):
        print(f"[!] Legacy binary format '{ext}' is not supported. Convert {Path(file_path).name} to '.docx'/'.xlsx'.")
        return []
    return []
