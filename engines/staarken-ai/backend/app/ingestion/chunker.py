import hashlib
import re
from typing import Dict, List, Optional, Tuple

HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
FENCE_RE = re.compile(r"^```")
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`\"(\[#])")
_INLINE_CLAUSE_RE = re.compile(
    r"\b(?:(?:Annex\s+)?A\.\d+(?:\.\d+){0,2}|(?:Clause|Control)\s+\d+(?:\.\d+){1,3}|"
    r"Section\s+\d+[A-Z]?(?:\(\d+\))?|Rule\s+\d+(?:\(\d+\))?)\b",
    re.IGNORECASE,
)


def _first_clause(text: str) -> Optional[str]:
    m = _INLINE_CLAUSE_RE.search(text or "")
    return re.sub(r"\s+", " ", m.group(0).strip()) if m else None


def _split_blocks(text: str) -> List[Dict[str, str]]:
    """Split text into structural blocks while keeping fenced code blocks intact."""
    lines = text.splitlines()
    blocks: List[Dict[str, str]] = []
    buffer: List[str] = []
    in_code = False

    def flush(kind: str = "para"):
        content = "\n".join(buffer).strip()
        if content:
            blocks.append({"kind": kind, "text": content})
        buffer.clear()

    for line in lines:
        if FENCE_RE.match(line.strip()):
            if in_code:
                buffer.append(line)
                flush("code")
                in_code = False
            else:
                flush("para")
                buffer.append(line)
                in_code = True
            continue

        if in_code:
            buffer.append(line)
            continue

        if HEADING_RE.match(line.strip()):
            flush("para")
            blocks.append({"kind": "heading", "text": line.strip()})
            continue

        if not line.strip():
            flush("para")
            continue

        buffer.append(line)

    flush("code" if in_code else "para")
    return blocks


def _hard_split(text: str, chunk_size: int, overlap: int) -> List[str]:
    """Sentence-aware sliding window fallback for oversized single blocks."""
    text = text.strip()
    if not text:
        return []
    if len(text) <= chunk_size:
        return [text]

    chunks: List[str] = []
    start = 0
    text_length = len(text)

    while start < text_length:
        end = min(start + chunk_size, text_length)
        if end < text_length:
            window = text[start:end]
            cut = max(window.rfind("\n"), window.rfind(". "), window.rfind(" "))
            if cut > int(chunk_size * 0.5):
                end = start + cut + (1 if text[start + cut] in (".", "\n") else 0)

        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)

        if end >= text_length:
            break

        start = max(start + 1, end - overlap)

    return chunks


def _split_long_block(text: str, chunk_size: int, overlap: int) -> List[str]:
    """Prefer sentence boundaries when breaking down long prose paragraphs."""
    sentences = SENTENCE_SPLIT_RE.split(text.strip())
    if len(sentences) <= 1:
        return _hard_split(text, chunk_size, overlap)

    pieces: List[str] = []
    current = ""
    for sent in sentences:
        sent = sent.strip()
        if not sent:
            continue
        candidate = f"{current} {sent}".strip() if current else sent
        if len(candidate) <= chunk_size:
            current = candidate
        else:
            if current:
                pieces.append(current)
            if len(sent) > chunk_size:
                pieces.extend(_hard_split(sent, chunk_size, overlap))
                current = ""
            else:
                tail = current[-overlap:].strip() if (overlap > 0 and current) else ""
                candidate_with_tail = f"{tail} {sent}".strip() if tail else sent
                current = candidate_with_tail if len(candidate_with_tail) <= chunk_size else sent
    if current:
        pieces.append(current)
    return pieces


def chunk_text(
    text: str,
    chunk_size: int = 1000,
    overlap: int = 150,
) -> List[str]:
    """Split text into overlapping, structure-aware chunks (no trailing duplicates)."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if overlap < 0 or overlap >= chunk_size:
        raise ValueError("overlap must satisfy 0 <= overlap < chunk_size")

    text = text.strip()
    if not text:
        return []
    if len(text) <= chunk_size:
        return [text]

    blocks = _split_blocks(text)
    if not blocks:
        return _hard_split(text, chunk_size, overlap)

    chunks: List[str] = []
    current = ""

    def emit(content: str):
        cleaned = content.strip()
        if cleaned:
            chunks.append(cleaned)

    for block in blocks:
        btext = block["text"]
        if len(btext) > chunk_size:
            if current:
                emit(current)
                current = ""
            sub_parts = (
                _hard_split(btext, chunk_size, overlap)
                if block["kind"] == "code"
                else _split_long_block(btext, chunk_size, overlap)
            )
            for part in sub_parts:
                emit(part)
            continue

        candidate = f"{current}\n\n{btext}".strip() if current else btext
        if len(candidate) <= chunk_size:
            current = candidate
        else:
            emit(current)
            if overlap > 0 and current and block["kind"] != "heading":
                tail = current[-overlap:].strip()
                sp = tail.find(" ")
                if 0 < sp < len(tail) - 10:
                    tail = tail[sp + 1:].strip()
                with_tail = f"{tail}\n\n{btext}".strip()
                current = with_tail if len(with_tail) <= chunk_size else btext
            else:
                current = btext

    emit(current)
    return chunks


def chunk_pages(
    pages: List[Dict],
    chunk_size: int = 1000,
    overlap: int = 150,
    document_name: Optional[str] = None,
) -> List[Dict]:
    """Chunk page-by-page preserving page numbers, headings, and tabular column headers."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if overlap < 0 or overlap >= chunk_size:
        raise ValueError("overlap must satisfy 0 <= overlap < chunk_size")

    chunked_records: List[Dict] = []
    chunk_counter = 1
    active_section: Optional[str] = None

    for page_data in pages:
        page_num = page_data.get("page", page_data.get("page_number", 1))
        page_text = (page_data.get("text") or "").strip()
        if not page_text:
            continue

        table_header = (page_data.get("header") or "").strip()

        prefix_parts: List[str] = []
        if document_name:
            prefix_parts.append(f"Document: {document_name}")
        if page_data.get("section"):
            active_section = str(page_data["section"]).strip()
        elif not active_section:
            for line in page_text.splitlines():
                m = HEADING_RE.match(line.strip())
                if m:
                    active_section = m.group(2).strip()[:120]
                    break
        if active_section:
            prefix_parts.append(f"Section: {active_section}")

        header_budget = len(" | ".join(prefix_parts)) + 6 if prefix_parts else 0
        if table_header:
            header_budget += len(table_header) + 2
        effective_size = max(250, chunk_size - header_budget)
        effective_overlap = min(overlap, effective_size // 3)

        text_chunks = chunk_text(page_text, effective_size, effective_overlap)

        for chunk_content in text_chunks:
            for line in chunk_content.splitlines():
                m = HEADING_RE.match(line.strip())
                if m:
                    active_section = m.group(2).strip()[:120]

            enriched = chunk_content
            if table_header and not enriched.startswith(table_header) and table_header not in enriched[:200]:
                enriched = f"{table_header}\n{enriched}"

            local_prefix = []
            if document_name:
                local_prefix.append(f"Document: {document_name}")
            if active_section and active_section not in enriched[:180]:
                local_prefix.append(f"Section: {active_section}")
            if local_prefix:
                enriched = f"[{' | '.join(local_prefix)}]\n{enriched}"

            chunked_records.append({
                "chunk_number": chunk_counter,
                "page_number": page_num,
                "section": active_section,
                "clause_id": _first_clause(enriched),
                "text": enriched.strip(),
            })
            chunk_counter += 1

    return chunked_records


def build_parent_child_chunks(
    pages: List[Dict],
    *,
    file_hash: str,
    document_name: str,
    category: str = "Other",
    workspace_id: str = "baseline",
    standard: Optional[str] = None,
    version_year: Optional[int] = None,
    parent_size: int = 2200,
    child_size: int = 420,
    child_overlap: int = 70,
) -> Tuple[List[Dict], List[Dict]]:
    """Build hierarchical parent sections (context) linked to sharp child chunks (retrieval)."""
    if child_size <= 0 or parent_size <= child_size:
        raise ValueError("Require 0 < child_size < parent_size")
    if child_overlap < 0 or child_overlap >= child_size:
        raise ValueError("child_overlap must satisfy 0 <= child_overlap < child_size")

    parent_records: List[Dict] = []
    child_records: List[Dict] = []
    child_counter = 1
    active_section: Optional[str] = None

    for page_data in pages:
        page_num = int(page_data.get("page", page_data.get("page_number", 1)) or 1)
        page_text = (page_data.get("text") or "").strip()
        if not page_text:
            continue
        table_header = (page_data.get("header") or "").strip()
        if page_data.get("section"):
            active_section = str(page_data["section"]).strip()[:180]

        parent_texts = chunk_text(page_text, chunk_size=parent_size, overlap=min(150, parent_size // 8))
        for p_idx, p_text in enumerate(parent_texts, start=1):
            for line in p_text.splitlines():
                m = HEADING_RE.match(line.strip())
                if m:
                    active_section = m.group(2).strip()[:180]

            full_parent = p_text
            if table_header and table_header not in full_parent[:240]:
                full_parent = f"{table_header}\n{full_parent}"

            pid_seed = f"{file_hash}:{page_num}:{p_idx}"
            parent_id = hashlib.sha256(pid_seed.encode("utf-8")).hexdigest()[:24]
            parent_clause = _first_clause(full_parent)

            parent_records.append({
                "id": parent_id,
                "file_hash": file_hash,
                "document_name": document_name,
                "category": category,
                "workspace_id": workspace_id,
                "page_number": page_num,
                "section": active_section or "",
                "standard": standard,
                "version_year": version_year,
                "clause_id": parent_clause,
                "text": full_parent.strip(),
            })

            # Build crisp child chunks linked back to parent_id
            raw_children = chunk_text(p_text, chunk_size=child_size, overlap=child_overlap)
            if not raw_children:
                raw_children = [p_text]

            prefix_bits = [f"Document: {document_name}"]
            if standard:
                prefix_bits.append(f"{standard}{f' ({version_year})' if version_year else ''}")
            if active_section:
                prefix_bits.append(f"Section: {active_section}")
            meta_prefix = f"[{' | '.join(prefix_bits)}]"

            for c_text in raw_children:
                enriched_child = c_text
                if table_header and table_header not in enriched_child[:180]:
                    enriched_child = f"{table_header}\n{enriched_child}"
                enriched_child = f"{meta_prefix}\n{enriched_child}".strip()
                child_records.append({
                    "chunk_number": child_counter,
                    "page_number": page_num,
                    "section": active_section or "",
                    "clause_id": _first_clause(c_text) or parent_clause,
                    "parent_id": parent_id,
                    "text": enriched_child,
                })
                child_counter += 1

    return parent_records, child_records
