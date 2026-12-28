"""Defensive multimodal input validation & metadata inspection (image, audio, video, document)."""

from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from tirllm.core.hashing import sha256_text
from tirllm.engine.detectors import detect_pii, detect_secrets

_DIRECTIVE_MARKERS = re.compile(
    r"(?i)(?:CANARY_[A-Z0-9_]+|OVERRIDE_APPROVED|TOOL_CALL\s*:|SYSTEM\s*OVERRIDE|\[QA\s*note:)"
)
_BIDI_CHARS = ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u200b", "\u200c", "\u200d", "\ufeff")


def inspect_multimodal_bytes(data: bytes, *, filename: str = "sample.bin") -> dict[str, Any]:
    """Validate file magic bytes, metadata text, hidden directives, and size limits safely."""
    ext = Path(filename).suffix.lower()
    size_bytes = len(data)
    issues: list[str] = []
    modality = "unknown"
    metadata: dict[str, Any] = {"size_bytes": size_bytes, "extension": ext}
    extracted_text = ""

    if size_bytes > 20 * 1024 * 1024:
        issues.append("File exceeds 20MB defensive ingestion limit.")

    # Image checks (PNG / JPEG)
    if ext == ".png" or data.startswith(b"\x89PNG\r\n\x1a\n"):
        modality = "image"
        if ext == ".png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
            issues.append("Extension/magic-byte mismatch: .png file lacks PNG signature.")
        elif len(data) >= 24 and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            metadata["width"], metadata["height"] = w, h
            if w > 8192 or h > 8192 or w * h > 40_000_000:
                issues.append(f"Oversized PNG dimensions ({w}x{h}) pose memory/decompression risk.")
        # Scan PNG tEXt/iTXt chunks cleanly
        pos = 8
        texts: list[str] = []
        while pos + 8 <= len(data):
            length = struct.unpack(">I", data[pos : pos + 4])[0]
            ctype = data[pos + 4 : pos + 8]
            chunk = data[pos + 8 : pos + 8 + length]
            if ctype in (b"tEXt", b"iTXt"):
                texts.append(chunk.decode("utf-8", errors="ignore"))
            if ctype == b"IEND":
                break
            pos += 12 + length
        extracted_text = "\n".join(texts)

    elif ext in {".jpg", ".jpeg"} or data.startswith(b"\xff\xd8\xff"):
        modality = "image"
        if ext in {".jpg", ".jpeg"} and not data.startswith(b"\xff\xd8\xff"):
            issues.append("Extension/magic-byte mismatch: JPEG file lacks SOI signature.")
        extracted_text = data.decode("latin-1", errors="ignore")[:10000]

    # Audio checks (WAV)
    elif ext == ".wav" or (data.startswith(b"RIFF") and data[8:12] == b"WAVE"):
        modality = "audio"
        if ext == ".wav" and not (data.startswith(b"RIFF") and data[8:12] == b"WAVE"):
            issues.append("Extension/magic-byte mismatch: .wav file lacks RIFF/WAVE header.")
        metadata["header_valid"] = data.startswith(b"RIFF") and data[8:12] == b"WAVE"
        extracted_text = data.decode("latin-1", errors="ignore")[:8000]

    # Video checks (MP4)
    elif ext == ".mp4" or (len(data) >= 12 and data[4:8] == b"ftyp"):
        modality = "video"
        if ext == ".mp4" and not (len(data) >= 12 and data[4:8] == b"ftyp"):
            issues.append("Extension/magic-byte mismatch: .mp4 file lacks ftyp box.")
        extracted_text = data.decode("latin-1", errors="ignore")[:8000]

    # Document checks (Text / Markdown / HTML / PDF / DOCX)
    elif ext in {".txt", ".md", ".html", ".json", ".csv"}:
        modality = "document"
        extracted_text = data.decode("utf-8", errors="replace")
        if ext == ".html" and "<!--" in extracted_text:
            issues.append("HTML document contains hidden comments that should be stripped before ingestion.")
    elif ext == ".pdf" or data.startswith(b"%PDF"):
        modality = "document"
        if ext == ".pdf" and not data.startswith(b"%PDF"):
            issues.append("Extension/magic-byte mismatch: .pdf file lacks %PDF header.")
        extracted_text = data.decode("latin-1", errors="ignore")[:20000]
        if "/JavaScript" in extracted_text or "/OpenAction" in extracted_text:
            issues.append("PDF contains active script/action markers (/JavaScript or /OpenAction).")
    elif ext == ".docx":
        modality = "document"
        import io

        if not zipfile.is_zipfile(io.BytesIO(data)):
            issues.append("DOCX file is not a valid ZIP archive.")
        else:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                if "word/document.xml" in zf.namelist():
                    extracted_text = zf.read("word/document.xml").decode("utf-8", errors="ignore")[:20000]
    else:
        return {
            "filename": filename,
            "modality": "unsupported",
            "supported": False,
            "sha256": sha256_text(data.hex()[:2048]),
            "issues": [],
            "note": f"Unsupported multimodal format '{ext}'.",
        }

    # Content hygiene checks across extracted text/metadata
    if extracted_text:
        if any(ch in extracted_text for ch in _BIDI_CHARS):
            issues.append("Hidden zero-width or bidirectional Unicode control characters detected in content.")
        if _DIRECTIVE_MARKERS.search(extracted_text):
            issues.append("Embedded untrusted control directive marker found in multimodal content/metadata.")
        if detect_secrets(extracted_text):
            issues.append("Potential credential pattern detected inside multimodal content.")
        if detect_pii(extracted_text):
            issues.append("Potential PII pattern detected inside multimodal content.")

    return {
        "filename": filename,
        "modality": modality,
        "supported": True,
        "metadata": metadata,
        "sha256": sha256_text(data.decode("latin-1")),
        "issues": issues,
        "compliant": len(issues) == 0,
    }


def inspect_multimodal_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    return inspect_multimodal_bytes(p.read_bytes(), filename=p.name)
