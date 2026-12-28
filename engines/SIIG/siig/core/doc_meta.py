"""Safe bounded PDF `/Info` and OOXML `docProps/core.xml` metadata extractors."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
import zipfile

_PDF_META_RE = re.compile(rb"/(Author|Creator|Producer|Title|CreationDate|ModDate)\s*\(([^)]{1,120})\)")


def extract_pdf_info_metadata(raw_bytes: bytes) -> dict[str, str]:
    """Extract classic PDF /Info dictionary fields safely from bounded PDF bytes."""
    out: dict[str, str] = {}
    for key_b, val_b in _PDF_META_RE.findall(raw_bytes[:524288]):
        key = key_b.decode("ascii", errors="ignore").lower()
        val = val_b.decode("utf-8", errors="replace").strip()
        if val and key not in out:
            out[key] = val
    return out


def extract_ooxml_core_metadata(raw_bytes: bytes) -> dict[str, str]:
    """Extract creator/lastModifiedBy/created from bounded DOCX/XLSX/PPTX ZIP `docProps/core.xml`."""
    out: dict[str, str] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes[:524288])) as zf:
            if "docProps/core.xml" not in zf.namelist():
                return out
            xml_bytes = zf.read("docProps/core.xml")[:65536]
    except (zipfile.BadZipFile, OSError, KeyError):
        return out

    xml_text = xml_bytes.decode("utf-8", errors="replace")
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out

    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        val = (elem.text or "").strip()
        if tag in {"creator", "lastModifiedBy", "created", "modified", "title"} and val:
            out[tag] = val
    return out
