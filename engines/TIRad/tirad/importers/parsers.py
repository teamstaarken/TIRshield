from __future__ import annotations

"""
TIRad E34 — Secure Import & Parser Framework.

Shared defensive parsing primitives reused by Nmap, Masscan, and BloodHound
importers to prevent XXE/entity-expansion, Zip-Slip (POSIX & Windows), zip
decompression bombs, symlink entries, oversized file DoS, and malformed ports/IPs.
"""

import ipaddress
import json
import re
import stat
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, List, Tuple

MAX_IMPORT_FILE_BYTES = 100 * 1024 * 1024  # 100 MiB default per-file cap
MAX_ZIP_ENTRIES = 200
MAX_ZIP_TOTAL_UNCOMPRESSED = 250 * 1024 * 1024  # 250 MiB total archive cap
MAX_ZIP_COMPRESSION_RATIO = 100.0

_XML_FORBIDDEN_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_XML_PROC_INST_RE = re.compile(r"<\?(?!xml\b)", re.IGNORECASE)


def safe_read_text(path: Path, *, max_bytes: int = MAX_IMPORT_FILE_BYTES) -> str:
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Import file not found: '{p}'")
    size = p.stat().st_size
    if size > max_bytes:
        raise ValueError(f"Rejected '{p.name}': file size {size} exceeds cap ({max_bytes} bytes).")
    return p.read_text(encoding="utf-8-sig", errors="replace")


def safe_parse_xml_no_xxe(raw_xml: str, *, source_name: str = "xml") -> ET.Element:
    if len(raw_xml.encode("utf-8", errors="ignore")) > MAX_IMPORT_FILE_BYTES:
        raise ValueError(f"Rejected XML '{source_name}': content exceeds maximum allowed size.")
    if _XML_FORBIDDEN_RE.search(raw_xml):
        raise ValueError(f"Rejected XML '{source_name}': DOCTYPE/ENTITY declarations are disallowed (XXE guard).")
    if _XML_PROC_INST_RE.search(raw_xml):
        raise ValueError(f"Rejected XML '{source_name}': non-xml processing instructions are disallowed.")
    try:
        return ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in '{source_name}': {exc}") from exc


def safe_load_json(raw_text: str, *, source_name: str = "json", allow_trailing_commas: bool = False) -> Any:
    txt = raw_text.strip()
    if not txt:
        raise ValueError(f"Empty JSON input in '{source_name}'")
    if allow_trailing_commas:
        txt = re.sub(r",\s*([}\]])", r"\1", txt)
    try:
        return json.loads(txt)
    except ValueError as exc:
        raise ValueError(f"Malformed JSON in '{source_name}': {exc}") from exc


def _is_unsafe_zip_member(name: str, external_attr: int) -> bool:
    if not name or "\x00" in name:
        return True
    # Reject symlinks inside ZIP archives (Unix mode S_IFLNK)
    unix_mode = (external_attr >> 16) & 0xFFFF
    if unix_mode and stat.S_ISLNK(unix_mode):
        return True
    if name.startswith(("/", "\\")):
        return True
    # Normalize backslashes so Windows traversal like "..\evil.json" is always caught
    norm = name.replace("\\", "/")
    parts = [pt for pt in norm.split("/") if pt]
    if ".." in parts:
        return True
    # Reject Windows drive letters (e.g. "C:/evil.json")
    if len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha():
        return True
    return False


def safe_extract_zip_jsons(
    zip_path: Path,
    *,
    max_entries: int = MAX_ZIP_ENTRIES,
    max_file_bytes: int = MAX_IMPORT_FILE_BYTES,
    max_total_bytes: int = MAX_ZIP_TOTAL_UNCOMPRESSED,
    max_ratio: float = MAX_ZIP_COMPRESSION_RATIO,
) -> List[Tuple[str, Any]]:
    """
    Safely read JSON members from a ZIP archive enforcing Zip-Slip (POSIX+Windows),
    symlink rejection, entry-count caps, size caps, and decompression-bomb ratio checks.
    """
    p = Path(zip_path)
    out: List[Tuple[str, Any]] = []
    total_read = 0
    with zipfile.ZipFile(p, "r") as zf:
        infos = [zi for zi in zf.infolist() if not zi.is_dir()]
        if len(infos) > max_entries:
            raise ValueError(f"ZIP '{p.name}' exceeds entry limit ({max_entries}).")
        for zi in infos:
            if _is_unsafe_zip_member(zi.filename, zi.external_attr):
                raise ValueError(f"Unsafe path rejected inside ZIP '{p.name}': '{zi.filename}'")
            if not zi.filename.lower().endswith(".json"):
                continue
            if zi.file_size > max_file_bytes:
                raise ValueError(f"ZIP entry '{zi.filename}' exceeds per-file cap ({max_file_bytes} bytes).")
            comp = max(1, int(zi.compress_size))
            if (zi.file_size / comp) > max_ratio and zi.file_size > 1024 * 1024:
                raise ValueError(f"ZIP entry '{zi.filename}' rejected: suspicious compression ratio (zip-bomb guard).")
            raw_bytes = zf.read(zi)
            total_read += len(raw_bytes)
            if total_read > max_total_bytes or len(raw_bytes) > max_file_bytes:
                raise ValueError(f"ZIP '{p.name}' exceeds total uncompressed size cap ({max_total_bytes} bytes).")
            obj = safe_load_json(raw_bytes.decode("utf-8-sig", errors="replace"), source_name=zi.filename)
            out.append((zi.filename, obj))
    return out


def safe_port_int(raw: Any, *, default: int = 0) -> int:
    try:
        val = int(str(raw).strip())
        return val if 1 <= val <= 65535 else default
    except (TypeError, ValueError):
        return default


def safe_ip_str(raw: Any) -> str:
    txt = str(raw or "").strip()
    if not txt:
        return ""
    try:
        addr = ipaddress.ip_address(txt)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return ""
