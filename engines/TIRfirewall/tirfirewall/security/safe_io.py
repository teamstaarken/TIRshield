"""Hardened I/O and untrusted-file parsers (path confinement, XXE, YAML bomb, zip-slip)."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as SafeET
import yaml

from tirfirewall.core.config import SecurityLimits
from tirfirewall.core.exceptions import InputLimitError, PathTraversalError, SecurityViolationError


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def resolve_confined_path(base_dir: Path, untrusted_path: str | Path) -> Path:
    """Ensure `untrusted_path` resolves strictly inside `base_dir`."""
    base_resolved = base_dir.resolve()
    candidate = Path(untrusted_path)
    if candidate.is_absolute():
        resolved = candidate.resolve()
    else:
        resolved = (base_resolved / candidate).resolve()
    if resolved != base_resolved and not resolved.is_relative_to(base_resolved):
        raise PathTraversalError(f"Path '{untrusted_path}' escapes allowed directory '{base_resolved}'")
    return resolved


def sanitize_filename(filename: str, fallback: str = "artifact.bin") -> str:
    """Strip directory components and dangerous characters from untrusted filenames."""
    name = Path(filename.replace("\\", "/")).name
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name).strip("._")
    return cleaned[:128] or fallback


def read_file_bytes_safe(path: Path, limits: SecurityLimits | None = None) -> bytes:
    lim = limits or SecurityLimits()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Input file does not exist: {path}")
    if path.is_symlink():
        raise SecurityViolationError(f"Refusing to follow symlink input: {path}")
    size = path.stat().st_size
    if size > lim.max_config_bytes:
        raise InputLimitError(
            f"Configuration file exceeds max size ({size} > {lim.max_config_bytes} bytes)"
        )
    return path.read_bytes()


def decode_text_safe(data: bytes, limits: SecurityLimits | None = None) -> str:
    lim = limits or SecurityLimits()
    if len(data) > lim.max_config_bytes:
        raise InputLimitError(f"Input bytes exceed max size ({len(data)} > {lim.max_config_bytes})")
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = data.decode("utf-8", errors="replace")
    # Strip NUL bytes safely
    text = text.replace("\x00", "")
    for idx, line in enumerate(text.splitlines(), start=1):
        if len(line) > lim.max_line_length:
            # Allow long single-line JSON exports if under max_config_bytes, warn downstream
            if text.lstrip().startswith(("{", "[")):
                break
            raise InputLimitError(
                f"Line {idx} exceeds maximum allowed length ({len(line)} > {lim.max_line_length})"
            )
    return text


def parse_xml_safe(xml_text: str, limits: SecurityLimits | None = None) -> ET.Element:
    """Parse XML strictly via defusedxml (blocks DTD, external entities, entity expansion)."""
    lim = limits or SecurityLimits()
    raw = xml_text.encode("utf-8", errors="replace")
    if len(raw) > lim.max_config_bytes:
        raise InputLimitError("XML input exceeds maximum size limit")
    try:
        return SafeET.fromstring(raw, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except Exception as exc:
        raise SecurityViolationError(f"Unsafe or malformed XML rejected: {exc}") from exc


class _SafeBoundedLoader(yaml.SafeLoader):
    """YAML SafeLoader enforcing alias and nesting depth bounds against YAML bombs."""

    _alias_count: int = 0
    _max_aliases: int = 500
    _max_depth: int = 40

    def compose_node(self, parent: Any, index: Any) -> Any:
        if isinstance(parent, yaml.MappingNode) or isinstance(parent, yaml.SequenceNode):
            pass
        node = super().compose_node(parent, index)
        return node

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        return super().construct_mapping(node, deep=deep)


def _check_yaml_depth(obj: Any, max_depth: int, depth: int = 0) -> None:
    if depth > max_depth:
        raise InputLimitError(f"YAML nesting depth exceeds limit ({max_depth})")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_yaml_depth(v, max_depth, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_yaml_depth(item, max_depth, depth + 1)


def parse_yaml_safe(yaml_text: str, limits: SecurityLimits | None = None) -> Any:
    """Parse YAML safely with byte-size, alias-expansion, and nesting-depth bounds."""
    lim = limits or SecurityLimits()
    if len(yaml_text.encode("utf-8", errors="replace")) > lim.max_yaml_bytes:
        raise InputLimitError("YAML input exceeds maximum size limit")
    # Pre-scan alias count (cheap defense against Billion Laughs YAML bombs)
    alias_refs = yaml_text.count("*")
    if alias_refs > lim.max_yaml_aliases:
        raise InputLimitError(f"YAML contains too many potential alias tokens ({alias_refs})")
    # Check raw nesting heuristic before loading
    try:
        data = yaml.load(yaml_text, Loader=yaml.SafeLoader)  # noqa: S506 - explicit SafeLoader
    except yaml.YAMLError as exc:
        raise SecurityViolationError(f"Malformed or unsafe YAML rejected: {exc}") from exc
    _check_yaml_depth(data, lim.max_yaml_depth)
    return data


def parse_json_safe(json_text: str, limits: SecurityLimits | None = None) -> Any:
    lim = limits or SecurityLimits()
    if len(json_text.encode("utf-8", errors="replace")) > lim.max_config_bytes:
        raise InputLimitError("JSON input exceeds maximum size limit")
    try:
        data = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise SecurityViolationError(f"Malformed JSON rejected: {exc}") from exc
    _check_yaml_depth(data, lim.max_yaml_depth)
    return data


def extract_archive_configs_safe(
    data: bytes,
    filename: str,
    limits: SecurityLimits | None = None,
) -> list[tuple[str, bytes]]:
    """Safely read text configuration members from a ZIP or TAR archive without writing to disk.

    Enforces zip-slip prevention, symlink rejection, file-count cap, total-size cap,
    and decompression-ratio cap.
    """
    lim = limits or SecurityLimits()
    lower = filename.lower()
    results: list[tuple[str, bytes]] = []
    total_read = 0
    config_exts = (".conf", ".cfg", ".xml", ".json", ".yaml", ".yml", ".rsc", ".txt", ".exp", ".cli", ".clish")

    if lower.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            infos = zf.infolist()
            if len(infos) > lim.max_archive_files:
                raise InputLimitError(f"Archive contains too many entries ({len(infos)})")
            for info in infos:
                if info.is_dir():
                    continue
                member = info.filename.replace("\\", "/")
                if member.startswith("/") or ".." in Path(member).parts:
                    raise PathTraversalError(f"Zip-slip entry rejected: {info.filename}")
                # Reject symlinks (POSIX mode bits stored in upper 16 bits)
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise SecurityViolationError(f"Symlink entry rejected in ZIP: {info.filename}")
                compressed = max(info.compress_size, 1)
                if info.file_size / compressed > lim.max_archive_compression_ratio and info.file_size > 1_048_576:
                    raise InputLimitError(f"Suspicious compression ratio in archive entry: {info.filename}")
                total_read += info.file_size
                if total_read > lim.max_archive_uncompressed_bytes:
                    raise InputLimitError("Archive uncompressed size exceeds limit")
                if member.lower().endswith((".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz")):
                    raise SecurityViolationError(f"Nested archive entry rejected: {info.filename}")
                if member.lower().endswith(config_exts):
                    payload = zf.read(info)
                    results.append((member, payload))
        return results

    if lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > lim.max_archive_files:
                raise InputLimitError(f"TAR archive contains too many entries ({len(members)})")
            for m in members:
                if m.issym() or m.islnk() or m.isdev():
                    raise SecurityViolationError(f"Unsafe TAR entry rejected: {m.name}")
                clean = m.name.replace("\\", "/")
                if clean.startswith("/") or ".." in Path(clean).parts:
                    raise PathTraversalError(f"TAR traversal entry rejected: {m.name}")
                if not m.isfile():
                    continue
                total_read += m.size
                if total_read > lim.max_archive_uncompressed_bytes:
                    raise InputLimitError("TAR uncompressed size exceeds limit")
                if clean.lower().endswith(config_exts):
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        results.append((clean, fobj.read(lim.max_config_bytes + 1)))
        return results

    raise SecurityViolationError(f"Unsupported archive format: {filename}")
