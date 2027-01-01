"""Security utilities: path guards, Zip-Slip-safe extraction, secret redaction, hashing."""

from __future__ import annotations

import hashlib
import re
import shutil
import zipfile
from pathlib import Path, PurePosixPath


SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    # Quoted literal credential assignments only (never matches ==, !=, SQL placeholders, or function calls)
    (
        re.compile(
            r"""(?i)\b((?:[A-Za-z0-9_]*_)?(?:password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?key|token)\s*(?<![=!<>])[:=](?![=])\s*)(['"])(?!\*{3}REDACTED\*{3}\2|\[REDACTED\]\2)(?!\s*(?:[?%]|\$\{?|\{|:))([^'"\r\n]+)\2"""
        ),
        r"\1\2[REDACTED]\2",
    ),
    # Unquoted credential values: compact key=value (config/URI/env) or spaced assignment containing digits/symbols
    (
        re.compile(
            r"""(?i)\b((?:[A-Za-z0-9_]*_)?(?:password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?key|token)(?<![=!<>])=(?![=]))(?!['"]|\*{3}REDACTED\*{3}|\[REDACTED\]|request\.|req\.|os\.|process\.|env\(|vault://|settings\.|config\.|self\.|\$[A-Za-z_{]|\?|%s|:\w|true\b|false\b|none\b|null\b)([^\s"',;&)]+)"""
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"""(?i)\b((?:[A-Za-z0-9_]*_)?(?:password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?key|token)\s*(?<![=!<>])[:=](?![=])\s*)(?!['"]|\*{3}REDACTED\*{3}|\[REDACTED\]|request\.|req\.|os\.|process\.|env\(|vault://|settings\.|config\.|self\.|\$[A-Za-z_{]|\?|%s|:\w|true\b|false\b|none\b|null\b)(?=[^\s"',;&)]*[0-9!@#$%^&*])([^\s"',;&)]+)"""
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)([a-z0-9+.\-]+://[^:/\s]+:)([^@/\s]+)(@)"), r"\1[REDACTED]\3"),
]

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._\-]+")


def redact_secrets(text: str | None) -> str:
    """Mask likely secrets, tokens, private keys, and URL credentials."""
    if not text:
        return ""
    out = str(text)
    for pattern, replacement in SECRET_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_filename(name: str, fallback: str = "artifact.bin") -> str:
    """Return a traversal-free basename safe on Windows and POSIX."""
    raw = name.replace("\\", "/").split("/")[-1].strip()
    cleaned = _SAFE_NAME_RE.sub("_", raw).strip("._")
    if not cleaned:
        return fallback
    # Avoid Windows reserved device names
    stem = cleaned.split(".")[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}:
        cleaned = f"file_{cleaned}"
    return cleaned[:160]


def ensure_within_dir(base_dir: Path, candidate: Path) -> Path:
    """Ensure candidate resolves strictly inside base_dir (prevents path traversal)."""
    resolved_base = base_dir.resolve()
    resolved_candidate = candidate.resolve()
    try:
        resolved_candidate.relative_to(resolved_base)
    except ValueError as exc:
        raise ValueError(f"Path traversal blocked: {candidate} escapes {base_dir}") from exc
    return resolved_candidate


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = 500 * 1024 * 1024,
    max_files: int = 10_000,
) -> Path:
    """Extract a ZIP archive safely with Zip-Slip, symlink, and zip-bomb protections."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    total_extracted = 0
    count = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            count += 1
            if count > max_files:
                raise ValueError(f"Archive exceeds maximum file count ({max_files})")

            # Reject symlinks (Unix external attr S_IFLNK = 0o120000)
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"Archive symlink entry rejected: {info.filename}")

            normalized = info.filename.replace("\\", "/")
            pure = PurePosixPath(normalized)
            if pure.is_absolute() or ".." in pure.parts:
                raise ValueError(f"Zip-Slip path rejected: {info.filename}")
            # Reject Windows drive letters like C:...
            if pure.parts and ":" in pure.parts[0]:
                raise ValueError(f"Zip-Slip drive path rejected: {info.filename}")

            if info.is_dir():
                target = ensure_within_dir(resolved_dest, resolved_dest / Path(*pure.parts))
                target.mkdir(parents=True, exist_ok=True)
                continue

            total_extracted += info.file_size
            if total_extracted > max_total_bytes:
                raise ValueError(f"Archive exceeds maximum uncompressed size ({max_total_bytes} bytes)")

            target = ensure_within_dir(resolved_dest, resolved_dest / Path(*pure.parts))
            target.parent.mkdir(parents=True, exist_ok=True)

            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)

    return resolved_dest


def redact_command_args(args: list[str]) -> str:
    """Render a command argument list safely for UI/audit display with secrets masked."""
    sensitive_flags = {"--password", "--token", "--api-key", "--ui-token", "--secret", "--signing-key"}
    rendered: list[str] = []
    mask_next = False
    for arg in args:
        if mask_next:
            rendered.append("[REDACTED]")
            mask_next = False
            continue
        if arg.lower() in sensitive_flags:
            rendered.append(arg)
            mask_next = True
            continue
        if "=" in arg and arg.split("=", 1)[0].lower() in sensitive_flags:
            flag = arg.split("=", 1)[0]
            rendered.append(f"{flag}=[REDACTED]")
            continue
        rendered.append(redact_secrets(arg))
    return " ".join(rendered)


def tail_text(text: str | None, max_chars: int = 8000) -> str:
    if not text:
        return ""
    cleaned = redact_secrets(text)
    if len(cleaned) <= max_chars:
        return cleaned
    return "...[truncated]...\n" + cleaned[-max_chars:]
