import re
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from backend.app.core.config import settings

# =====================================================================
# 1. Corpus Noise Cleanup (Headers, Footers, Legacy-Font Gazette Noise)
# =====================================================================
_GARBLED_FONT_RE = re.compile(r"(?:[ªñº¼¾¿¡¢£¤¥¦§¨©«¬®¯°±²³´µ¶·¸¹»]|xxxGID[A-Z]*xxx)")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DEVA_RE = re.compile(r"[\u0900-\u097F]")
_LATIN_ALNUM_RE = re.compile(r"[a-zA-Z0-9]")


def score_page_quality(text: str) -> float:
    """Estimate extraction quality in [0.0, 1.0] to flag garbled/scanned pages."""
    if not text or not text.strip():
        return 0.0
    stripped = re.sub(r"\s+", "", text)
    if len(stripped) < 20:
        return 0.1
    good_chars = len(_LATIN_ALNUM_RE.findall(stripped)) + len(_DEVA_RE.findall(stripped))
    ratio = good_chars / max(1, len(stripped))
    garbled_hits = len(_GARBLED_FONT_RE.findall(text))
    penalty = min(0.5, garbled_hits * 0.06)
    return round(max(0.0, min(1.0, ratio - penalty)), 3)


def _is_garbled_line(line: str) -> bool:
    s = line.strip()
    if not s:
        return False
    if "xxxGID" in s:
        return True
    garbled = len(_GARBLED_FONT_RE.findall(s))
    if garbled >= 2:
        return True
    # High symbol noise ratio without real words
    non_ws = re.sub(r"\s+", "", s)
    if len(non_ws) >= 12:
        alpha = len(_LATIN_ALNUM_RE.findall(non_ws)) + len(_DEVA_RE.findall(non_ws))
        if alpha / len(non_ws) < 0.35:
            return True
    return False


def clean_document_pages(pages: List[Dict]) -> List[Dict]:
    """Remove repeating page headers/footers, control chars, and garbled legacy-font lines."""
    if not pages:
        return []

    # Detect repeating top/bottom lines across >= 3 pages (or >= 60% of multi-page doc)
    line_freq: Counter = Counter()
    threshold = max(3, int(len(pages) * 0.55)) if len(pages) >= 4 else 9999

    for p in pages:
        lines = [ln.strip() for ln in (p.get("text") or "").splitlines() if ln.strip()]
        boundary = (
            set(lines[:2] + lines[-2:])
            if len(lines) > 4
            else (set(lines[:1] + lines[-1:]) if len(lines) >= 2 else set())
        )
        for ln in boundary:
            if len(ln) <= 120:
                line_freq[ln] += 1

    repeating = {ln for ln, cnt in line_freq.items() if cnt >= threshold}

    cleaned_pages: List[Dict] = []
    for p in pages:
        raw = _CONTROL_CHARS_RE.sub("", p.get("text") or "")
        kept_lines: List[str] = []
        for line in raw.splitlines():
            s = line.strip()
            if s in repeating:
                continue
            if _is_garbled_line(s):
                continue
            # Strip standalone page numbers like "Page 12 of 40" or "- 12 -"
            if re.match(r"^(?:page\s+\d+(?:\s+of\s+\d+)?|-\s*\d+\s*-|\d{1,4})$", s, re.IGNORECASE):
                continue
            kept_lines.append(line.rstrip())

        cleaned_text = re.sub(r"\n{3,}", "\n\n", "\n".join(kept_lines)).strip()
        if not cleaned_text:
            continue

        updated = dict(p)
        updated["text"] = cleaned_text
        updated["quality_score"] = score_page_quality(cleaned_text)
        cleaned_pages.append(updated)

    return cleaned_pages


# =====================================================================
# 2. Standard / Version / Clause / Supersession Metadata Extraction
# =====================================================================
_STANDARD_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("ISO 27001", re.compile(r"\biso[\s._-]*(?:iec[\s._-]*)?27001\b", re.IGNORECASE)),
    ("ISO 27002", re.compile(r"\biso[\s._-]*(?:iec[\s._-]*)?27002\b", re.IGNORECASE)),
    ("ISO 9001", re.compile(r"\biso[\s._-]*9001\b", re.IGNORECASE)),
    ("ISO 31000", re.compile(r"\biso[\s._-]*31000\b", re.IGNORECASE)),
    ("DPDP Rules", re.compile(r"\bdpdp[a]?[\s._-]*rules?\b", re.IGNORECASE)),
    ("DPDP Act", re.compile(r"\bdpdp[a]?\b|digital personal data protection", re.IGNORECASE)),
    ("IT Act Rules", re.compile(r"\bit[\s._-]*act[\s._-]*(?:amendment[\s._-]*)?rules?\b", re.IGNORECASE)),
    ("IT Act", re.compile(r"\bit[\s._-]*act\b|information technology act", re.IGNORECASE)),
    ("Limitation Act", re.compile(r"\blimitation[\s._-]*act\b", re.IGNORECASE)),
    ("SOC 2", re.compile(r"\bsoc[\s._-]*2\b", re.IGNORECASE)),
    ("HIPAA", re.compile(r"\bhipaa\b", re.IGNORECASE)),
    ("PCI DSS", re.compile(r"\bpci[\s._-]*dss\b", re.IGNORECASE)),
    ("OWASP", re.compile(r"\bowasp\b", re.IGNORECASE)),
    ("NIST", re.compile(r"\bnist\b", re.IGNORECASE)),
    ("GDPR", re.compile(r"\bgdpr\b", re.IGNORECASE)),
]

_CLAUSE_RE = re.compile(
    r"\b(?:(?:Annex\s+)?A\.\d+(?:\.\d+){0,2}|(?:Clause|Control)\s+\d+(?:\.\d+){1,3}|"
    r"Section\s+\d+[A-Z]?(?:\(\d+\))?|Rule\s+\d+(?:\(\d+\))?)\b",
    re.IGNORECASE,
)

_YEAR_RE = re.compile(r"\b(19[6-9]\d|20[0-3]\d)\b")

# Known superseded editions (also refined dynamically across indexed files of same standard)
_KNOWN_SUPERSEDED: List[Tuple[str, int]] = [
    ("ISO 9001", 2008),
    ("ISO 27001", 2013),
    ("ISO 27002", 2013),
    ("ISO 31000", 2009),
]


def detect_doc_type(filename: str, text_sample: str = "") -> str:
    lower = f"{filename} {text_sample[:400]}".lower()
    if "rules" in lower and ("act" in lower or "dpdp" in lower or "it " in lower):
        return "Rules"
    if "act" in filename.lower():
        return "Act"
    if "register" in lower or filename.lower().endswith((".xlsx", ".csv", ".tsv")):
        return "Register"
    if "circular" in lower:
        return "Circular"
    if "whitepaper" in lower:
        return "Whitepaper"
    if "checklist" in lower:
        return "Checklist"
    if "policy" in lower or "policies" in lower or "sop" in lower:
        return "Policy"
    if "implementation" in lower or "guide" in lower or "guidance" in lower or "manual" in lower:
        return "Guide"
    if any(k in lower for k in ("iso", "soc 2", "nist", "pci dss", "hipaa")):
        return "Standard"
    return "Document"


def extract_clause_ids(text: str, limit: int = 8) -> List[str]:
    if not text:
        return []
    seen = set()
    results: List[str] = []
    for m in _CLAUSE_RE.findall(text):
        norm = re.sub(r"\s+", " ", m.strip())
        key = norm.lower()
        if key not in seen:
            seen.add(key)
            results.append(norm)
            if len(results) >= limit:
                break
    return results


def extract_document_metadata(filename: str, text_sample: str = "") -> Dict[str, Any]:
    """Deterministically infer standard, doc_type, version_year, lifecycle_status, and primary clause."""
    combined_name = filename.replace("_", " ").replace("-", " ")
    standard: Optional[str] = None
    for label, pat in _STANDARD_PATTERNS:
        if pat.search(combined_name):
            standard = label
            break
    if standard is None and text_sample:
        head = text_sample[:1200]
        for label, pat in _STANDARD_PATTERNS:
            if pat.search(head):
                standard = label
                break

    # Prefer explicit year in filename; otherwise look at first 600 chars
    year_matches = [int(y) for y in _YEAR_RE.findall(filename)]
    if not year_matches and text_sample:
        year_matches = [int(y) for y in _YEAR_RE.findall(text_sample[:600])]
    version_year: Optional[int] = max(year_matches) if year_matches else None

    # Special well-known legal year defaults when absent from filename
    if version_year is None and standard == "DPDP Act":
        version_year = 2023
    elif version_year is None and standard == "IT Act":
        version_year = 2000

    lifecycle_status = "ACTIVE"
    if standard and version_year:
        for sup_std, sup_yr in _KNOWN_SUPERSEDED:
            if standard == sup_std and version_year <= sup_yr:
                lifecycle_status = "SUPERSEDED"
                break

    clauses = extract_clause_ids(text_sample, limit=4)
    return {
        "standard": standard,
        "doc_type": detect_doc_type(filename, text_sample),
        "version_year": version_year,
        "lifecycle_status": lifecycle_status,
        "clause_id": clauses[0] if clauses else None,
    }


def extract_cross_references(text: str, exclude: Optional[set] = None, limit: int = 4) -> List[str]:
    """Extract cross-referenced clause/section/rule identifiers for 1-hop expansion."""
    if not text:
        return []
    excl = {e.lower() for e in (exclude or set())}
    refs: List[str] = []
    seen = set()

    # Look especially near cross-reference cue phrases first
    cue_pattern = re.compile(
        r"(?:refer(?:ence|s|ring)?\s+to|see|under|as\s+(?:specified|defined|provided|required)\s+in|"
        r"pursuant\s+to|read\s+with|accordance\s+with|subject\s+to)\s+[^.;\n]{0,80}",
        re.IGNORECASE,
    )
    priority_spans = " ".join(cue_pattern.findall(text))
    for source in (priority_spans, text):
        for cid in extract_clause_ids(source, limit=limit * 2):
            key = cid.lower()
            if key in excl or key in seen:
                continue
            seen.add(key)
            refs.append(cid)
            if len(refs) >= limit:
                return refs
    return refs


# =====================================================================
# 3. Local PII & Secret Redaction Scanner
# =====================================================================
_PII_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    ("API_TOKEN", re.compile(r"\b(?:sk-[A-Za-z0-9\-_]{20,}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)\b"), "[REDACTED_TOKEN]"),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b"), "[REDACTED_AADHAAR]"),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[REDACTED_PAN]"),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("PHONE_IN", re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{9}\b"), "[REDACTED_PHONE]"),
    ("PASSWORD_ASSIGN", re.compile(r"(?i)(password|passwd|pwd|secret)\s*[:=]\s*['\"]?([^\s'\",;]{6,})['\"]?"), r"\1=[REDACTED_SECRET]"),
]


def scan_and_redact_pii(text: str, redact: bool = False) -> Tuple[str, Dict[str, int]]:
    """Detect sensitive PII/secrets locally; mask them when redact=True."""
    counts: Dict[str, int] = {}
    out = text
    for label, pattern, replacement in _PII_PATTERNS:
        matches = pattern.findall(out)
        if matches:
            counts[label] = len(matches)
            if redact:
                out = pattern.sub(replacement, out)
    return out, counts


# =====================================================================
# 4. Safe Read-Only Spreadsheet Tabular Store (Separate SQLite DB)
# =====================================================================
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|REPLACE|BEGIN|COMMIT|ROLLBACK|EXEC|LOAD_EXTENSION)\b",
    re.IGNORECASE,
)


def _slug_table_name(doc_name: str, sheet_name: str) -> str:
    base = f"{Path(doc_name).stem}_{sheet_name}"
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", base).strip("_").lower()
    if not slug or slug[0].isdigit():
        slug = f"tbl_{slug}"
    return slug[:60]


class TabularStore:
    """Stores CSV/TSV/XLSX sheets in an isolated SQLite DB queried strictly read-only."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = Path(db_path or settings.TABULAR_DB_PATH)
        self._ensure_catalog()

    def _connect_rw(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _connect_ro(self) -> sqlite3.Connection:
        uri = f"file:{self.db_path.resolve().as_posix()}?mode=ro"
        return sqlite3.connect(uri, uri=True, timeout=5)

    def _ensure_catalog(self) -> None:
        conn = self._connect_rw()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS _catalog (
                    table_name TEXT PRIMARY KEY,
                    document_name TEXT NOT NULL,
                    relative_path TEXT,
                    sheet_name TEXT,
                    workspace_id TEXT DEFAULT 'baseline',
                    category TEXT DEFAULT 'Other',
                    columns_json TEXT,
                    row_count INTEGER DEFAULT 0
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def ingest_spreadsheet(
        self,
        file_path: Path,
        document_name: str,
        relative_path: str,
        category: str,
        workspace_id: str = "baseline",
    ) -> List[str]:
        import json

        ext = file_path.suffix.lower()
        sheets: Dict[str, pd.DataFrame] = {}

        if ext in (".csv", ".tsv"):
            sep = "\t" if ext == ".tsv" else ","
            df = pd.read_csv(file_path, sep=sep, encoding="utf-8", encoding_errors="replace").dropna(how="all")
            if not df.empty:
                sheets["sheet1"] = df
        elif ext == ".xlsx":
            xls = pd.ExcelFile(file_path)
            try:
                for sname in xls.sheet_names:
                    df = xls.parse(sname).dropna(how="all")
                    if not df.empty:
                        sheets[sname] = df
            finally:
                xls.close()
        else:
            return []

        if not sheets:
            return []

        self._ensure_catalog()
        conn = self._connect_rw()
        created: List[str] = []
        try:
            # Remove prior tables for the same relative_path/doc
            old_rows = conn.execute(
                "SELECT table_name FROM _catalog WHERE document_name = ? AND workspace_id = ?",
                (document_name, workspace_id),
            ).fetchall()
            for (old_tbl,) in old_rows:
                conn.execute(f'DROP TABLE IF EXISTS "{old_tbl}"')
            conn.execute(
                "DELETE FROM _catalog WHERE document_name = ? AND workspace_id = ?",
                (document_name, workspace_id),
            )

            for sname, df in sheets.items():
                tbl = _slug_table_name(document_name, sname)
                # Normalize column names safely
                clean_cols = []
                used = set()
                for idx, col in enumerate(df.columns):
                    c = re.sub(r"[^a-zA-Z0-9]+", "_", str(col).strip()).strip("_").lower() or f"col_{idx + 1}"
                    if c[0].isdigit():
                        c = f"c_{c}"
                    cand = c
                    suffix = 2
                    while cand in used:
                        cand = f"{c}_{suffix}"
                        suffix += 1
                    used.add(cand)
                    clean_cols.append(cand)
                df_copy = df.copy()
                df_copy.columns = clean_cols
                df_copy.to_sql(tbl, conn, if_exists="replace", index=False)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO _catalog
                    (table_name, document_name, relative_path, sheet_name, workspace_id, category, columns_json, row_count)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (tbl, document_name, relative_path, sname, workspace_id, category, json.dumps(clean_cols), len(df_copy)),
                )
                created.append(tbl)
            conn.commit()
        finally:
            conn.close()
        return created

    def list_tables(self, workspace_id: Optional[str] = None) -> List[Dict[str, Any]]:
        import json

        if not self.db_path.exists():
            return []
        self._ensure_catalog()
        conn = self._connect_ro()
        try:
            if workspace_id:
                rows = conn.execute(
                    "SELECT table_name, document_name, relative_path, sheet_name, workspace_id, category, columns_json, row_count "
                    "FROM _catalog WHERE workspace_id = ? OR workspace_id = 'baseline' ORDER BY table_name",
                    (workspace_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT table_name, document_name, relative_path, sheet_name, workspace_id, category, columns_json, row_count "
                    "FROM _catalog ORDER BY table_name"
                ).fetchall()
            return [
                {
                    "table_name": r[0],
                    "document_name": r[1],
                    "relative_path": r[2],
                    "sheet_name": r[3],
                    "workspace_id": r[4],
                    "category": r[5],
                    "columns": json.loads(r[6] or "[]"),
                    "row_count": r[7],
                }
                for r in rows
            ]
        finally:
            conn.close()

    def execute_readonly_sql(self, sql: str, row_limit: int = 100) -> Dict[str, Any]:
        """Run a strictly read-only single SELECT/WITH query against tabular_data.db."""
        cleaned = (sql or "").strip().rstrip(";").strip()
        if not cleaned:
            raise ValueError("SQL query cannot be empty.")
        if ";" in cleaned:
            raise ValueError("Only a single SELECT statement is allowed.")
        if not re.match(r"^(SELECT|WITH)\b", cleaned, re.IGNORECASE):
            raise ValueError("Only read-only SELECT or WITH queries are permitted.")
        if _FORBIDDEN_SQL_RE.search(cleaned):
            raise ValueError("Query contains disallowed SQL keywords.")
        if not self.db_path.exists():
            return {"columns": [], "rows": [], "row_count": 0, "truncated": False}

        conn = self._connect_ro()
        try:
            cur = conn.execute(cleaned)
            cols = [d[0] for d in (cur.description or [])]
            fetched = cur.fetchmany(row_limit + 1)
            truncated = len(fetched) > row_limit
            rows = [list(r) for r in fetched[:row_limit]]
            return {
                "columns": cols,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
            }
        finally:
            conn.close()

    def remove_document(self, document_name: str, workspace_id: Optional[str] = None) -> int:
        if not self.db_path.exists():
            return 0
        self._ensure_catalog()
        conn = self._connect_rw()
        removed = 0
        try:
            if workspace_id:
                rows = conn.execute(
                    "SELECT table_name FROM _catalog WHERE document_name = ? AND workspace_id = ?",
                    (document_name, workspace_id),
                ).fetchall()
                conn.execute(
                    "DELETE FROM _catalog WHERE document_name = ? AND workspace_id = ?",
                    (document_name, workspace_id),
                )
            else:
                rows = conn.execute(
                    "SELECT table_name FROM _catalog WHERE document_name = ?",
                    (document_name,),
                ).fetchall()
                conn.execute("DELETE FROM _catalog WHERE document_name = ?", (document_name,))
            for (tbl,) in rows:
                conn.execute(f'DROP TABLE IF EXISTS "{tbl}"')
                removed += 1
            conn.commit()
        finally:
            conn.close()
        return removed


tabular_store = TabularStore()
