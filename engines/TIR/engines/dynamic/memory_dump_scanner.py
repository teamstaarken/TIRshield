"""Opt-in redacted runtime memory-dump scanner for Android dynamic assessments (VPA-A-001/002/005)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List

from core.models import AnalysisType, CheckStatus, Finding, Severity
from core.security import redact_sensitive_text

_MEMORY_PATTERNS: list[tuple[str, str, Severity, str, re.Pattern[str]]] = [
    (
        "AND-STOR-09",
        "JWT Bearer Token Exposed in Runtime Memory Dump",
        Severity.CRITICAL,
        "CWE-922",
        re.compile(r"(?i)(?:authorization:\s*bearer\s+|bearer\s+)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    (
        "AND-STOR-10",
        "Plaintext Credential Fields Exposed in Runtime Memory Dump",
        Severity.HIGH,
        "CWE-316",
        re.compile(r'(?i)"?(?:password|passwd|pwd)"?\s*[:=]\s*"?[^"\s,;}{]{4,}"?'),
    ),
    (
        "AND-RESL-07",
        "Authentication Endpoint URLs Exposed in Runtime Memory Dump",
        Severity.MEDIUM,
        "CWE-200",
        re.compile(r"(?i)https?://[a-z0-9.\-:/]+/(?:authenticate|gettoken|oauth/token|login|signin)"),
    ),
]


def scan_memory_dump_file(dump_path: Path, *, opt_in: bool = False) -> List[Finding]:
    """Scan an operator-supplied process memory dump offline with strict secret redaction."""
    if not opt_in or not dump_path.exists() or not dump_path.is_file():
        return []
    raw = dump_path.read_bytes()[: 50 * 1024 * 1024]
    text = raw.decode("latin-1", errors="ignore")
    findings: List[Finding] = []
    for check_id, title, sev, cwe, pattern in _MEMORY_PATTERNS:
        m = pattern.search(text)
        if not m:
            continue
        snippet = redact_sensitive_text(m.group(0)[:120])
        snippet = re.sub(
            r'(?i)("?(?:password|passwd|pwd)"?\s*[:=]\s*"?)[^"\s,;}{]+',
            r"\1[REDACTED]",
            snippet,
        )
        findings.append(
            Finding(
                check_id=check_id,
                title=title,
                category="MASVS-STORAGE",
                tab_index=2,
                severity=sev,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.DYNAMIC,
                cwe_id=cwe,
                description=f"Pattern matched inside supplied memory dump '{dump_path.name}' (sensitive values redacted).",
                evidence=f"Source: {dump_path.name}\nRedacted match: {snippet}",
                remediation="Zero sensitive buffers/passwords in memory immediately after use, shorten token lifetimes, and revoke tokens on logout.",
            )
        )
    return findings
