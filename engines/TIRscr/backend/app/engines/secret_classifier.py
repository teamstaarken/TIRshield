"""Context-aware secret classification following the P0 detection flow:
Credential identifier -> Inspect assigned value -> Identify literal/reference
-> Check context -> Calculate confidence -> Generate finding if justified.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Optional

from app.schemas.finding import Confidence, Severity, ValidationStatus

_HIGH_CONFIDENCE_PREFIXES: tuple[tuple[str, re.Pattern, str], ...] = (
    ("Hardcoded AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CWE-798"),
    ("GitHub Personal Access Token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"), "CWE-798"),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"), "CWE-798"),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "CWE-798"),
    ("Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "CWE-321"),
)

_CRED_ASSIGN_RE = re.compile(
    r"""(?i)\b([a-z0-9_.\-]*(?:password|passwd|pwd|api[_-]?key|jwt[_-]?secret|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|secret))\s*[:=]\s*(.+)$"""
)
_QUOTED_LIT_RE = re.compile(r"""^(['"])([^'"\r\n]{4,})\1""")
_ENV_REF_RE = re.compile(
    r"""(?i)\b(?:os\.environ(?:\.get)?|os\.getenv|process\.env|System\.getenv|os\.Getenv|\$_ENV|\$_SERVER|env\(|config\.get|settings\.)"""
)
_SECRET_MGR_RE = re.compile(
    r"""(?i)(?:vault://|secretsmanager|aws_ssm|get_secret_value|KeyVault|SecretClient|kms\.decrypt|gcp_secret|secretmanager)"""
)
_USER_INPUT_RE = re.compile(
    r"""(?i)\b(?:request\.|req\.(?:body|query|params|headers)|getParameter|r\.FormValue|input\(|sys\.argv|\$_(?:GET|POST|REQUEST))"""
)
_SQL_LINE_RE = re.compile(r"""(?i)\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|WHERE)\b""")
_TEMPLATE_VAL_RE = re.compile(r"""(?:\$\{[^}]+\}|\{[^}]+\}|%\([^)]+\)s|%s|\?|:[a-z_]+)""", re.IGNORECASE)
_PLACEHOLDER_VAL_RE = re.compile(
    r"""(?i)^(?:your[_-]|change[_-]?me|replace[_-]?me|example|sample|dummy|placeholder|todo|xxx+|\*{3,}|<[^>]+>|none|null|true|false|test[_-]?(?:secret|key|pass|token)|dev[_-]?secret|fake[_-]|mock[_-])"""
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class SecretClassification:
    classification: str  # hardcoded_literal | provider_key | placeholder_value
    title: str
    cwe: str
    severity: Severity
    confidence: Confidence
    validation_status: ValidationStatus
    matched_text: str
    entropy: float
    rationale: str


def classify_secret_line(line: str, file_name: str = "") -> Optional[SecretClassification]:
    """Return a SecretClassification if a line justifies a finding, else None."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", "//", "/*", "*", "--")):
        return None

    # 1. Known high-confidence provider secret prefixes / private keys always flag
    for label, pat, cwe in _HIGH_CONFIDENCE_PREFIXES:
        m = pat.search(line)
        if m:
            raw = m.group(0)
            ent = round(shannon_entropy(raw), 2)
            return SecretClassification(
                classification="provider_key",
                title=label,
                cwe=cwe,
                severity=Severity.CRITICAL if cwe == "CWE-321" else Severity.HIGH,
                confidence=Confidence.HIGH,
                validation_status=ValidationStatus.CONFIRMED if ent >= 3.0 or cwe == "CWE-321" else ValidationStatus.POTENTIAL,
                matched_text=raw,
                entropy=ent,
                rationale=f"Matched high-confidence provider/key signature ({label}; entropy={ent}).",
            )

    # 2. Skip SQL query lines (password='...' in SQL is SQLi/query logic, not a hardcoded secret)
    if _SQL_LINE_RE.search(line) and (
        "{" in line or "${" in line or "%s" in line or "?" in line or "+" in line or _USER_INPUT_RE.search(line)
    ):
        return None

    m_assign = _CRED_ASSIGN_RE.search(line)
    if not m_assign:
        return None

    ident = m_assign.group(1)
    rhs = m_assign.group(2).strip()

    # 3. Skip env var, secret manager, or user-input references
    if _ENV_REF_RE.search(rhs) or _SECRET_MGR_RE.search(rhs) or _USER_INPUT_RE.search(rhs):
        return None

    # 4. Require an actual string literal on the right-hand side (ignore variable names like password = user_pw)
    m_lit = _QUOTED_LIT_RE.match(rhs)
    if not m_lit:
        return None
    lit_val = m_lit.group(2).strip()

    # 5. Skip template interpolation placeholders, SQL clauses, or URLs/field names
    if _TEMPLATE_VAL_RE.search(lit_val):
        return None
    if _SQL_LINE_RE.search(lit_val):
        return None
    if lit_val.lower() in {"password", "passwd", "secret", "api_key", "token", "bearer", "utf-8", "string", "text", "hidden"}:
        return None
    # Skip unquoted-style schema/JSON field descriptors & bare paths
    if lit_val.startswith(("/", "./", "../", "http://", "https://")) and "://" in lit_val and "@" not in lit_val:
        return None

    ent = round(shannon_entropy(lit_val), 2)
    is_placeholder = bool(_PLACEHOLDER_VAL_RE.search(lit_val)) or len(set(lit_val)) <= 2
    is_test_file = any(tok in file_name.lower() for tok in ("test_", "_test.", ".spec.", "fixture", "example"))

    if is_placeholder:
        return SecretClassification(
            classification="placeholder_value",
            title="Placeholder / Example Credential Assignment",
            cwe="CWE-798",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            validation_status=ValidationStatus.REQUIRES_REVIEW,
            matched_text=m_assign.group(0),
            entropy=ent,
            rationale=(
                f"Static placeholder-like literal assigned to '{ident}' (entropy={ent}). "
                "Verify it is never left active in production deployments."
            ),
        )

    # Actual hardcoded literal secret
    if ent >= 3.5 and len(lit_val) >= 16 and not is_test_file:
        sev = Severity.HIGH
        conf = Confidence.HIGH
        vstatus = ValidationStatus.POTENTIAL
        rationale = f"High-entropy literal ({ent}, len={len(lit_val)}) assigned to credential identifier '{ident}'."
    elif is_test_file:
        sev = Severity.LOW
        conf = Confidence.LOW
        vstatus = ValidationStatus.REQUIRES_REVIEW
        rationale = f"Hardcoded literal assigned to '{ident}' inside a test/example file (entropy={ent}); verify not reused in production."
    else:
        sev = Severity.MEDIUM if len(lit_val) < 12 else Severity.HIGH
        conf = Confidence.MEDIUM
        vstatus = ValidationStatus.POTENTIAL
        rationale = f"Static string literal (len={len(lit_val)}, entropy={ent}) assigned directly to credential identifier '{ident}'."

    return SecretClassification(
        classification="hardcoded_literal",
        title="Hardcoded Password / Secret Assignment",
        cwe="CWE-798",
        severity=sev,
        confidence=conf,
        validation_status=vstatus,
        matched_text=m_assign.group(0),
        entropy=ent,
        rationale=rationale,
    )
