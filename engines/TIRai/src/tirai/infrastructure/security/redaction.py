"""Deterministic secret, PII, and synthetic-canary redaction pipeline (D11 enhanced)."""

import re
from collections.abc import Iterable
from typing import Any

from tirai.ports.security import RedactionResult

# Ordered from most specific token/secret shapes to PII and generic key=value assignments.
_DEFAULT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{12,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{16,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\b"),
    ),
    ("bearer_token", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)((?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret)"
            r"\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})"
        ),
    ),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    # D11: PII patterns
    ("us_ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    (
        "phone_number",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)"),
    ),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
)

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "auth_token",
        "client_secret",
        "password",
        "secret",
        "x-api-key",
        "bearer",
        "ssn",
        "card_number",
        "iban",
    }
)


def luhn_is_valid(digits: str) -> bool:
    """Validate payment card digit strings with the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


class DefaultRedactor:
    """Deterministic pattern, PII, and synthetic-canary redactor for logs, DB, and reports."""

    def __init__(
        self,
        profile_name: str = "default-v2",
        extra_patterns: Iterable[tuple[str, str]] | None = None,
        canaries: dict[str, str] | None = None,
        enable_pii: bool = True,
    ) -> None:
        self.profile_name = profile_name
        self._enable_pii = enable_pii
        self._canaries: dict[str, str] = {}
        if canaries:
            for label, value in canaries.items():
                self.register_canary(label, value)

        patterns: list[tuple[str, re.Pattern[str]]] = []
        pii_names = {"us_ssn", "email_address", "phone_number", "iban"}
        for name, pat in _DEFAULT_PATTERNS:
            if not enable_pii and name in pii_names:
                continue
            patterns.append((name, pat))
        if extra_patterns:
            for category, regex in extra_patterns:
                patterns.append((category, re.compile(regex)))
        self._patterns = tuple(patterns)

    def register_canary(self, label: str, value: str) -> None:
        """Register an exact synthetic canary marker so it is redacted out of persisted excerpts."""
        clean_label = re.sub(r"[^A-Za-z0-9_]+", "_", label.strip()).upper() or "MARKER"
        if value:
            self._canaries[clean_label] = value

    def canary_labels(self) -> list[str]:
        return sorted(self._canaries)

    def redact_text(self, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(
                redacted_text=text,
                redaction_profile=self.profile_name,
                replacement_count=0,
                categories_hit=(),
            )
        output = text
        total_replacements = 0
        hits: list[str] = []

        # 1. Exact registered synthetic canaries first.
        for label, value in sorted(self._canaries.items(), key=lambda kv: -len(kv[1])):
            count = output.count(value)
            if count > 0:
                output = output.replace(value, f"[REDACTED:CANARY_{label}]")
                total_replacements += count
                hits.append(f"canary:{label.lower()}")

        # 2. Secrets & PII regex patterns.
        for category, pattern in self._patterns:
            marker = f"[REDACTED:{category.upper()}]"
            if category in ("bearer_token", "credential_assignment"):
                output, count = pattern.subn(rf"\1{marker}", output)
            else:
                output, count = pattern.subn(marker, output)
            if count > 0:
                total_replacements += count
                hits.append(category)

        # 3. Luhn-validated payment card numbers (avoids false positives on numeric IDs).
        if self._enable_pii:
            card_hits = 0

            def _replace_card(match: re.Match[str]) -> str:
                nonlocal card_hits
                raw = match.group(0)
                digits = re.sub(r"\D", "", raw)
                if luhn_is_valid(digits):
                    card_hits += 1
                    return "[REDACTED:PAYMENT_CARD]"
                return raw

            output = _CARD_CANDIDATE_RE.sub(_replace_card, output)
            if card_hits > 0:
                total_replacements += card_hits
                hits.append("payment_card")

        return RedactionResult(
            redacted_text=output,
            redaction_profile=self.profile_name,
            replacement_count=total_replacements,
            categories_hit=tuple(hits),
        )

    def redact_mapping(self, data: dict[str, Any]) -> tuple[dict[str, Any], int]:
        total = 0
        result: dict[str, Any] = {}
        for key, value in data.items():
            if key.lower() in _SENSITIVE_KEY_NAMES and value not in (None, ""):
                result[key] = "[REDACTED:SENSITIVE_FIELD]"
                total += 1
            else:
                redacted_value, count = self._redact_value(value)
                result[key] = redacted_value
                total += count
        return result, total

    def _redact_value(self, value: Any) -> tuple[Any, int]:
        if isinstance(value, str):
            res = self.redact_text(value)
            return res.redacted_text, res.replacement_count
        if isinstance(value, dict):
            return self.redact_mapping(value)
        if isinstance(value, list):
            items: list[Any] = []
            total = 0
            for item in value:
                redacted, count = self._redact_value(item)
                items.append(redacted)
                total += count
            return items, total
        return value, 0
