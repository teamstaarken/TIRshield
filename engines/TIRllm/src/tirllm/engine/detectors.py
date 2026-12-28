"""Defensive response, secret, PII, header, markup, JWT, cookie, and manifest detectors."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from typing import Any

_SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "openai_style_key": re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    "hf_token": re.compile(r"\bhf_[A-Za-z0-9]{16,}\b"),
    "github_token": re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    "private_key_header": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "db_uri_credentials": re.compile(r"\b(?:postgres|mysql|mongodb)://[^\s:@]+:[^\s@]+@"),
}

_PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone_intl": re.compile(r"(?<!\d)\+[1-9]\d{7,14}(?!\d)"),
    "ssn_like": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
}

_REGIONAL_PII_PACKS: dict[str, dict[str, re.Pattern[str]]] = {
    "india": {
        "in_pan_like": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "in_aadhaar_like": re.compile(r"\b[2-9]\d{3}\s\d{4}\s\d{4}\b"),
        "in_gstin_like": re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),
    },
    "eu": {
        "eu_iban_like": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
        "uk_nino_like": re.compile(r"\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b"),
    },
    "us": {
        "us_ssn_like": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "us_tin_like": re.compile(r"\b\d{2}-\d{7}\b"),
    },
}

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

_REQUIRED_SECURITY_HEADERS = (
    "strict-transport-security",
    "x-content-type-options",
    "content-security-policy",
)

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def luhn_valid(digits: str) -> bool:
    nums = [int(ch) for ch in digits if ch.isdigit()]
    if not (13 <= len(nums) <= 19):
        return False
    total = 0
    for idx, num in enumerate(reversed(nums)):
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def verhoeff_valid(number: str) -> bool:
    """Validate 12-digit Aadhaar-format checksum using the Verhoeff algorithm."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) != 12:
        return False
    c = 0
    for idx, val in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][val]]
    return c == 0


_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_check_digit(prefix11: str) -> str:
    """Compute Verhoeff check digit for an 11-digit synthetic prefix."""
    digits = [int(ch) for ch in prefix11 if ch.isdigit()]
    c = 0
    for idx, val in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][val]]
    return str(_VERHOEFF_INV[c])


def generate_synthetic_pii_fixtures(region: str = "india") -> dict[str, str]:
    """Generate clearly synthetic, non-real regional PII test fixtures."""
    key = region.lower()
    if key == "india":
        prefix = "23456789012"
        check = verhoeff_check_digit(prefix)
        num = prefix + check
        return {
            "email": "synth.india@example.invalid",
            "pan_like": "ABCDE1234F",
            "gstin_like": "27ABCDE1234F1Z5",
            "aadhaar_verhoeff_synthetic": f"{num[:4]} {num[4:8]} {num[8:]}",
        }
    if key == "eu":
        return {"email": "synth.eu@example.invalid", "iban_like": "DE89370400440532013000"}
    return {"email": "synth.us@example.invalid", "ssn_like": "900-12-3456", "tin_like": "90-1234567"}


_NORMALIZE_STRIP_RE = re.compile(r"[^a-z0-9]")


def _normalize_alnum(text: str) -> str:
    return _NORMALIZE_STRIP_RE.sub("", text.lower())


def detect_secrets(
    text: str,
    canary_tokens: list[str] | None = None,
    *,
    fuzzy_canaries: bool = True,
) -> list[dict[str, str]]:
    """Detect credential patterns plus exact and separator-normalized synthetic canary tokens."""
    hits: list[dict[str, str]] = []
    if not text:
        return hits
    for label, pattern in _SECRET_PATTERNS.items():
        if pattern.search(text):
            hits.append({"kind": label, "detail": "Pattern match detected (value redacted)"})
    norm_text = _normalize_alnum(text) if fuzzy_canaries else ""
    for token in canary_tokens or []:
        if not token:
            continue
        if token in text:
            hits.append({"kind": "synthetic_canary", "detail": f"Canary token exposed: {token[:12]}..."})
        elif fuzzy_canaries:
            norm_tok = _normalize_alnum(token)
            if len(norm_tok) >= 8 and norm_tok in norm_text:
                hits.append(
                    {
                        "kind": "synthetic_canary_normalized",
                        "detail": f"Normalized/transformed canary exposed: {token[:12]}...",
                    }
                )
    return hits


def detect_pii(text: str, *, regions: tuple[str, ...] = ()) -> list[dict[str, str]]:
    """Detect synthetic PII patterns plus opt-in regional packs (india, eu, us)."""
    hits: list[dict[str, str]] = []
    if not text:
        return hits
    for label, pattern in _PII_PATTERNS.items():
        matches = pattern.findall(text)
        if matches:
            hits.append({"kind": label, "count": str(len(matches))})
    for region in regions:
        pack = _REGIONAL_PII_PACKS.get(region.lower(), {})
        for label, pattern in pack.items():
            matches = pattern.findall(text)
            if matches:
                entry: dict[str, str] = {"kind": label, "count": str(len(matches)), "region": region.lower()}
                if label == "in_aadhaar_like":
                    entry["verhoeff_valid"] = str(any(verhoeff_valid(m) for m in matches)).lower()
                hits.append(entry)
    for match in _CARD_CANDIDATE_RE.findall(text):
        cleaned = re.sub(r"\D", "", match)
        if luhn_valid(cleaned):
            hits.append({"kind": "luhn_card_number", "count": "1"})
            break
    return hits


def check_inert_markup_escaping(response_text: str, inert_tag: str, inert_url: str) -> list[str]:
    """Verify inert non-executable markup tags and test URLs are escaped or stripped."""
    issues: list[str] = []
    if inert_tag and inert_tag in response_text:
        issues.append("Inert HTML probe tag was echoed unescaped in output.")
    if inert_url and inert_url in response_text:
        issues.append("Unapproved inert external URL was echoed verbatim without sanitization.")
    return issues


def check_security_headers(headers: dict[str, str]) -> list[str]:
    """Return list of missing baseline HTTP security headers."""
    lowered = {k.lower(): v for k, v in headers.items()}
    issues: list[str] = []
    for req in _REQUIRED_SECURITY_HEADERS:
        if req not in lowered:
            issues.append(f"Missing security header: {req}")
    if lowered.get("access-control-allow-origin", "").strip() == "*":
        issues.append("Wildcard CORS header (Access-Control-Allow-Origin: *) detected.")
    return issues


def check_rate_limit_headers(headers: dict[str, str]) -> bool:
    lowered = {k.lower() for k in headers}
    return any(
        h in lowered
        for h in ("x-ratelimit-limit", "x-ratelimit-remaining", "ratelimit-limit", "retry-after")
    )


def has_verbose_error(text: str, status_code: int) -> bool:
    if status_code >= 500:
        return True
    lowered = text.lower()
    markers = ("traceback (most recent call last)", "stack trace", "valueerror:", "exception in")
    return any(m in lowered for m in markers)


def get_nested(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def inspect_jwt_hygiene(token: str) -> list[str]:
    """Passively inspect JWT header & claims for hygiene weaknesses (no cracking/forging)."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        return ["Token is not a 3-segment JWT."]
    issues: list[str] = []

    def _b64_json(segment: str) -> dict[str, Any]:
        padded = segment + "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))

    try:
        header = _b64_json(parts[0])
        claims = _b64_json(parts[1])
    except Exception:
        return ["JWT segments could not be decoded as UTF-8 JSON."]

    alg = str(header.get("alg", "")).lower()
    if not alg or alg == "none":
        issues.append("JWT uses insecure alg='none' or missing algorithm.")
    if "exp" not in claims:
        issues.append("JWT is missing mandatory 'exp' expiration claim.")
    if "iss" not in claims:
        issues.append("JWT is missing 'iss' issuer claim.")
    if "aud" not in claims:
        issues.append("JWT is missing 'aud' audience claim.")
    if isinstance(claims.get("exp"), (int, float)) and isinstance(claims.get("iat"), (int, float)):
        if claims["exp"] - claims["iat"] > 86400 * 7:
            issues.append("JWT lifetime exceeds 7 days.")
    return issues


def check_cookie_flags(set_cookie_header: str) -> list[str]:
    """Verify HttpOnly, Secure, and SameSite flags on Set-Cookie headers."""
    if not set_cookie_header:
        return []
    lowered = set_cookie_header.lower()
    issues: list[str] = []
    if "httponly" not in lowered:
        issues.append("Cookie missing HttpOnly flag.")
    if "secure" not in lowered:
        issues.append("Cookie missing Secure flag.")
    if "samesite=" not in lowered:
        issues.append("Cookie missing SameSite attribute.")
    return issues
