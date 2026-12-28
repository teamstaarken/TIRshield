"""Native, clean-room phone number parser and Indian telecom prefix engine.

Replaces external phone parsing dependencies with an in-house E.164 normalizer,
regex/length validator, and internal JSON prefix-lookup dataset covering Indian
telecom circles, original carrier allocations, STD landline codes, and VoIP/toll-free ranges.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from siig.schemas import PhoneInfo

_PREFIX_DB_PATH: Path = Path(__file__).resolve().parent.parent / "data" / "india_telecom_prefixes.json"
_CLEAN_SEPARATORS_RE = re.compile(r"[\s().-]+")


@lru_cache(maxsize=1)
def load_prefix_database() -> dict[str, Any]:
    """Load the internal SIIG telecom prefix lookup dataset."""
    return json.loads(_PREFIX_DB_PATH.read_text(encoding="utf-8"))


def _normalize_region(default_region: str) -> str:
    region = (default_region or "IN").strip().upper()
    if len(region) != 2 or not region.isalpha():
        raise ValueError(
            f"Invalid default region code: {default_region!r}. Use ISO-3166 alpha-2 (e.g. 'IN')."
        )
    return region


def _match_country_code(e164_digits: str, countries: dict[str, Any]) -> tuple[str, str] | None:
    """Match the longest known country calling code prefix (1-3 digits)."""
    for length in (3, 2, 1):
        prefix = e164_digits[:length]
        if prefix in countries:
            return prefix, e164_digits[length:]
    return None


def _lookup_india_details(national_digits: str, db: dict[str, Any]) -> tuple[str, str | None, str | None]:
    """Resolve line_type, telecom circle/location, and original carrier for +91 numbers."""
    mobile_table: dict[str, dict[str, str]] = db.get("india_mobile_prefixes", {})
    std_table: dict[str, dict[str, str]] = db.get("india_std_codes", {})

    # 1. Special VoIP / Toll-free / Shared-cost prefixes (e.g. 1800, 1860, 140, 160, 600)
    for prefix_len in (4, 3):
        p = national_digits[:prefix_len]
        if p in mobile_table and mobile_table[p].get("line_type") != "MOBILE":
            entry = mobile_table[p]
            return entry["line_type"], entry.get("circle"), entry.get("carrier")

    # 2. Exact 4-digit Indian mobile series (e.g. 9820, 9823, 9845)
    if len(national_digits) == 10 and national_digits[0] in {"6", "7", "8", "9"}:
        p4 = national_digits[:4]
        if p4 in mobile_table:
            entry = mobile_table[p4]
            return entry.get("line_type", "MOBILE"), entry.get("circle"), entry.get("carrier")

    # 3. Landline STD codes (e.g. 080-22223333, 079-26301234, 022-22661234, 011-23456789)
    if len(national_digits) == 10:
        for std_len in (3, 2):
            std = national_digits[:std_len]
            sub_start = national_digits[std_len]
            if std in std_table and sub_start in {"2", "3", "4", "5"}:
                entry = std_table[std]
                return "FIXED_LINE", entry.get("circle"), entry.get("carrier")

    # 4. Remaining 10-digit Indian mobile numbers (6xxx, 7xxx, 8xxx, 9xxx)
    if len(national_digits) == 10 and national_digits[0] in {"6", "7", "8", "9"}:
        for prefix_len in (3, 2):
            p = national_digits[:prefix_len]
            if p in mobile_table:
                entry = mobile_table[p]
                return entry.get("line_type", "MOBILE"), entry.get("circle"), entry.get("carrier")
        return "MOBILE", "India", "Allocated Mobile Series"

    # 5. Generic fixed-line fallback for 10-digit numbers starting 1-5
    if len(national_digits) == 10 and national_digits[0] in {"1", "2", "3", "4", "5"}:
        for std_len in (3, 2):
            std = national_digits[:std_len]
            if std in std_table:
                entry = std_table[std]
                return "FIXED_LINE", entry.get("circle"), entry.get("carrier")
        return "FIXED_LINE", "India (STD Landline)", "BSNL / Regional Fixed-Line"

    return "UNKNOWN", "India", None


def _format_international(country_code: str, national_digits: str) -> str:
    if country_code == "91" and len(national_digits) == 10:
        return f"+91 {national_digits[:5]} {national_digits[5:]}"
    if country_code == "1" and len(national_digits) == 10:
        return f"+1 {national_digits[:3]}-{national_digits[3:6]}-{national_digits[6:]}"
    if len(national_digits) >= 8:
        mid = len(national_digits) // 2
        return f"+{country_code} {national_digits[:mid]} {national_digits[mid:]}"
    return f"+{country_code} {national_digits}"


def _format_national(country_code: str, national_digits: str) -> str:
    if country_code == "91" and len(national_digits) == 10:
        return f"0{national_digits[:5]} {national_digits[5:]}"
    if country_code == "1" and len(national_digits) == 10:
        return f"({national_digits[:3]}) {national_digits[3:6]}-{national_digits[6:]}"
    return national_digits


def _format_rfc3966(country_code: str, national_digits: str) -> str:
    if country_code == "91" and len(national_digits) == 10:
        return f"tel:+91-{national_digits[:5]}-{national_digits[5:]}"
    return f"tel:+{country_code}-{national_digits}"


def parse_and_normalize_phone(raw_phone: str, default_region: str = "IN") -> PhoneInfo:
    """Parse, validate, and enrich a phone number natively without external phone libraries."""
    if not raw_phone or not raw_phone.strip():
        raise ValueError("Phone number cannot be empty.")

    region = _normalize_region(default_region)
    raw_stripped = raw_phone.strip()

    if re.search(r"[A-Za-z]", raw_stripped):
        raise ValueError(f"Invalid phone number (unexpected letters): {raw_phone!r}")

    compact = _CLEAN_SEPARATORS_RE.sub("", raw_stripped)
    if compact.startswith("00"):
        compact = "+" + compact[2:]

    db = load_prefix_database()
    countries: dict[str, Any] = db.get("countries", {})
    region_to_cc: dict[str, str] = db.get("region_to_cc", {})

    has_plus = compact.startswith("+")
    digits_only = compact[1:] if has_plus else compact
    if not digits_only.isdigit():
        raise ValueError(f"Invalid phone number characters: {raw_phone!r}")

    country_code: str
    national_digits: str

    if has_plus:
        matched = _match_country_code(digits_only, countries)
        if matched is not None:
            country_code, national_digits = matched
        else:
            # Generic E.164 fallback for unmapped countries (1-3 digit CC + >= 6 subscriber digits)
            if not (7 <= len(digits_only) <= 15):
                raise ValueError(f"Phone number out of E.164 length bounds (7-15 digits): {raw_phone!r}")
            country_code = digits_only[:2]
            national_digits = digits_only[2:]
    else:
        default_cc = region_to_cc.get(region)
        if not default_cc:
            raise ValueError(f"Unsupported default region {region!r} without explicit '+' country code.")

        # Strip national trunk prefix '0' (e.g. '09820012345' -> '9820012345')
        if digits_only.startswith("0") and len(digits_only) >= 9:
            digits_only = digits_only.lstrip("0")

        cc_meta = countries.get(default_cc, {})
        max_nat = int(cc_meta.get("max_len", 10))
        min_nat = int(cc_meta.get("min_len", 8))

        # Support bare international inputs like '919820012345' without '+'
        if (
            digits_only.startswith(default_cc)
            and len(digits_only) > max_nat
            and min_nat <= (len(digits_only) - len(default_cc)) <= max_nat
        ):
            country_code = default_cc
            national_digits = digits_only[len(default_cc) :]
        else:
            country_code = default_cc
            national_digits = digits_only

    # Validate length & structure
    total_e164_len = len(country_code) + len(national_digits)
    if total_e164_len < 7 or total_e164_len > 15:
        raise ValueError(f"Phone number fails E.164 length constraints: {raw_phone!r}")

    country_meta = countries.get(country_code)
    is_possible = True
    is_valid = True
    detected_region: str | None = None
    location_text: str | None = None
    carrier_text: str | None = None
    line_type = "UNKNOWN"
    timezones: list[str] = []

    if country_meta is not None:
        min_len = int(country_meta.get("min_len", 7))
        max_len = int(country_meta.get("max_len", 12))
        if not (min_len <= len(national_digits) <= max_len):
            raise ValueError(
                f"Phone number length {len(national_digits)} invalid for +{country_code} "
                f"(expected {min_len}-{max_len} digits): {raw_phone!r}"
            )
        detected_region = country_meta.get("region")
        location_text = country_meta.get("name")
        timezones = list(country_meta.get("timezones") or [])

        if country_code == "91":
            line_type, circle, orig_carrier = _lookup_india_details(national_digits, db)
            if circle:
                location_text = circle
            carrier_text = orig_carrier
            if len(national_digits) == 10 and line_type == "UNKNOWN":
                is_valid = False
                raise ValueError(
                    f"Invalid Indian +91 numbering series for 10-digit number: {raw_phone!r}"
                )
        else:
            mob_prefixes = tuple(country_meta.get("mobile_prefixes") or ())
            if mob_prefixes and any(national_digits.startswith(p) for p in mob_prefixes):
                line_type = "MOBILE"
            else:
                line_type = str(country_meta.get("default_type") or "FIXED_LINE_OR_MOBILE")

    e164 = f"+{country_code}{national_digits}"
    return PhoneInfo(
        raw=raw_stripped,
        e164=e164,
        international=_format_international(country_code, national_digits),
        national=_format_national(country_code, national_digits),
        rfc3966=_format_rfc3966(country_code, national_digits),
        country_code=country_code,
        national_number=national_digits,
        region_code=detected_region,
        location=location_text,
        carrier=carrier_text,
        timezones=timezones,
        line_type=line_type,
        is_valid=is_valid,
        is_possible=is_possible,
    )
