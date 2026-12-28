"""In-house SIIG core modules (zero external phone-library or GPL dependencies)."""

from siig.core.correlator import names_match, normalize_candidate_name, rank_candidate_names
from siig.core.phone_parser import parse_and_normalize_phone

__all__ = [
    "names_match",
    "normalize_candidate_name",
    "parse_and_normalize_phone",
    "rank_candidate_names",
]
