"""Identity Correlation & Name Ranking Engine (`siig/core/correlator.py`).

Normalizes, deduplicates, and clusters candidate names extracted across Stage 1 and Stage 2
platforms (handling case variations, honorifics, initials, and fuzzy matching) and outputs a
ranked `candidate_names` summary scored by cross-source frequency.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Any

from siig.schemas import CandidateNameCluster, Finding

_HONORIFICS_RE = re.compile(
    r"^(?:mr|mrs|ms|miss|dr|prof|er|adv|ca|shri|smt|eng)\.?\s+",
    re.IGNORECASE,
)
_NOISE_NAMES: frozenset[str] = frozenset(
    {
        "unknown",
        "none",
        "null",
        "admin",
        "administrator",
        "user",
        "profile",
        "home",
        "login",
        "sign in",
        "github",
        "gitlab",
        "youtube",
        "reddit",
        "linkedin",
        "facebook",
        "instagram",
        "twitter",
        "x",
        "medium",
        "telegram",
        "gravatar",
        "bluesky",
        "mastodon",
        "docker hub",
        "keybase",
        "hacker news",
        "dev.to",
    }
)


def normalize_candidate_name(raw_name: str) -> str | None:
    """Clean honorifics, extra whitespace, and filter obvious platform/noise strings."""
    if not raw_name or not isinstance(raw_name, str):
        return None
    cleaned = re.sub(r"\s+", " ", raw_name).strip(" ,.-|:\"'")
    cleaned = _HONORIFICS_RE.sub("", cleaned).strip()
    if len(cleaned) < 2 or len(cleaned) > 80:
        return None
    # Reject bare handle/URL strings with no alphabetic chars or clear noise
    if not re.search(r"[A-Za-z]{2,}", cleaned):
        return None
    if cleaned.lower() in _NOISE_NAMES:
        return None
    if cleaned.lower().startswith(("http://", "https://")):
        return None
    return cleaned


def _tokens(name: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9]+", name.lower()) if t]


def names_match(name_a: str, name_b: str) -> bool:
    """Return True when two normalized names represent the same person/entity (case, initials, fuzzy)."""
    la = name_a.lower().strip()
    lb = name_b.lower().strip()
    if la == lb:
        return True

    ta = _tokens(la)
    tb = _tokens(lb)
    if not ta or not tb:
        return False
    if ta == tb:
        return True

    # Initials match: e.g. ['r', 'sharma'] vs ['rahul', 'sharma'] or ['r', 'k', 'sharma'] vs ['rahul', 'kumar', 'sharma']
    if len(ta) == len(tb) and len(ta) >= 2 and ta[-1] == tb[-1]:
        all_compat = True
        for pa, pb in zip(ta[:-1], tb[:-1]):
            if pa == pb:
                continue
            if (len(pa) == 1 and pb.startswith(pa)) or (len(pb) == 1 and pa.startswith(pb)):
                continue
            all_compat = False
            break
        if all_compat:
            return True

    # First + Last match ignoring middle name: ['rahul', 'sharma'] vs ['rahul', 'k', 'sharma']
    if len(ta) >= 2 and len(tb) >= 2 and ta[0] == tb[0] and ta[-1] == tb[-1]:
        return True

    # Fuzzy similarity for minor spelling/spacing variations across multi-char names
    if len(la) >= 6 and len(lb) >= 6:
        ratio = SequenceMatcher(None, la, lb).ratio()
        if ratio >= 0.88:
            return True

    return False


def _source_bucket(finding: Finding) -> str:
    """Normalize source platform label so Stage 1 & Stage 2 of the SAME site count as 1 source."""
    plat = finding.platform.strip()
    for suffix in (" (Stage 2 Meta)", " (search)", " (indexed)"):
        if plat.endswith(suffix):
            plat = plat[: -len(suffix)]
    if finding.metadata.get("source_platform"):
        plat = str(finding.metadata["source_platform"]).strip()
    return plat


def _extract_observations(findings: list[Finding]) -> list[dict[str, Any]]:
    """Collect normalized name observations along with source platform, URL, role, and location."""
    observations: list[dict[str, Any]] = []
    for f in findings:
        if f.exists is not True and f.metadata.get("kind") != "stage2_profile_meta":
            continue
        src = _source_bucket(f)
        meta = f.metadata or {}

        raw_candidates: list[str] = []
        for field_key in ("name", "display_name", "full_name", "fullname", "author_name", "channel_title"):
            val = meta.get(field_key)
            if isinstance(val, str) and val.strip():
                raw_candidates.append(val.strip())
        for list_key in ("candidate_names", "extracted_names", "extracted_businesses"):
            vals = meta.get(list_key)
            if isinstance(vals, list):
                raw_candidates.extend(str(v).strip() for v in vals if isinstance(v, str) and v.strip())

        # Skip generic single-token handles identical to the handle itself unless multi-word / explicit full name
        handle = str(meta.get("handle") or "").strip().lower()
        designations = [str(d) for d in (meta.get("job_titles") or meta.get("extracted_designations") or []) if isinstance(d, str)]
        locations = [str(loc) for loc in (meta.get("locations") or []) if isinstance(loc, str)]
        if isinstance(meta.get("location"), str) and meta["location"].strip():
            locations.append(meta["location"].strip())
        if isinstance(meta.get("current_location"), str) and meta["current_location"].strip():
            locations.append(meta["current_location"].strip())

        for raw in raw_candidates:
            norm = normalize_candidate_name(raw)
            if not norm:
                continue
            if handle and norm.lower() == handle and " " not in norm:
                continue
            observations.append(
                {
                    "name": norm,
                    "source": src,
                    "url": f.url,
                    "designations": designations,
                    "locations": locations,
                    "corroborated": f.corroborated,
                }
            )
    return observations


def _pick_canonical(variants: list[str]) -> str:
    """Prefer full multi-word Title-cased names over abbreviated initials."""
    def _score(v: str) -> tuple[int, int, int]:
        toks = _tokens(v)
        full_tokens = sum(1 for t in toks if len(t) > 1)
        has_title = 1 if v[0].isupper() else 0
        return (full_tokens, len(v), has_title)

    return max(variants, key=_score)


def rank_candidate_names(findings: list[Finding]) -> list[CandidateNameCluster]:
    """Cluster, deduplicate, and rank candidate identity names by cross-source frequency."""
    observations = _extract_observations(findings)
    if not observations:
        return []

    clusters: list[dict[str, Any]] = []
    for obs in observations:
        name = obs["name"]
        matched_cluster: dict[str, Any] | None = None
        for cl in clusters:
            if any(names_match(name, existing) for existing in cl["variants"]):
                matched_cluster = cl
                break

        if matched_cluster is None:
            matched_cluster = {
                "variants": [name],
                "sources": {obs["source"]},
                "urls": {obs["url"]} if obs["url"] else set(),
                "designations": set(obs["designations"]),
                "locations": set(obs["locations"]),
                "any_corroborated": bool(obs["corroborated"]),
            }
            clusters.append(matched_cluster)
        else:
            if name not in matched_cluster["variants"]:
                matched_cluster["variants"].append(name)
            matched_cluster["sources"].add(obs["source"])
            if obs["url"]:
                matched_cluster["urls"].add(obs["url"])
            matched_cluster["designations"].update(obs["designations"])
            matched_cluster["locations"].update(obs["locations"])
            if obs["corroborated"]:
                matched_cluster["any_corroborated"] = True

    ranked: list[CandidateNameCluster] = []
    for cl in clusters:
        src_count = len(cl["sources"])
        canonical = _pick_canonical(cl["variants"])
        if src_count >= 3:
            tier = "High"
            confidence = min(0.98, round(0.75 + 0.06 * src_count, 2))
        elif src_count == 2:
            tier = "Medium"
            confidence = 0.72 if cl["any_corroborated"] else 0.65
        else:
            tier = "Low"
            confidence = 0.52 if cl["any_corroborated"] else 0.38

        ranked.append(
            CandidateNameCluster(
                canonical_name=canonical,
                variants=sorted(set(cl["variants"])),
                sources=sorted(cl["sources"]),
                source_urls=sorted(cl["urls"]),
                designations=sorted(cl["designations"]),
                locations=sorted(cl["locations"]),
                source_count=src_count,
                confidence=confidence,
                tier=tier,  # type: ignore[arg-type]
            )
        )

    ranked.sort(key=lambda c: (-c.source_count, -c.confidence, -len(c.canonical_name), c.canonical_name))
    return ranked
