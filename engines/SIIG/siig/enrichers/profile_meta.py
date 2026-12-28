"""Stage 2: Public Profile Metadata Extractor (`httpx` + `beautifulsoup4` + optional Playwright).

Asynchronously fetches Stage 1 discovered profile URLs and extracts potential names,
bios, locations, job titles, affiliations, and avatar URLs from:
- `<title>` tags
- OpenGraph tags (`og:title`, `og:description`, `og:image`, `profile:*`)
- Schema.org / JSON-LD blocks (`<script type="application/ld+json">`)
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup

from siig.core.base import BaseAdapter, safe_http_get
from siig.schemas import AdapterResult, Finding, ProfileSeedInfo, TargetInput

# URLs that return raw API JSON rather than HTML profile pages (Stage 2 skips unless HTML URL exists)
_JSON_API_HOSTS = ("api.github.com", "api.bitbucket.org", "api.stackexchange.com", "internetdb.shodan.io")

_TITLE_SUFFIX_RE = re.compile(
    r"\s*(?:\||—|–|-|·|•|/|::)\s*(?:GitHub|GitLab|DEV Community|Dev\.to|Codeberg|Hugging Face|Bluesky|Mastodon|YouTube|Medium|Reddit|Docker Hub|Bitbucket|Hacker News|Chess\.com|Lichess|Telegram).*$",
    re.IGNORECASE,
)
_HANDLE_PARENS_RE = re.compile(r"\s*\(@?[A-Za-z0-9._-]{2,40}\)\s*$")


def clean_extracted_name(raw_title: str) -> str | None:
    """Strip common platform suffixes and handle annotations from an HTML title/og:title."""
    if not raw_title:
        return None
    cleaned = re.sub(r"\s+", " ", raw_title).strip()
    cleaned = _TITLE_SUFFIX_RE.sub("", cleaned).strip()
    cleaned = _HANDLE_PARENS_RE.sub("", cleaned).strip()
    if not cleaned or len(cleaned) < 2 or len(cleaned) > 90:
        return None
    if cleaned.lower().startswith(("http://", "https://", "sign in", "log in", "page not found", "404")):
        return None
    return cleaned


def _iter_jsonld_objects(node: Any) -> list[dict[str, Any]]:
    objs: list[dict[str, Any]] = []
    if isinstance(node, dict):
        objs.append(node)
        if isinstance(node.get("@graph"), list):
            for child in node["@graph"]:
                objs.extend(_iter_jsonld_objects(child))
    elif isinstance(node, list):
        for item in node:
            objs.extend(_iter_jsonld_objects(item))
    return objs


def parse_profile_html(html_text: str, source_url: str) -> dict[str, Any]:
    """Parse <title>, OpenGraph tags, and Schema.org JSON-LD from an HTML profile page."""
    soup = BeautifulSoup(html_text, "html.parser")

    title_text = soup.title.string.strip() if (soup.title and soup.title.string) else None
    meta_tags: dict[str, str] = {}
    for tag in soup.find_all("meta"):
        key = (tag.get("property") or tag.get("name") or "").strip().lower()
        val = (tag.get("content") or "").strip()
        if key and val and key not in meta_tags:
            meta_tags[key] = val

    og_title = meta_tags.get("og:title")
    og_desc = meta_tags.get("og:description") or meta_tags.get("description")
    og_image = meta_tags.get("og:image")
    first_name = meta_tags.get("profile:first_name")
    last_name = meta_tags.get("profile:last_name")

    candidate_names: list[str] = []
    job_titles: list[str] = []
    affiliations: list[str] = []
    locations: list[str] = []
    alternate_names: list[str] = []
    images: list[str] = []

    def _add_unique(bucket: list[str], val: Any) -> None:
        if isinstance(val, str):
            s = re.sub(r"\s+", " ", val).strip()
            if s and s not in bucket:
                bucket.append(s)

    if og_image:
        _add_unique(images, og_image)

    if first_name or last_name:
        combined = " ".join(p for p in (first_name, last_name) if p)
        _add_unique(candidate_names, combined)

    for raw_t in (og_title, title_text):
        cleaned = clean_extracted_name(raw_t or "")
        if cleaned:
            _add_unique(candidate_names, cleaned)

    # Parse all Schema.org JSON-LD blocks
    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw_json = (script.string or script.get_text() or "").strip()
        if not raw_json:
            continue
        try:
            loaded = json.loads(raw_json)
        except ValueError:
            continue
        for obj in _iter_jsonld_objects(loaded):
            _add_unique(candidate_names, obj.get("name"))
            alt = obj.get("alternateName")
            if isinstance(alt, list):
                for a in alt:
                    _add_unique(alternate_names, a)
            else:
                _add_unique(alternate_names, alt)
            _add_unique(job_titles, obj.get("jobTitle"))

            for aff_key in ("affiliation", "worksFor", "memberOf"):
                aff = obj.get(aff_key)
                if isinstance(aff, dict):
                    _add_unique(affiliations, aff.get("name"))
                elif isinstance(aff, list):
                    for item in aff:
                        _add_unique(affiliations, item.get("name") if isinstance(item, dict) else item)
                else:
                    _add_unique(affiliations, aff)

            for loc_key in ("homeLocation", "location", "address"):
                loc = obj.get(loc_key)
                if isinstance(loc, dict):
                    loc_parts = [
                        loc.get("name"),
                        loc.get("addressLocality"),
                        loc.get("addressRegion"),
                        loc.get("addressCountry"),
                    ]
                    loc_str = ", ".join(str(p) for p in loc_parts if isinstance(p, str) and p.strip())
                    _add_unique(locations, loc_str)
                else:
                    _add_unique(locations, loc)

            img = obj.get("image")
            if isinstance(img, dict):
                _add_unique(images, img.get("url"))
            else:
                _add_unique(images, img)

    return {
        "source_url": source_url,
        "title": title_text,
        "og_title": og_title,
        "bio": og_desc,
        "image_url": images[0] if images else None,
        "candidate_names": candidate_names,
        "alternate_names": alternate_names,
        "job_titles": job_titles,
        "affiliations": affiliations,
        "locations": locations,
    }


async def _fetch_html_with_playwright(url: str, timeout: float = 10.0) -> str | None:
    """Optional Playwright fallback strictly for unauthenticated JS-rendered public pages."""
    try:
        from playwright.async_api import async_playwright  # type: ignore[import-not-found]
    except ImportError:
        return None
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            try:
                page = await browser.new_page()
                await page.goto(url, wait_until="domcontentloaded", timeout=int(timeout * 1000))
                return await page.content()
            finally:
                await browser.close()
    except Exception:
        return None


class ProfileMetaEnricher(BaseAdapter):
    """Stage 2 enricher fetching discovered public profile URLs for names, bios, and JSON-LD."""

    name = "profile_meta"
    description = "Stage 2 public profile extractor (HTML title, OpenGraph, Schema.org JSON-LD)"
    default_timeout = 24.0
    requires_network = True
    supported_entities = ("username", "record")

    def __init__(
        self,
        *,
        max_urls: int = 12,
        max_concurrency: int = 5,
        http_timeout: float = 7.0,
        enable_playwright_fallback: bool = False,
        opsec_hash_only: bool = False,
    ) -> None:
        self.max_urls = max(1, max_urls)
        self.max_concurrency = max(1, max_concurrency)
        self.http_timeout = http_timeout
        self.enable_playwright_fallback = enable_playwright_fallback
        self.opsec_hash_only = opsec_hash_only

    def is_applicable(self, target: TargetInput) -> bool:
        return not self.opsec_hash_only

    @staticmethod
    def select_profile_urls(
        stage1_findings: list[Finding],
        limit: int = 12,
        profile_seeds: list[ProfileSeedInfo] | None = None,
    ) -> list[tuple[str, str]]:
        """Return unique (platform, url) pairs from analyst seeds and Stage 1 positive hits."""
        seen: set[str] = set()
        selected: list[tuple[str, str]] = []

        def _maybe_add(platform: str, raw_url: str | None) -> bool:
            if not raw_url:
                return False
            parsed = urlparse(raw_url)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                return False
            if any(api_host in parsed.netloc.lower() for api_host in _JSON_API_HOSTS):
                return False
            norm_url = raw_url.strip()
            if norm_url in seen:
                return False
            seen.add(norm_url)
            selected.append((platform, norm_url))
            return len(selected) >= limit

        for seed in profile_seeds or []:
            if _maybe_add(seed.platform, seed.url):
                return selected

        for f in stage1_findings:
            if f.exists is not True or not f.url:
                continue
            if f.entity_type not in {"username", "email", "record", "company", "domain"}:
                continue
            if _maybe_add(f.platform, f.url):
                break
        return selected

    async def _extract_one(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        platform: str,
        url: str,
        req_timeout: float,
    ) -> Finding:
        async with semaphore:
            resp, err = await safe_http_get(client, url, timeout=req_timeout)

        html_body: str | None = None
        used_playwright = False
        if resp is not None and resp.status_code == 200:
            ctype = (resp.headers.get("content-type") or "").lower()
            if "json" in ctype:
                # Some profile endpoints like Gravatar JSON return profileUrl separately
                try:
                    j = resp.json()
                    entry = (j.get("entry") or [{}])[0] if isinstance(j, dict) else {}
                    names = [n for n in (entry.get("displayName"), entry.get("preferredUsername")) if isinstance(n, str) and n.strip()]
                    return self.make_finding(
                        entity_type="record",
                        platform=f"{platform} (Stage 2 Meta)",
                        exists=bool(names),
                        url=url,
                        confidence=0.82 if names else 0.3,
                        metadata={
                            "kind": "stage2_profile_meta",
                            "source_platform": platform,
                            "candidate_names": names,
                            "bio": entry.get("aboutMe"),
                            "locations": [entry["currentLocation"]] if entry.get("currentLocation") else [],
                            "image_url": entry.get("thumbnailUrl"),
                        },
                    )
                except (ValueError, IndexError, TypeError):
                    pass
            else:
                html_body = resp.text[:400000]

        parsed_meta = parse_profile_html(html_body, url) if html_body else {}

        if (
            self.enable_playwright_fallback
            and (not html_body or not parsed_meta.get("candidate_names"))
        ):
            pw_html = await _fetch_html_with_playwright(url, timeout=req_timeout)
            if pw_html:
                used_playwright = True
                parsed_meta = parse_profile_html(pw_html[:400000], url)

        if not parsed_meta and err:
            return self.make_finding(
                entity_type="record",
                platform=f"{platform} (Stage 2 Meta)",
                exists=None,
                url=url,
                metadata={"kind": "stage2_profile_meta", "source_platform": platform},
                error=err,
            )

        has_signal = bool(
            parsed_meta.get("candidate_names")
            or parsed_meta.get("bio")
            or parsed_meta.get("locations")
        )
        return self.make_finding(
            entity_type="record",
            platform=f"{platform} (Stage 2 Meta)",
            exists=has_signal,
            url=url,
            confidence=0.8 if parsed_meta.get("candidate_names") else 0.4,
            metadata={
                "kind": "stage2_profile_meta",
                "source_platform": platform,
                "used_playwright_fallback": used_playwright,
                **{k: v for k, v in parsed_meta.items() if v not in (None, "", [])},
            },
        )

    async def collect(
        self,
        target: TargetInput,
        *,
        stage1_findings: list[Finding] | None = None,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        if self.opsec_hash_only:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Skipped in OPSEC hash-only mode.",
            )
        url_pairs = self.select_profile_urls(
            stage1_findings or [],
            limit=self.max_urls,
            profile_seeds=target.profile_urls,
        )
        if not url_pairs:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="No Stage 1 positive profile URLs or analyst seeds to enrich.",
            )

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        semaphore = asyncio.Semaphore(self.max_concurrency)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            raw = await asyncio.gather(
                *(
                    self._extract_one(http_client, semaphore, plat, url, req_timeout)
                    for plat, url in url_pairs
                ),
                return_exceptions=True,
            )
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [item for item in raw if isinstance(item, Finding)]
        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Extracted metadata from {len(url_pairs)} Stage 1 profile URL(s).",
        )
