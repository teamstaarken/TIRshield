"""Search Runner Collector: executes dorks through Brave / Google CSE & extracts leads.

Surfaces new handles, company names, and candidate domains from search hits so
`siig.core.pivot` can expand investigations across multiple hops automatically.
"""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
from typing import Any

import httpx

from siig.collectors.india_records import build_manual_dork_links
from siig.core.base import BaseAdapter, safe_http_get
from siig.core.constants import DISPOSABLE_DOMAINS, FREE_WEBMAIL_DOMAINS
from siig.enrichers.dork_search import extract_entities_from_snippet
from siig.normalizer import parse_profile_seed
from siig.schemas import AdapterResult, Finding, TargetInput

_AGGREGATOR_HOSTS: frozenset[str] = frozenset(
    {
        "google.com",
        "duckduckgo.com",
        "bing.com",
        "linkedin.com",
        "facebook.com",
        "instagram.com",
        "threads.net",
        "x.com",
        "twitter.com",
        "youtube.com",
        "github.com",
        "gitlab.com",
        "reddit.com",
        "medium.com",
        "t.me",
        "wikipedia.org",
        "zaubacorp.com",
        "tofler.in",
        "indiamart.com",
        "justdial.com",
        "tradeindia.com",
        "sulekha.com",
        "ambitionbox.com",
        "glassdoor.com",
        "glassdoor.co.in",
        "crunchbase.com",
        "dnb.com",
        "bloomberg.com",
        "sebi.gov.in",
        "mca.gov.in",
        "ipindia.gov.in",
        "eprocure.gov.in",
        "gem.gov.in",
    }
)

_DOMAIN_TEXT_RE = re.compile(r"\b([a-z0-9][a-z0-9-]{1,61}\.(?:in|co\.in|com|org|net|io|ai|co))\b", re.I)
_EMAIL_TEXT_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SOCIAL_REF_RE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:"
    r"github\.com|gitlab\.com|linkedin\.com/(?:in|company)|x\.com|twitter\.com|"
    r"instagram\.com|facebook\.com|youtube\.com|t\.me"
    r")/([A-Za-z0-9._@-]{2,64})",
    re.I,
)


def _is_aggregator_or_social(host: str) -> bool:
    clean = host.lower().lstrip("www.")
    return any(clean == h or clean.endswith(f".{h}") for h in _AGGREGATOR_HOSTS) or clean in FREE_WEBMAIL_DOMAINS or clean in DISPOSABLE_DOMAINS


def extract_leads_from_search_row(hit_url: str, title: str, description: str) -> dict[str, list[str]]:
    """Extract handles, emails, company names, and candidate domains from one search result."""
    handles: list[str] = []
    domains: list[str] = []
    companies: list[str] = []
    emails: list[str] = []

    parsed = urllib.parse.urlparse(hit_url)
    host = parsed.netloc.lower()
    if host.startswith("www."):
        host = host[4:]

    # 1. Extract profile handle from hit URL and any social URLs cited in title/snippet
    try:
        seed = parse_profile_seed(hit_url)
        if seed.handle and seed.handle not in handles:
            handles.append(seed.handle)
    except ValueError:
        pass

    snippet_blob = f"{title} {description}"
    for m in _SOCIAL_REF_RE.finditer(snippet_blob):
        cand_h = m.group(1).strip().lstrip("@").lower()
        if 2 <= len(cand_h) <= 64 and cand_h not in handles:
            handles.append(cand_h)

    for m in _EMAIL_TEXT_RE.finditer(snippet_blob):
        em = m.group(0).strip().lower()
        if em not in emails:
            emails.append(em)

    # 2. Extract business domain from URL host or snippet text when not an aggregator/social site
    if host and "." in host and not _is_aggregator_or_social(host):
        domains.append(host)

    for m in _DOMAIN_TEXT_RE.finditer(snippet_blob):
        cand = m.group(1).lower()
        if not _is_aggregator_or_social(cand) and cand not in domains:
            domains.append(cand)

    # 3. Extract company/person entities from snippet
    ent = extract_entities_from_snippet(title, description)
    for biz in ent["extracted_businesses"]:
        if biz not in companies:
            companies.append(biz)

    return {
        "discovered_handles": handles,
        "discovered_domains": domains,
        "discovered_companies": companies,
        "discovered_emails": emails,
        "extracted_names": ent["extracted_names"],
        "extracted_designations": ent["extracted_designations"],
    }


class SearchRunnerCollector(BaseAdapter):
    """Automated dork search collector surfacing handles, domains & companies for pivoting."""

    name = "search_runner"
    description = "Automated Brave / Google CSE dork runner extracting handle/domain/company leads"
    default_timeout = 26.0
    requires_network = True
    supported_entities = ("record", "domain", "company", "username")

    def __init__(
        self,
        *,
        brave_search_api_key: str | None = None,
        google_cse_api_key: str | None = None,
        google_cse_cx: str | None = None,
        max_queries: int = 6,
        http_timeout: float = 8.0,
        opsec_hash_only: bool = False,
    ) -> None:
        self.brave_search_api_key = brave_search_api_key
        self.google_cse_api_key = google_cse_api_key
        self.google_cse_cx = google_cse_cx
        self.max_queries = max(1, max_queries)
        self.http_timeout = http_timeout
        self.opsec_hash_only = opsec_hash_only

    def _is_configured(self) -> bool:
        return bool(
            self.brave_search_api_key or (self.google_cse_api_key and self.google_cse_cx)
        )

    def is_applicable(self, target: TargetInput) -> bool:
        if self.opsec_hash_only:
            return False
        return self._is_configured() and bool(build_manual_dork_links(target))

    async def _run_query(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        dork: dict[str, str],
        timeout: float,
    ) -> list[Finding]:
        query = dork["query"]
        label = dork["label"]
        category = dork["category"]
        rows: list[dict[str, Any]] = []
        engine = ""

        async with semaphore:
            if self.brave_search_api_key:
                engine = "brave"
                params = urllib.parse.urlencode({"q": query, "count": 6})
                resp, err = await safe_http_get(
                    client,
                    f"https://api.search.brave.com/res/v1/web/search?{params}",
                    headers={
                        "Accept": "application/json",
                        "X-Subscription-Token": self.brave_search_api_key,
                    },
                    timeout=timeout,
                )
                if err or resp is None:
                    return [
                        self.make_finding(
                            entity_type="record",
                            platform="Search Runner (Brave)",
                            exists=None,
                            metadata={"query": query, "label": label},
                            error=err or "no_response",
                        )
                    ]
                if resp.status_code == 429:
                    return [
                        self.make_finding(
                            entity_type="record",
                            platform="Search Runner (Brave)",
                            exists=None,
                            metadata={"query": query, "label": label},
                            error="rate_limited",
                        )
                    ]
                if resp.status_code == 200:
                    try:
                        rows = (resp.json().get("web") or {}).get("results") or []
                    except ValueError:
                        rows = []
            elif self.google_cse_api_key and self.google_cse_cx:
                engine = "google_cse"
                params = urllib.parse.urlencode(
                    {
                        "key": self.google_cse_api_key,
                        "cx": self.google_cse_cx,
                        "q": query,
                        "num": 6,
                    }
                )
                resp, err = await safe_http_get(
                    client, f"https://www.googleapis.com/customsearch/v1?{params}", timeout=timeout
                )
                if err or resp is None:
                    return [
                        self.make_finding(
                            entity_type="record",
                            platform="Search Runner (Google CSE)",
                            exists=None,
                            metadata={"query": query, "label": label},
                            error=err or "no_response",
                        )
                    ]
                if resp.status_code == 200:
                    try:
                        rows = [
                            {
                                "url": r.get("link"),
                                "title": r.get("title"),
                                "description": r.get("snippet"),
                            }
                            for r in (resp.json().get("items") or [])
                            if isinstance(r, dict)
                        ]
                    except ValueError:
                        rows = []

        findings: list[Finding] = []
        for row in rows:
            if not isinstance(row, dict) or not row.get("url"):
                continue
            hit_url = str(row["url"])
            title = str(row.get("title") or "")
            desc = str(row.get("description") or "")
            leads = extract_leads_from_search_row(hit_url, title, desc)
            host = urllib.parse.urlparse(hit_url).netloc.lower()
            is_reg = category == "regulatory" or any(
                r in host for r in ("sebi.gov.in", "ipindia", "gem.gov.in", "eprocure.gov.in")
            )
            findings.append(
                self.make_finding(
                    entity_type="regulatory" if is_reg else "record",
                    platform=f"Search Lead ({host})",
                    exists=True,
                    url=hit_url,
                    confidence=0.7 if (leads["discovered_domains"] or leads["discovered_handles"]) else 0.62,
                    metadata={
                        "kind": "search_runner_lead",
                        "engine": engine,
                        "query_label": label,
                        "query": query,
                        "title": title,
                        "description": desc,
                        **{k: v for k, v in leads.items() if v},
                    },
                )
            )
        return findings

    async def collect(
        self,
        target: TargetInput,
        *,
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
        if not self._is_configured():
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Search API keys unset (set SIIG_BRAVE_SEARCH_API_KEY to automate dork leads).",
            )

        dorks = build_manual_dork_links(target)[: self.max_queries]
        if not dorks:
            return self.build_result(
                [], started_monotonic=started, forced_status="skipped", message="No dork queries generated."
            )

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        semaphore = asyncio.Semaphore(3)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            batches = await asyncio.gather(
                *(self._run_query(http_client, semaphore, d, req_timeout) for d in dorks),
                return_exceptions=True,
            )
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [f for b in batches if isinstance(b, list) for f in b]
        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Executed {len(dorks)} automated dork(s) and extracted lead pivots.",
        )
