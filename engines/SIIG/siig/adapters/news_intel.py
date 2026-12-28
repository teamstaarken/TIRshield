"""Clean-room news & incident intelligence collector (GDELT DOC 2.0 + Publisher RSS).

Surfaces breach reports, regulatory incidents, and leadership changes from public feeds.
"""

from __future__ import annotations

import asyncio
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

import httpx

from siig.adapters.base import BaseAdapter, safe_http_get
from siig.adapters.domain_intel import FREE_WEBMAIL_DOMAINS
from siig.schemas import AdapterResult, Finding, TargetInput


def _derive_news_query(target: TargetInput) -> tuple[str, str] | None:
    if target.company and target.company.core_name:
        return (target.company.core_name, f"company:{target.company.core_name.lower()}")
    if target.domain is not None:
        return (target.domain.normalized, f"domain:{target.domain.normalized}")
    if target.email is not None and target.email.domain not in FREE_WEBMAIL_DOMAINS:
        return (target.email.domain, f"domain:{target.email.domain}")
    return None


def parse_rss_or_atom_feed(xml_text: str, query_term: str, feed_url: str) -> list[dict[str, Any]]:
    """Safely parse RSS 2.0 / Atom XML matching query_term (rejects DOCTYPE/ENTITY to block XXE)."""
    head = xml_text[:4096].upper()
    if "<!DOCTYPE" in head or "<!ENTITY" in head:
        raise ValueError("Rejected XML feed containing DOCTYPE or ENTITY declarations.")

    root = ET.fromstring(xml_text)
    needle = query_term.lower()
    matches: list[dict[str, Any]] = []

    # Support RSS <item> and Atom <entry>
    for item in root.iter():
        tag = item.tag.split("}")[-1].lower()
        if tag not in {"item", "entry"}:
            continue
        title = ""
        link = ""
        pub_date = ""
        summary = ""
        for child in item:
            ctag = child.tag.split("}")[-1].lower()
            text = (child.text or "").strip()
            if ctag == "title":
                title = text
            elif ctag == "link":
                link = text or (child.attrib.get("href") or "").strip()
            elif ctag in {"pubdate", "published", "updated"}:
                pub_date = text
            elif ctag in {"description", "summary"}:
                summary = text

        haystack = f"{title} {summary} {link}".lower()
        if needle in haystack and link:
            matches.append(
                {
                    "title": title,
                    "url": link,
                    "published_at": pub_date or None,
                    "feed_url": feed_url,
                }
            )
    return matches[:5]


class NewsIntelAdapter(BaseAdapter):
    """Queries GDELT DOC 2.0 and configured publisher RSS feeds for news & incidents."""

    name = "news_intel"
    description = "News & incidents: GDELT DOC 2.0 API + public publisher RSS feeds"
    default_timeout = 20.0
    requires_network = True
    supported_entities = ("news",)

    def __init__(
        self,
        *,
        rss_feeds: list[str] | None = None,
        http_timeout: float = 8.0,
    ) -> None:
        self.rss_feeds = list(rss_feeds or [])
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        return _derive_news_query(target) is not None

    async def _query_gdelt(
        self, client: httpx.AsyncClient, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        params = urllib.parse.urlencode(
            {
                "query": f'"{term}"',
                "mode": "ArtList",
                "maxrecords": 6,
                "format": "json",
                "sort": "DateDesc",
            }
        )
        url = f"https://api.gdeltproject.org/api/v2/doc/doc?{params}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="news",
                    platform="GDELT DOC 2.0",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code == 429:
            return [
                self.make_finding(
                    entity_type="news",
                    platform="GDELT DOC 2.0",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="news",
                    platform="GDELT DOC 2.0",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=f"http_{resp.status_code}",
                )
            ]
        try:
            articles = resp.json().get("articles") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for art in articles[:5]:
            if not isinstance(art, dict) or not art.get("url"):
                continue
            findings.append(
                self.make_finding(
                    entity_type="news",
                    platform=f"GDELT ({art.get('domain') or 'news'})",
                    exists=True,
                    url=art.get("url"),
                    confidence=0.65,
                    data_date=art.get("seendate"),
                    signals=[signal],
                    metadata={
                        "kind": "news_article",
                        "query": term,
                        "title": art.get("title"),
                        "source_domain": art.get("domain"),
                        "source_country": art.get("sourcecountry"),
                        "language": art.get("language"),
                    },
                )
            )
        return findings

    async def _query_rss(
        self, client: httpx.AsyncClient, feed_url: str, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        resp, err = await safe_http_get(client, feed_url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="news",
                    platform=f"RSS ({urllib.parse.urlparse(feed_url).netloc})",
                    exists=None,
                    url=feed_url,
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            hits = parse_rss_or_atom_feed(resp.text, term, feed_url)
        except (ET.ParseError, ValueError) as exc:
            return [
                self.make_finding(
                    entity_type="news",
                    platform=f"RSS ({urllib.parse.urlparse(feed_url).netloc})",
                    exists=None,
                    url=feed_url,
                    signals=[signal],
                    error=f"xml_parse_error ({exc.__class__.__name__})",
                )
            ]

        return [
            self.make_finding(
                entity_type="news",
                platform=f"RSS ({urllib.parse.urlparse(feed_url).netloc})",
                exists=True,
                url=hit["url"],
                confidence=0.7,
                data_date=hit["published_at"],
                signals=[signal],
                metadata={
                    "kind": "rss_news_match",
                    "query": term,
                    "title": hit["title"],
                    "feed_url": feed_url,
                },
            )
            for hit in hits
        ]

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        q = _derive_news_query(target)
        if q is None:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Requires organization name or custom domain.",
            )

        term, signal = q
        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            tasks = [self._query_gdelt(http_client, term, signal, req_timeout)]
            for feed_url in self.rss_feeds[:4]:
                tasks.append(self._query_rss(http_client, feed_url, term, signal, req_timeout))
            batches = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if owns_client:
                await http_client.aclose()

        findings: list[Finding] = []
        for batch in batches:
            if isinstance(batch, list):
                findings.extend(batch)
            elif isinstance(batch, Exception):
                findings.append(
                    self.make_finding(
                        entity_type="news",
                        platform="news_intel",
                        exists=None,
                        error=batch.__class__.__name__,
                    )
                )

        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Queried GDELT + {min(len(self.rss_feeds), 4)} RSS feed(s) for '{term}'.",
        )
