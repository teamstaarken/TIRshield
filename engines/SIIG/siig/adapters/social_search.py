"""Clean-room social media search & brand impersonation collector.

Covers:
- Bluesky actor & post search (unauthenticated public XRPC)
- Mastodon public account search (unauthenticated API)
- YouTube Data API v3 (`SIIG_YOUTUBE_API_KEY`)
- Reddit OAuth search (`SIIG_REDDIT_BEARER_TOKEN`)
- Search-indexed LinkedIn, X, Instagram & Facebook (`SIIG_BRAVE_SEARCH_API_KEY` or Google CSE)
"""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from typing import Any

import httpx

from siig.adapters.base import BaseAdapter, safe_http_get
from siig.adapters.domain_intel import FREE_WEBMAIL_DOMAINS
from siig.schemas import AdapterResult, Finding, TargetInput


def _derive_search_terms(target: TargetInput, *, opsec_hash_only: bool = False) -> list[tuple[str, str]]:
    """Return ordered (term, signal_tag) pairs for social search."""
    terms: list[tuple[str, str]] = []
    if target.company and target.company.core_name:
        terms.append((target.company.core_name, f"company:{target.company.core_name.lower()}"))
    if target.domain is not None:
        terms.append((target.domain.normalized, f"domain:{target.domain.normalized}"))
    elif target.email is not None and target.email.domain not in FREE_WEBMAIL_DOMAINS and not opsec_hash_only:
        terms.append((target.email.domain, f"domain:{target.email.domain}"))
    if not opsec_hash_only:
        for handle in target.all_candidate_usernames[:2]:
            if all(t[0].lower() != handle.lower() for t in terms):
                terms.append((handle, f"username:{handle}"))
    elif target.manual_usernames:
        for handle in target.manual_usernames[:2]:
            if all(t[0].lower() != handle.lower() for t in terms):
                terms.append((handle, f"username:{handle}"))
    return terms[:3]


class SocialSearchAdapter(BaseAdapter):
    """Searches official social APIs & search-indexed social profiles for mentions/impersonation."""

    name = "social_search"
    description = "Social search: Bluesky, Mastodon, YouTube Data API, Reddit OAuth & indexed LinkedIn/X/IG"
    default_timeout = 24.0
    requires_network = True
    supported_entities = ("username", "company", "record")

    def __init__(
        self,
        *,
        youtube_api_key: str | None = None,
        reddit_bearer_token: str | None = None,
        brave_search_api_key: str | None = None,
        google_cse_api_key: str | None = None,
        google_cse_cx: str | None = None,
        http_timeout: float = 8.0,
        opsec_hash_only: bool = False,
    ) -> None:
        self.youtube_api_key = youtube_api_key
        self.reddit_bearer_token = reddit_bearer_token
        self.brave_search_api_key = brave_search_api_key
        self.google_cse_api_key = google_cse_api_key
        self.google_cse_cx = google_cse_cx
        self.http_timeout = http_timeout
        self.opsec_hash_only = opsec_hash_only

    def is_applicable(self, target: TargetInput) -> bool:
        return bool(_derive_search_terms(target, opsec_hash_only=self.opsec_hash_only))

    async def _search_bluesky(
        self, client: httpx.AsyncClient, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        encoded = urllib.parse.quote(term, safe="")
        actors_url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors?q={encoded}&limit=5"
        resp, err = await safe_http_get(client, actors_url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Bluesky Search",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code == 429:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Bluesky Search",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Bluesky Search",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=f"http_{resp.status_code}",
                )
            ]
        try:
            actors = resp.json().get("actors") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for actor in actors[:3]:
            if not isinstance(actor, dict) or not actor.get("handle"):
                continue
            handle = str(actor["handle"])
            findings.append(
                self.make_finding(
                    entity_type="username",
                    platform="Bluesky (search)",
                    exists=True,
                    url=f"https://bsky.app/profile/{handle}",
                    confidence=0.62,
                    data_date=actor.get("createdAt"),
                    signals=[signal],
                    metadata={
                        "kind": "social_search_hit",
                        "query": term,
                        "handle": handle,
                        "display_name": actor.get("displayName"),
                        "description": actor.get("description"),
                    },
                )
            )
        return findings

    async def _search_mastodon(
        self, client: httpx.AsyncClient, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        encoded = urllib.parse.quote(term, safe="")
        url = f"https://mastodon.social/api/v1/accounts/search?q={encoded}&limit=5"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Mastodon Search",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code == 429:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Mastodon Search",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            accounts = resp.json()
        except ValueError:
            return []
        if not isinstance(accounts, list):
            return []

        findings: list[Finding] = []
        for acct in accounts[:3]:
            if not isinstance(acct, dict) or not acct.get("acct"):
                continue
            findings.append(
                self.make_finding(
                    entity_type="username",
                    platform="Mastodon (search)",
                    exists=True,
                    url=acct.get("url"),
                    confidence=0.6,
                    data_date=acct.get("created_at"),
                    signals=[signal],
                    metadata={
                        "kind": "social_search_hit",
                        "query": term,
                        "acct": acct.get("acct"),
                        "display_name": acct.get("display_name"),
                        "followers_count": acct.get("followers_count"),
                    },
                )
            )
        return findings

    async def _search_youtube(
        self, client: httpx.AsyncClient, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        assert self.youtube_api_key
        params = urllib.parse.urlencode(
            {
                "part": "snippet",
                "q": term,
                "type": "channel",
                "maxResults": 3,
                "key": self.youtube_api_key,
            }
        )
        url = f"https://www.googleapis.com/youtube/v3/search?{params}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="YouTube Data API",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (403, 429):
            return [
                self.make_finding(
                    entity_type="username",
                    platform="YouTube Data API",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="YouTube Data API",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=f"http_{resp.status_code}",
                )
            ]
        try:
            items = resp.json().get("items") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            snippet = item.get("snippet") or {}
            chan_id = (item.get("id") or {}).get("channelId") or snippet.get("channelId")
            if not chan_id:
                continue
            findings.append(
                self.make_finding(
                    entity_type="username",
                    platform="YouTube Data API",
                    exists=True,
                    url=f"https://www.youtube.com/channel/{chan_id}",
                    confidence=0.68,
                    data_date=snippet.get("publishedAt"),
                    signals=[signal],
                    metadata={
                        "kind": "youtube_channel",
                        "query": term,
                        "channel_id": chan_id,
                        "channel_title": snippet.get("channelTitle") or snippet.get("title"),
                        "description": snippet.get("description"),
                    },
                )
            )
        return findings

    async def _search_reddit_oauth(
        self, client: httpx.AsyncClient, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        assert self.reddit_bearer_token
        params = urllib.parse.urlencode({"q": term, "limit": 5, "sort": "relevance"})
        url = f"https://oauth.reddit.com/search?{params}"
        headers = {"Authorization": f"Bearer {self.reddit_bearer_token}"}
        resp, err = await safe_http_get(client, url, headers=headers, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Reddit Search (OAuth)",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (401, 403, 429):
            return [
                self.make_finding(
                    entity_type="username",
                    platform="Reddit Search (OAuth)",
                    exists=None,
                    metadata={"query": term},
                    signals=[signal],
                    error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            children = ((resp.json().get("data") or {}).get("children")) or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for child in children[:3]:
            post = child.get("data") if isinstance(child, dict) else None
            if not isinstance(post, dict) or not post.get("permalink"):
                continue
            findings.append(
                self.make_finding(
                    entity_type="record",
                    platform="Reddit (OAuth post)",
                    exists=True,
                    url=f"https://www.reddit.com{post['permalink']}",
                    confidence=0.6,
                    data_date=post.get("created_utc"),
                    signals=[signal],
                    metadata={
                        "kind": "reddit_post_mention",
                        "subreddit": post.get("subreddit_name_prefixed"),
                        "author": post.get("author"),
                        "title": post.get("title"),
                        "query": term,
                    },
                )
            )
        return findings

    async def _search_indexed_social(
        self, client: httpx.AsyncClient, term: str, signal: str, timeout: float
    ) -> list[Finding]:
        query = f'"{term}" (site:linkedin.com OR site:x.com OR site:instagram.com OR site:facebook.com)'
        results: list[dict[str, Any]] = []
        engine = ""

        if self.brave_search_api_key:
            engine = "brave"
            params = urllib.parse.urlencode({"q": query, "count": 6})
            resp, err = await safe_http_get(
                client,
                f"https://api.search.brave.com/res/v1/web/search?{params}",
                headers={"Accept": "application/json", "X-Subscription-Token": self.brave_search_api_key},
                timeout=timeout,
            )
            if err or resp is None:
                return [
                    self.make_finding(
                        entity_type="record",
                        platform="Indexed Social Search",
                        exists=None,
                        metadata={"query": query},
                        signals=[signal],
                        error=err or "no_response",
                    )
                ]
            if resp.status_code == 200:
                try:
                    results = (resp.json().get("web") or {}).get("results") or []
                except ValueError:
                    results = []
        elif self.google_cse_api_key and self.google_cse_cx:
            engine = "google_cse"
            params = urllib.parse.urlencode(
                {"key": self.google_cse_api_key, "cx": self.google_cse_cx, "q": query, "num": 6}
            )
            resp, err = await safe_http_get(
                client, f"https://www.googleapis.com/customsearch/v1?{params}", timeout=timeout
            )
            if err or resp is None:
                return [
                    self.make_finding(
                        entity_type="record",
                        platform="Indexed Social Search",
                        exists=None,
                        metadata={"query": query},
                        signals=[signal],
                        error=err or "no_response",
                    )
                ]
            if resp.status_code == 200:
                try:
                    for row in resp.json().get("items") or []:
                        if isinstance(row, dict):
                            results.append(
                                {
                                    "url": row.get("link"),
                                    "title": row.get("title"),
                                    "description": row.get("snippet"),
                                }
                            )
                except ValueError:
                    results = []

        findings: list[Finding] = []
        for row in results:
            hit_url = str(row.get("url") or "")
            if not hit_url:
                continue
            host = urllib.parse.urlparse(hit_url).netloc.lower()
            plat = (
                "LinkedIn (indexed)"
                if "linkedin.com" in host
                else "X / Twitter (indexed)"
                if ("x.com" in host or "twitter.com" in host)
                else "Instagram (indexed)"
                if "instagram.com" in host
                else "Facebook (indexed)"
                if "facebook.com" in host
                else f"Social ({host})"
            )
            findings.append(
                self.make_finding(
                    entity_type="username",
                    platform=plat,
                    exists=True,
                    url=hit_url,
                    confidence=0.62,
                    signals=[signal],
                    metadata={
                        "kind": "indexed_social_profile",
                        "engine": engine,
                        "query": query,
                        "title": row.get("title"),
                        "description": row.get("description"),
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
        terms = _derive_search_terms(target, opsec_hash_only=self.opsec_hash_only)
        if not terms:
            return self.build_result(
                [], started_monotonic=started, forced_status="skipped", message="No non-PII social search terms."
            )

        primary_term, primary_signal = terms[0]
        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)

        try:
            tasks = [
                self._search_bluesky(http_client, primary_term, primary_signal, req_timeout),
                self._search_mastodon(http_client, primary_term, primary_signal, req_timeout),
            ]
            if self.youtube_api_key:
                tasks.append(self._search_youtube(http_client, primary_term, primary_signal, req_timeout))
            if self.reddit_bearer_token:
                tasks.append(self._search_reddit_oauth(http_client, primary_term, primary_signal, req_timeout))
            if self.brave_search_api_key or (self.google_cse_api_key and self.google_cse_cx):
                tasks.append(
                    self._search_indexed_social(http_client, primary_term, primary_signal, req_timeout)
                )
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
                        entity_type="record",
                        platform="social_search",
                        exists=None,
                        error=batch.__class__.__name__,
                    )
                )

        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Searched social platforms for '{primary_term}'.",
        )
