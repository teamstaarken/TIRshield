"""Clean-room developer & technical forum collector.

Sources:
- Hacker News Algolia Search API (free, unauthenticated)
- Stack Exchange API v2.3 (free, optional `SIIG_STACKEXCHANGE_KEY`)
- GitHub Commit Search (unauthenticated or with `SIIG_GITHUB_TOKEN`)
- GitHub Code Search (enabled when `SIIG_GITHUB_TOKEN` is configured)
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


def _build_dev_queries(target: TargetInput, *, opsec_hash_only: bool = False) -> list[tuple[str, str]]:
    queries: list[tuple[str, str]] = []
    if target.email is not None and not opsec_hash_only:
        queries.append((target.email.normalized, f"email:{target.email.normalized}"))
    if target.domain is not None:
        queries.append((target.domain.normalized, f"domain:{target.domain.normalized}"))
    elif target.email is not None and target.email.domain not in FREE_WEBMAIL_DOMAINS and not opsec_hash_only:
        queries.append((target.email.domain, f"domain:{target.email.domain}"))
    if target.company and target.company.core_name:
        queries.append((target.company.core_name, f"company:{target.company.core_name.lower()}"))
    elif not queries and not opsec_hash_only and target.all_candidate_usernames:
        h = target.all_candidate_usernames[0]
        queries.append((h, f"username:{h}"))
    return queries[:2]


class DevForumsAdapter(BaseAdapter):
    """Searches GitHub code/commits, Stack Exchange, and Hacker News Algolia for clues/leaks."""

    name = "dev_forums"
    description = "Developer & forums: GitHub code/commits, Stack Exchange, HN Algolia"
    default_timeout = 24.0
    requires_network = True
    supported_entities = ("record", "email", "domain")

    def __init__(
        self,
        *,
        github_token: str | None = None,
        stackexchange_key: str | None = None,
        http_timeout: float = 8.0,
        opsec_hash_only: bool = False,
    ) -> None:
        self.github_token = github_token
        self.stackexchange_key = stackexchange_key
        self.http_timeout = http_timeout
        self.opsec_hash_only = opsec_hash_only

    def is_applicable(self, target: TargetInput) -> bool:
        return bool(_build_dev_queries(target, opsec_hash_only=self.opsec_hash_only))

    async def _search_hn_algolia(
        self, client: httpx.AsyncClient, query: str, signal: str, timeout: float
    ) -> list[Finding]:
        params = urllib.parse.urlencode({"query": f'"{query}"', "hitsPerPage": 5})
        url = f"https://hn.algolia.com/api/v1/search?{params}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Hacker News (Algolia)",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code == 429:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Hacker News (Algolia)",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Hacker News (Algolia)",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error=f"http_{resp.status_code}",
                )
            ]
        try:
            hits = resp.json().get("hits") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for hit in hits[:4]:
            if not isinstance(hit, dict) or not hit.get("objectID"):
                continue
            item_url = hit.get("url") or f"https://news.ycombinator.com/item?id={hit['objectID']}"
            findings.append(
                self.make_finding(
                    entity_type="record",
                    platform="Hacker News (Algolia)",
                    exists=True,
                    url=item_url,
                    confidence=0.68,
                    data_date=hit.get("created_at"),
                    signals=[signal],
                    metadata={
                        "kind": "forum_mention",
                        "query": query,
                        "title": hit.get("title") or hit.get("story_title"),
                        "author": hit.get("author"),
                        "hn_item_url": f"https://news.ycombinator.com/item?id={hit['objectID']}",
                    },
                )
            )
        return findings

    async def _search_stackexchange(
        self, client: httpx.AsyncClient, query: str, signal: str, timeout: float
    ) -> list[Finding]:
        query_params: dict[str, Any] = {
            "order": "desc",
            "sort": "relevance",
            "q": query,
            "site": "stackoverflow",
            "pagesize": 4,
        }
        if self.stackexchange_key:
            query_params["key"] = self.stackexchange_key
        params = urllib.parse.urlencode(query_params)
        url = f"https://api.stackexchange.com/2.3/search/advanced?{params}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Stack Exchange API",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (400, 429, 502):
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Stack Exchange API",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error="rate_limited" if resp.status_code in (429, 502) else "http_400",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            items = resp.json().get("items") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for item in items[:3]:
            if not isinstance(item, dict) or not item.get("link"):
                continue
            owner = item.get("owner") or {}
            findings.append(
                self.make_finding(
                    entity_type="record",
                    platform="Stack Exchange API",
                    exists=True,
                    url=item.get("link"),
                    confidence=0.66,
                    data_date=item.get("creation_date"),
                    signals=[signal],
                    metadata={
                        "kind": "tech_forum_mention",
                        "query": query,
                        "title": item.get("title"),
                        "tags": item.get("tags") or [],
                        "author": owner.get("display_name"),
                    },
                )
            )
        return findings

    async def _search_github_commits(
        self, client: httpx.AsyncClient, query: str, signal: str, timeout: float
    ) -> list[Finding]:
        q_str = f'author-email:{query}' if "@" in query else f'"{query}"'
        encoded = urllib.parse.quote(q_str, safe="")
        url = f"https://api.github.com/search/commits?q={encoded}&per_page=4"
        headers = {"Accept": "application/vnd.github+json"}
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"

        resp, err = await safe_http_get(client, url, headers=headers, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="GitHub Commits",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (403, 429):
            return [
                self.make_finding(
                    entity_type="record",
                    platform="GitHub Commits",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            items = resp.json().get("items") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for item in items[:4]:
            if not isinstance(item, dict) or not item.get("html_url"):
                continue
            commit_obj = item.get("commit") or {}
            author_obj = commit_obj.get("author") or {}
            repo_obj = item.get("repository") or {}
            findings.append(
                self.make_finding(
                    entity_type="record",
                    platform="GitHub Commits",
                    exists=True,
                    url=item.get("html_url"),
                    confidence=0.88 if "@" in query else 0.68,
                    data_date=author_obj.get("date"),
                    signals=[signal],
                    metadata={
                        "kind": "commit_leak_clue",
                        "repository": repo_obj.get("full_name"),
                        "author_name": author_obj.get("name"),
                        "author_email": author_obj.get("email"),
                        "message": str(commit_obj.get("message") or "")[:180],
                    },
                )
            )
        return findings

    async def _search_github_code(
        self, client: httpx.AsyncClient, query: str, signal: str, timeout: float
    ) -> list[Finding]:
        assert self.github_token
        encoded = urllib.parse.quote(f'"{query}"', safe="")
        url = f"https://api.github.com/search/code?q={encoded}&per_page=4"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.github_token}",
        }
        resp, err = await safe_http_get(client, url, headers=headers, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="GitHub Code Search",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (403, 429):
            return [
                self.make_finding(
                    entity_type="record",
                    platform="GitHub Code Search",
                    exists=None,
                    metadata={"query": query},
                    signals=[signal],
                    error="rate_limited",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            items = resp.json().get("items") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for item in items[:4]:
            if not isinstance(item, dict) or not item.get("html_url"):
                continue
            repo_obj = item.get("repository") or {}
            findings.append(
                self.make_finding(
                    entity_type="record",
                    platform="GitHub Code Search",
                    exists=True,
                    url=item.get("html_url"),
                    confidence=0.82,
                    signals=[signal],
                    metadata={
                        "kind": "code_leak_clue",
                        "repository": repo_obj.get("full_name"),
                        "file_path": item.get("path"),
                        "query": query,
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
        queries = _build_dev_queries(target, opsec_hash_only=self.opsec_hash_only)
        if not queries:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Skipped in OPSEC hash-only mode or no non-PII queries."
                if self.opsec_hash_only
                else "No developer/forum queries.",
            )

        primary_q, primary_sig = queries[0]
        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            tasks = [
                self._search_hn_algolia(http_client, primary_q, primary_sig, req_timeout),
                self._search_stackexchange(http_client, primary_q, primary_sig, req_timeout),
                self._search_github_commits(http_client, primary_q, primary_sig, req_timeout),
            ]
            if self.github_token:
                tasks.append(self._search_github_code(http_client, primary_q, primary_sig, req_timeout))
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
                        platform="dev_forums",
                        exists=None,
                        error=batch.__class__.__name__,
                    )
                )

        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Searched GitHub commits/code, Stack Exchange & HN Algolia for '{primary_q}'.",
        )
