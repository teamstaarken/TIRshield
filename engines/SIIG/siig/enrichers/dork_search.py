"""Stage 2: Search Engine Dorking & Public Directory Snippet Name Extractor.

Executes automated quoted search queries via official Search APIs (Brave Search /
Google CSE) for exact phone formats and email IDs, and extracts candidate owner names,
business names, and designations from public directory/corporate/PDF snippets.
"""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
from typing import Any

import httpx

from siig.core.base import BaseAdapter, safe_http_get
from siig.schemas import AdapterResult, Finding, TargetInput

_PERSON_TITLE_SPLIT_RE = re.compile(
    r"^([A-Z][a-z]{1,20}(?:\s+[A-Z]\.?)?(?:\s+[A-Z][a-z]{1,24}){1,2})\s*(?:-|–|\||:)\s*([^|]+)"
)
_LABELLED_NAME_RE = re.compile(
    r"(?:Contact\s*Person|Owner|Director|Founder|Proprietor|CEO|CTO|Manager)\s*[:\-–]\s*([A-Z][A-Za-z.]+(?:\s+[A-Z][A-Za-z.]+){1,2})",
    re.IGNORECASE,
)
_BIZ_SUFFIX_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&.,' ]{2,45}\s+(?:Pvt\.?\s*Ltd\.?|Private\s+Limited|LLP|Limited|Technologies|Solutions|Enterprises|Infosec|Consultancy|Services))\b"
)
_ROLE_KEYWORDS = (
    "director",
    "founder",
    "co-founder",
    "ceo",
    "cto",
    "ciso",
    "chief",
    "head",
    "lead",
    "architect",
    "researcher",
    "engineer",
    "manager",
    "proprietor",
    "partner",
    "consultant",
    "analyst",
    "developer",
    "officer",
    "specialist",
)


def extract_entities_from_snippet(title: str, description: str) -> dict[str, list[str]]:
    """Extract candidate person names, business names, and designations from a search snippet."""
    names: list[str] = []
    businesses: list[str] = []
    designations: list[str] = []

    def _add(bucket: list[str], val: str) -> None:
        clean = re.sub(r"\s+", " ", val).strip(" ,.-|:")
        if 3 <= len(clean) <= 75 and clean not in bucket:
            bucket.append(clean)

    # 1. Pattern: "Rahul Sharma - Security Architect - Acme Corp | LinkedIn"
    m_title = _PERSON_TITLE_SPLIT_RE.match((title or "").strip())
    if m_title:
        person_part, rest = m_title.group(1), m_title.group(2)
        _add(names, person_part)
        if any(rk in rest.lower() for rk in _ROLE_KEYWORDS):
            _add(designations, rest.split("|")[0].strip())

    # 2. Labelled directory snippets: "Contact Person: Priya Patel", "Director: Amit Verma"
    combined = f"{title or ''} . {description or ''}"
    for m_lbl in _LABELLED_NAME_RE.finditer(combined):
        _add(names, m_lbl.group(1))

    # 3. Registered business names in directories/PDFs
    for m_biz in _BIZ_SUFFIX_RE.finditer(combined):
        _add(businesses, m_biz.group(1))

    return {
        "extracted_names": names,
        "extracted_businesses": businesses,
        "extracted_designations": designations,
    }


def build_quoted_search_queries(target: TargetInput) -> list[tuple[str, str, str]]:
    """Build exact quoted queries for phone formats, email IDs, and org identifiers."""
    queries: list[tuple[str, str, str]] = []
    if target.phone is not None:
        e164 = target.phone.e164
        nat = target.phone.national_number
        queries.append(
            ("Phone directory & public mentions", f'"{e164}" OR "{nat}"', f"phone:{e164}")
        )
    if target.email is not None:
        addr = target.email.normalized
        queries.append(("Email public directories & PDFs", f'"{addr}"', f"email:{addr}"))
    if target.company and target.company.core_name:
        name = target.company.core_name
        queries.append(
            (
                "Company leadership & directories",
                f'"{name}" (director OR founder OR contact OR site:zaubacorp.com OR site:tofler.in)',
                f"company:{name.lower()}",
            )
        )
    return queries[:3]


class DorkSearchEnricher(BaseAdapter):
    """Stage 2 automated search-dork snippet parser using official Search APIs."""

    name = "dork_search"
    description = "Stage 2 quoted search dorks & public directory name/business snippet extractor"
    default_timeout = 20.0
    requires_network = True
    supported_entities = ("record",)

    def __init__(
        self,
        *,
        brave_search_api_key: str | None = None,
        google_cse_api_key: str | None = None,
        google_cse_cx: str | None = None,
        http_timeout: float = 8.0,
    ) -> None:
        self.brave_search_api_key = brave_search_api_key
        self.google_cse_api_key = google_cse_api_key
        self.google_cse_cx = google_cse_cx
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        return bool(build_quoted_search_queries(target))

    async def _query_brave(
        self, client: httpx.AsyncClient, label: str, query: str, signal: str, timeout: float
    ) -> list[Finding]:
        assert self.brave_search_api_key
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
                    platform="Dork Search (Brave)",
                    exists=None,
                    metadata={"query": query, "label": label},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Dork Search (Brave)",
                    exists=None,
                    metadata={"query": query, "label": label},
                    signals=[signal],
                    error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
                )
            ]
        try:
            rows = (resp.json().get("web") or {}).get("results") or []
        except ValueError:
            return []

        return self._rows_to_findings(rows, "brave", label, query, signal)

    async def _query_google_cse(
        self, client: httpx.AsyncClient, label: str, query: str, signal: str, timeout: float
    ) -> list[Finding]:
        assert self.google_cse_api_key and self.google_cse_cx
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
                    platform="Dork Search (Google CSE)",
                    exists=None,
                    metadata={"query": query, "label": label},
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="record",
                    platform="Dork Search (Google CSE)",
                    exists=None,
                    metadata={"query": query, "label": label},
                    signals=[signal],
                    error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
                )
            ]
        try:
            rows = [
                {"url": r.get("link"), "title": r.get("title"), "description": r.get("snippet")}
                for r in (resp.json().get("items") or [])
                if isinstance(r, dict)
            ]
        except ValueError:
            return []
        return self._rows_to_findings(rows, "google_cse", label, query, signal)

    def _rows_to_findings(
        self,
        rows: list[dict[str, Any]],
        engine: str,
        label: str,
        query: str,
        signal: str,
    ) -> list[Finding]:
        findings: list[Finding] = []
        for row in rows:
            if not isinstance(row, dict) or not row.get("url"):
                continue
            hit_url = str(row["url"])
            title = str(row.get("title") or "")
            desc = str(row.get("description") or "")
            extracted = extract_entities_from_snippet(title, desc)
            host = urllib.parse.urlparse(hit_url).netloc.lower()
            findings.append(
                self.make_finding(
                    entity_type="record",
                    platform=f"Directory / Dork ({host})",
                    exists=True,
                    url=hit_url,
                    confidence=0.74 if extracted["extracted_names"] else 0.62,
                    signals=[signal],
                    metadata={
                        "kind": "stage2_dork_snippet",
                        "engine": engine,
                        "query_label": label,
                        "query": query,
                        "title": title,
                        "snippet": desc,
                        **{k: v for k, v in extracted.items() if v},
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
        queries = build_quoted_search_queries(target)
        if not queries:
            return self.build_result(
                [], started_monotonic=started, forced_status="skipped", message="No dork queries."
            )

        has_brave = bool(self.brave_search_api_key)
        has_gcse = bool(self.google_cse_api_key and self.google_cse_cx)
        if not has_brave and not has_gcse:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Search API keys unset (Brave / Google CSE); manual dork links emitted.",
            )

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            tasks = [
                (
                    self._query_brave(http_client, label, q, sig, req_timeout)
                    if has_brave
                    else self._query_google_cse(http_client, label, q, sig, req_timeout)
                )
                for label, q, sig in queries
            ]
            batches = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if owns_client:
                await http_client.aclose()

        findings = [f for b in batches if isinstance(b, list) for f in b]
        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Executed {len(queries)} quoted search dork(s) and parsed snippets.",
        )
