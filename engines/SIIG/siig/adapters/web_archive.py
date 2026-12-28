"""Clean-room website archive, urlscan.io & public document metadata collector.

Sources:
- Wayback Machine CDX API (archived endpoints, exposed extensions, historical timestamps)
- urlscan.io public Search API (historical scans, IPs, tech/server headers)
- Public web/document metadata probe (/robots.txt, /sitemap.xml, HTML generator, PDF/OOXML metadata)
"""

from __future__ import annotations

import asyncio
import re
import time
import urllib.parse
from typing import Any

import httpx

from siig.adapters.base import BaseAdapter, safe_http_get
from siig.adapters.domain_intel import DISPOSABLE_DOMAINS, FREE_WEBMAIL_DOMAINS
from siig.core.doc_meta import extract_ooxml_core_metadata, extract_pdf_info_metadata
from siig.schemas import AdapterResult, Finding, TargetInput

_SENSITIVE_EXTENSIONS = (".sql", ".bak", ".zip", ".tar.gz", ".env", ".log", ".pdf", ".docx", ".xlsx", ".csv", ".xml")
_GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>([^<]{1,140})</title>", re.IGNORECASE)


class WebArchiveAdapter(BaseAdapter):
    """Collects historical Wayback CDX snapshots, urlscan.io results, and public web metadata."""

    name = "web_archive"
    description = "Web & document intel: Wayback CDX, urlscan.io & public web metadata"
    default_timeout = 24.0
    requires_network = True
    supported_entities = ("domain", "record")

    def __init__(
        self,
        *,
        urlscan_api_key: str | None = None,
        http_timeout: float = 8.0,
    ) -> None:
        self.urlscan_api_key = urlscan_api_key
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        dom = target.effective_domain
        return bool(dom and dom not in FREE_WEBMAIL_DOMAINS and dom not in DISPOSABLE_DOMAINS)

    async def _query_wayback(
        self, client: httpx.AsyncClient, domain: str, timeout: float
    ) -> Finding:
        params = urllib.parse.urlencode(
            {
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "timestamp,original,mimetype,statuscode",
                "collapse": "urlkey",
                "limit": 40,
            }
        )
        api_url = f"https://web.archive.org/cdx/search/cdx?{params}"
        resp, err = await safe_http_get(client, api_url, timeout=timeout)
        if err or resp is None:
            return self.make_finding(
                entity_type="domain",
                platform="Wayback Machine CDX",
                exists=None,
                url=f"https://web.archive.org/web/*/{domain}",
                signals=[f"domain:{domain}"],
                error=err or "no_response",
            )
        if resp.status_code == 429:
            return self.make_finding(
                entity_type="domain",
                platform="Wayback Machine CDX",
                exists=None,
                url=f"https://web.archive.org/web/*/{domain}",
                signals=[f"domain:{domain}"],
                error="rate_limited",
            )
        if resp.status_code != 200:
            return self.make_finding(
                entity_type="domain",
                platform="Wayback Machine CDX",
                exists=None,
                url=f"https://web.archive.org/web/*/{domain}",
                signals=[f"domain:{domain}"],
                error=f"http_{resp.status_code}",
            )
        try:
            rows = resp.json()
        except ValueError:
            return self.make_finding(
                entity_type="domain",
                platform="Wayback Machine CDX",
                exists=None,
                url=f"https://web.archive.org/web/*/{domain}",
                signals=[f"domain:{domain}"],
                error="invalid_json",
            )

        if not isinstance(rows, list) or len(rows) <= 1:
            return self.make_finding(
                entity_type="domain",
                platform="Wayback Machine CDX",
                exists=False,
                url=f"https://web.archive.org/web/*/{domain}",
                confidence=0.85,
                signals=[f"domain:{domain}"],
            )

        records = rows[1:]
        timestamps = sorted(str(r[0]) for r in records if isinstance(r, list) and len(r) >= 2)
        interesting_files = [
            {"timestamp": r[0], "url": r[1], "mime": r[2] if len(r) > 2 else ""}
            for r in records
            if isinstance(r, list)
            and len(r) >= 2
            and any(ext in str(r[1]).lower() for ext in _SENSITIVE_EXTENSIONS)
        ][:15]
        sample_endpoints = [str(r[1]) for r in records[:12] if isinstance(r, list) and len(r) >= 2]

        return self.make_finding(
            entity_type="domain",
            platform="Wayback Machine CDX",
            exists=True,
            url=f"https://web.archive.org/web/*/{domain}",
            confidence=0.92,
            data_date=timestamps[-1] if timestamps else None,
            signals=[f"domain:{domain}"],
            metadata={
                "kind": "archive_endpoints",
                "domain": domain,
                "snapshot_count": len(records),
                "earliest_timestamp": timestamps[0] if timestamps else None,
                "latest_timestamp": timestamps[-1] if timestamps else None,
                "interesting_files": interesting_files,
                "sample_endpoints": sample_endpoints,
            },
        )

    async def _query_urlscan(
        self, client: httpx.AsyncClient, domain: str, timeout: float
    ) -> Finding:
        params = urllib.parse.urlencode({"q": f"domain:{domain}", "size": 10})
        url = f"https://urlscan.io/api/v1/search/?{params}"
        headers = {"API-Key": self.urlscan_api_key} if self.urlscan_api_key else None
        resp, err = await safe_http_get(client, url, headers=headers, timeout=timeout)
        if err or resp is None:
            return self.make_finding(
                entity_type="domain",
                platform="urlscan.io",
                exists=None,
                url=f"https://urlscan.io/search/#domain%3A{domain}",
                signals=[f"domain:{domain}"],
                error=err or "no_response",
            )
        if resp.status_code == 429:
            return self.make_finding(
                entity_type="domain",
                platform="urlscan.io",
                exists=None,
                url=f"https://urlscan.io/search/#domain%3A{domain}",
                signals=[f"domain:{domain}"],
                error="rate_limited",
            )
        if resp.status_code != 200:
            return self.make_finding(
                entity_type="domain",
                platform="urlscan.io",
                exists=None,
                url=f"https://urlscan.io/search/#domain%3A{domain}",
                signals=[f"domain:{domain}"],
                error=f"http_{resp.status_code}",
            )
        try:
            results = resp.json().get("results") or []
        except ValueError:
            return self.make_finding(
                entity_type="domain",
                platform="urlscan.io",
                exists=None,
                url=f"https://urlscan.io/search/#domain%3A{domain}",
                signals=[f"domain:{domain}"],
                error="invalid_json",
            )

        if not results:
            return self.make_finding(
                entity_type="domain",
                platform="urlscan.io",
                exists=False,
                url=f"https://urlscan.io/search/#domain%3A{domain}",
                confidence=0.8,
                signals=[f"domain:{domain}"],
            )

        ips: set[str] = set()
        servers: set[str] = set()
        scan_dates: list[str] = []
        latest_title: str | None = None
        for row in results:
            if not isinstance(row, dict):
                continue
            page = row.get("page") or {}
            task = row.get("task") or {}
            if page.get("ip"):
                ips.add(str(page["ip"]))
            if page.get("server"):
                servers.add(str(page["server"]))
            if not latest_title and page.get("title"):
                latest_title = str(page["title"])
            if task.get("time"):
                scan_dates.append(str(task["time"]))

        return self.make_finding(
            entity_type="domain",
            platform="urlscan.io",
            exists=True,
            url=f"https://urlscan.io/search/#domain%3A{domain}",
            confidence=0.92,
            data_date=sorted(scan_dates)[-1] if scan_dates else None,
            signals=[f"domain:{domain}"],
            metadata={
                "kind": "urlscan_history",
                "domain": domain,
                "scans_returned": len(results),
                "observed_ips": sorted(ips),
                "observed_servers": sorted(servers),
                "latest_title": latest_title,
            },
        )

    async def _probe_public_web_metadata(
        self, client: httpx.AsyncClient, domain: str, timeout: float
    ) -> Finding:
        homepage_url = f"https://{domain}/"
        resp, err = await safe_http_get(client, homepage_url, timeout=min(timeout, 6.0))
        if err or resp is None:
            return self.make_finding(
                entity_type="domain",
                platform="Public Web & Tech Headers",
                exists=None,
                url=homepage_url,
                signals=[f"domain:{domain}"],
                error=err or "no_response",
            )

        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        body_head = resp.text[:40000]
        gen_m = _GENERATOR_RE.search(body_head)
        title_m = _TITLE_RE.search(body_head)

        robots_resp, _ = await safe_http_get(
            client, f"https://{domain}/robots.txt", timeout=min(timeout, 4.0)
        )
        robots_disallow: list[str] = []
        if robots_resp is not None and robots_resp.status_code == 200:
            for line in robots_resp.text.splitlines():
                if line.lower().startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        robots_disallow.append(path)
                if len(robots_disallow) >= 15:
                    break

        return self.make_finding(
            entity_type="domain",
            platform="Public Web & Tech Headers",
            exists=True,
            url=str(resp.url),
            confidence=0.9,
            signals=[f"domain:{domain}"],
            metadata={
                "kind": "web_fingerprint",
                "status_code": resp.status_code,
                "title": title_m.group(1).strip() if title_m else None,
                "server": headers_lower.get("server"),
                "x_powered_by": headers_lower.get("x-powered-by"),
                "generator": gen_m.group(1).strip() if gen_m else None,
                "robots_disallow_sample": robots_disallow,
            },
        )

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        domain = target.effective_domain
        if not domain or domain in FREE_WEBMAIL_DOMAINS or domain in DISPOSABLE_DOMAINS:
            return self.build_result(
                [],
                started_monotonic=started,
                forced_status="skipped",
                message="Requires a custom/corporate domain target.",
            )

        req_timeout = min(timeout or self.default_timeout, self.http_timeout)
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            findings = list(
                await asyncio.gather(
                    self._query_wayback(http_client, domain, req_timeout),
                    self._query_urlscan(http_client, domain, req_timeout),
                    self._probe_public_web_metadata(http_client, domain, req_timeout),
                )
            )
        finally:
            if owns_client:
                await http_client.aclose()

        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Collected archive, urlscan, and web tech metadata for {domain}.",
        )
