"""Website Crawler Collector: inspects homepage, contact, about & team pages of confirmed domains.

Extracts:
- Page `<title>`, OpenGraph tags, and Schema.org JSON-LD (`Organization`, `Person`, `ContactPoint`)
- Public `mailto:` emails and `tel:` phone contacts
- Outbound social profile links (LinkedIn, X, Facebook, Instagram, YouTube, GitHub, Telegram)
- Linked public document URLs (PDF/DOCX/XLSX) + bounded document author/creator metadata
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import urllib.parse
from typing import Any

import httpx
from bs4 import BeautifulSoup

from siig.core.base import BaseAdapter, safe_http_get
from siig.core.constants import DISPOSABLE_DOMAINS, FREE_WEBMAIL_DOMAINS
from siig.core.doc_meta import extract_ooxml_core_metadata, extract_pdf_info_metadata
from siig.normalizer import parse_profile_seed
from siig.schemas import AdapterResult, Finding, TargetInput

_COMMON_PATHS: tuple[str, ...] = ("/", "/contact", "/contact-us", "/about", "/about-us", "/team")
_PAGE_HINT_RE = re.compile(r"(contact|about|team|leadership|people|management)", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SOCIAL_FRAGMENTS = (
    "linkedin.com/",
    "x.com/",
    "twitter.com/",
    "facebook.com/",
    "instagram.com/",
    "threads.net/",
    "youtube.com/",
    "github.com/",
    "gitlab.com/",
    "t.me/",
)
_DOC_EXTENSIONS = (".pdf", ".docx", ".xlsx", ".pptx")


def _extract_website_page(html_text: str, page_url: str, root_domain: str) -> dict[str, Any]:
    soup = BeautifulSoup(html_text, "html.parser")
    title = soup.title.string.strip() if (soup.title and soup.title.string) else None

    emails: set[str] = set()
    phones: set[str] = set()
    social_links: set[str] = set()
    social_handles: set[str] = set()
    internal_pages: set[str] = set()
    doc_urls: set[str] = set()
    org_names: set[str] = set()
    people_names: set[str] = set()
    locations: set[str] = set()

    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        lower = href.lower()
        if lower.startswith("mailto:"):
            addr = href.split(":", 1)[1].split("?", 1)[0].strip().lower()
            if _EMAIL_RE.fullmatch(addr):
                emails.add(addr)
            continue
        if lower.startswith("tel:"):
            tel = href.split(":", 1)[1].split("?", 1)[0].strip()
            if len(re.sub(r"\D", "", tel)) >= 7:
                phones.add(tel)
            continue

        abs_url = urllib.parse.urljoin(page_url, href)
        parsed = urllib.parse.urlparse(abs_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            continue
        host = parsed.netloc.lower()

        if any(frag in abs_url.lower() for frag in _SOCIAL_FRAGMENTS):
            clean_social = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
            social_links.add(clean_social)
            try:
                seed = parse_profile_seed(clean_social)
                if seed.handle:
                    social_handles.add(seed.handle)
            except ValueError:
                pass
            continue

        if any(parsed.path.lower().endswith(ext) for ext in _DOC_EXTENSIONS):
            doc_urls.add(abs_url)
            continue

        if (host == root_domain or host.endswith(f".{root_domain}")) and _PAGE_HINT_RE.search(parsed.path):
            clean_page = f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")
            internal_pages.add(clean_page)

    # Also catch visible emails in page text
    text_slice = soup.get_text(" ", strip=True)[:50000]
    for m in _EMAIL_RE.findall(text_slice):
        if not m.lower().endswith((".png", ".jpg", ".jpeg", ".svg", ".webp")):
            emails.add(m.lower())

    # Parse JSON-LD for Organization / Person / ContactPoint
    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw = (script.string or script.get_text() or "").strip()
        if not raw:
            continue
        try:
            loaded = json.loads(raw)
        except ValueError:
            continue
        stack = loaded if isinstance(loaded, list) else [loaded]
        while stack:
            obj = stack.pop(0)
            if not isinstance(obj, dict):
                continue
            if isinstance(obj.get("@graph"), list):
                stack.extend(obj["@graph"])
            otype = str(obj.get("@type") or "").lower()
            name = obj.get("name")
            if isinstance(name, str) and name.strip():
                if "person" in otype:
                    people_names.add(name.strip())
                elif "organization" in otype or "localbusiness" in otype:
                    org_names.add(name.strip())
            if isinstance(obj.get("email"), str) and "@" in obj["email"]:
                emails.add(obj["email"].strip().lower())
            if isinstance(obj.get("telephone"), str) and obj["telephone"].strip():
                phones.add(obj["telephone"].strip())
            for same_as in (obj.get("sameAs") if isinstance(obj.get("sameAs"), list) else []):
                if isinstance(same_as, str) and any(f in same_as.lower() for f in _SOCIAL_FRAGMENTS):
                    social_links.add(same_as.strip())
            addr = obj.get("address")
            if isinstance(addr, dict):
                loc = ", ".join(
                    str(addr.get(k)).strip()
                    for k in ("addressLocality", "addressRegion", "addressCountry")
                    if isinstance(addr.get(k), str) and addr.get(k).strip()
                )
                if loc:
                    locations.add(loc)

    return {
        "title": title,
        "emails": sorted(emails),
        "phones": sorted(phones),
        "social_links": sorted(social_links),
        "social_handles": sorted(social_handles),
        "internal_pages": sorted(internal_pages),
        "doc_urls": sorted(doc_urls),
        "org_names": sorted(org_names),
        "people_names": sorted(people_names),
        "locations": sorted(locations),
    }


class WebCrawlerCollector(BaseAdapter):
    """Crawls homepage, contact, about & team pages on confirmed organization domains."""

    name = "web_crawler"
    description = "Website crawler: contact/about/team pages, JSON-LD, social links & doc metadata"
    default_timeout = 26.0
    requires_network = True
    supported_entities = ("domain", "company", "record")

    def __init__(
        self,
        *,
        max_pages: int = 6,
        max_docs: int = 2,
        http_timeout: float = 7.0,
    ) -> None:
        self.max_pages = max(1, max_pages)
        self.max_docs = max(0, max_docs)
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        dom = target.effective_domain
        return bool(dom and dom not in FREE_WEBMAIL_DOMAINS and dom not in DISPOSABLE_DOMAINS)

    async def crawl_domain(
        self, client: httpx.AsyncClient, domain: str, req_timeout: float
    ) -> list[Finding]:
        base = f"https://{domain}"
        home_resp, home_err = await safe_http_get(client, f"{base}/", timeout=req_timeout)
        if home_err or home_resp is None:
            return [
                self.make_finding(
                    entity_type="domain",
                    platform="Website Crawler",
                    exists=None,
                    url=f"{base}/",
                    signals=[f"domain:{domain}"],
                    error=home_err or "no_response",
                )
            ]

        all_emails: set[str] = set()
        all_phones: set[str] = set()
        all_socials: set[str] = set()
        all_handles: set[str] = set()
        all_orgs: set[str] = set()
        all_people: set[str] = set()
        all_locs: set[str] = set()
        all_docs: set[str] = set()
        crawled_urls: list[str] = []

        home_data = _extract_website_page(home_resp.text[:300000], str(home_resp.url), domain)
        crawled_urls.append(str(home_resp.url))

        def _merge(d: dict[str, Any]) -> None:
            all_emails.update(d["emails"])
            all_phones.update(d["phones"])
            all_socials.update(d["social_links"])
            all_handles.update(d["social_handles"])
            all_orgs.update(d["org_names"])
            all_people.update(d["people_names"])
            all_locs.update(d["locations"])
            all_docs.update(d["doc_urls"])

        _merge(home_data)

        # Build prioritized page list from discovered internal links + fallback paths
        candidate_pages: list[str] = []
        for p_url in home_data["internal_pages"]:
            if p_url not in candidate_pages and p_url.rstrip("/") != base:
                candidate_pages.append(p_url)
        for path in _COMMON_PATHS[1:]:
            u = f"{base}{path}"
            if u not in candidate_pages:
                candidate_pages.append(u)
        candidate_pages = candidate_pages[: max(0, self.max_pages - 1)]

        sub_resps = await asyncio.gather(
            *(safe_http_get(client, u, timeout=req_timeout) for u in candidate_pages),
            return_exceptions=True,
        )
        for item in sub_resps:
            if not isinstance(item, tuple):
                continue
            resp, err = item
            if err or resp is None or resp.status_code != 200:
                continue
            crawled_urls.append(str(resp.url))
            page_data = _extract_website_page(resp.text[:300000], str(resp.url), domain)
            _merge(page_data)

        # Inspect up to max_docs linked public PDF/Office docs for author/producer metadata
        doc_metadata: list[dict[str, Any]] = []
        if self.max_docs > 0 and all_docs:
            for doc_url in sorted(all_docs)[: self.max_docs]:
                d_resp, d_err = await safe_http_get(client, doc_url, timeout=req_timeout)
                if d_err or d_resp is None or d_resp.status_code != 200:
                    continue
                raw_bytes = d_resp.content[:524288]
                if doc_url.lower().endswith(".pdf"):
                    dmeta = extract_pdf_info_metadata(raw_bytes)
                else:
                    dmeta = extract_ooxml_core_metadata(raw_bytes)
                if dmeta:
                    if dmeta.get("author"):
                        all_people.add(dmeta["author"])
                    if dmeta.get("creator"):
                        all_people.add(dmeta["creator"])
                    doc_metadata.append({"url": doc_url, **dmeta})

        findings: list[Finding] = [
            self.make_finding(
                entity_type="domain",
                platform="Website Crawler",
                exists=True,
                url=f"{base}/",
                confidence=0.92,
                signals=[f"domain:{domain}"],
                metadata={
                    "kind": "website_crawl",
                    "domain": domain,
                    "title": home_data.get("title"),
                    "pages_crawled": crawled_urls,
                    "discovered_emails": sorted(all_emails),
                    "discovered_phones": sorted(all_phones),
                    "social_links": sorted(all_socials),
                    "discovered_handles": sorted(all_handles),
                    "discovered_companies": sorted(all_orgs),
                    "candidate_names": sorted(all_people),
                    "locations": sorted(all_locs),
                    "document_urls": sorted(all_docs)[:10],
                    "document_metadata": doc_metadata,
                },
            )
        ]

        # Emit individual social profile hits discovered on the official site (2 signals: domain + social URL)
        for s_url in sorted(all_socials)[:12]:
            try:
                seed = parse_profile_seed(s_url)
                plat = f"{seed.platform} (site link)"
                handle = seed.handle
            except ValueError:
                plat = "Social (site link)"
                handle = None
            findings.append(
                self.make_finding(
                    entity_type="username",
                    platform=plat,
                    exists=True,
                    url=s_url,
                    confidence=0.9,
                    signals=[f"domain:{domain}", *( [f"username:{handle}"] if handle else [] )],
                    metadata={
                        "kind": "official_site_social_link",
                        "domain": domain,
                        "handle": handle,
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
            findings = await self.crawl_domain(http_client, domain, req_timeout)
        finally:
            if owns_client:
                await http_client.aclose()

        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Crawled public pages & metadata for {domain}.",
        )
