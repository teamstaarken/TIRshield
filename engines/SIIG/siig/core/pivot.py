"""Iterative lead extraction and bounded multi-hop pivoting (`siig/core/pivot.py`).

Collects new handles, domains, companies, emails, and GitHub logins surfaced during
Stage 1 and expands them iteratively (up to `max_hops`) without infinite loops.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from siig.adapters.domain_intel import DomainIntelAdapter
from siig.collectors.github_intel import GitHubIntelCollector
from siig.collectors.handle_enum import HandleEnumCollector
from siig.collectors.india_records import IndiaRecordsCollector
from siig.collectors.web_crawler import WebCrawlerCollector
from siig.config import SIIGSettings
from siig.core.constants import DISPOSABLE_DOMAINS, FREE_WEBMAIL_DOMAINS
from siig.normalizer import build_target_input, parse_profile_seed
from siig.schemas import AdapterStatus, Finding, TargetInput


@dataclass(slots=True)
class PivotLeads:
    handles: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    companies: list[str] = field(default_factory=list)
    github_logins: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)


def _clean_domain(raw: str) -> str | None:
    d = (raw or "").strip().lower()
    if "://" in d:
        d = urlparse(d).netloc.lower()
    if d.startswith("www."):
        d = d[4:]
    d = d.split(":", 1)[0].strip(".")
    if not d or "." not in d or d in FREE_WEBMAIL_DOMAINS or d in DISPOSABLE_DOMAINS:
        return None
    return d


def extract_new_leads(
    findings: list[Finding],
    *,
    visited_handles: set[str],
    visited_domains: set[str],
    visited_companies: set[str],
    visited_github: set[str],
    visited_emails: set[str],
) -> PivotLeads:
    """Scan existing findings for unexplored handles, domains, companies, and GitHub logins."""
    leads = PivotLeads()

    def _add_handle(h: str | None) -> None:
        if not h or not isinstance(h, str):
            return
        clean = h.strip().lstrip("@").lower()
        if 2 <= len(clean) <= 64 and clean not in visited_handles and clean not in leads.handles:
            leads.handles.append(clean)

    def _add_domain(d: str | None) -> None:
        if not d or not isinstance(d, str):
            return
        clean = _clean_domain(d)
        if clean and clean not in visited_domains and clean not in leads.domains:
            leads.domains.append(clean)

    def _add_company(c: str | None) -> None:
        if not c or not isinstance(c, str):
            return
        clean = " ".join(c.strip().split())
        if len(clean) >= 3 and clean.lower() not in visited_companies and clean not in leads.companies:
            leads.companies.append(clean)

    def _add_github(g: str | None) -> None:
        if not g or not isinstance(g, str):
            return
        clean = g.strip().lstrip("@").lower()
        if 2 <= len(clean) <= 64 and clean not in visited_github and clean not in leads.github_logins:
            leads.github_logins.append(clean)

    def _add_email(e: str | None) -> None:
        if not e or not isinstance(e, str) or "@" not in e:
            return
        clean = e.strip().lower()
        if clean not in visited_emails and clean not in leads.emails:
            leads.emails.append(clean)
            _, dom = clean.split("@", 1)
            _add_domain(dom)

    for f in findings:
        if f.exists is not True:
            continue
        meta = f.metadata or {}

        for h in meta.get("discovered_handles") or []:
            _add_handle(h)
        if meta.get("preferred_username"):
            _add_handle(str(meta["preferred_username"]))
        if meta.get("twitter_username"):
            _add_handle(str(meta["twitter_username"]))
        if meta.get("github_username"):
            _add_handle(str(meta["github_username"]))
            _add_github(str(meta["github_username"]))

        if f.platform.startswith("GitHub") and meta.get("login"):
            _add_github(str(meta["login"]))
        for m in meta.get("matches") or []:
            if isinstance(m, dict) and m.get("login"):
                _add_github(str(m["login"]))
        for org in meta.get("organizations") or []:
            _add_github(str(org))
        for member in meta.get("public_members") or []:
            _add_github(str(member))

        if f.url:
            try:
                seed = parse_profile_seed(f.url)
                if seed.handle:
                    _add_handle(seed.handle)
                    if seed.platform == "GitHub":
                        _add_github(seed.handle)
            except ValueError:
                pass

        for d in meta.get("discovered_domains") or []:
            _add_domain(d)
        for u in meta.get("linked_websites") or []:
            _add_domain(u)
        if meta.get("blog"):
            _add_domain(str(meta["blog"]))
        if meta.get("website_url"):
            _add_domain(str(meta["website_url"]))

        for c in meta.get("discovered_companies") or []:
            _add_company(c)
        if meta.get("company_name"):
            _add_company(str(meta["company_name"]))
        for aff in meta.get("affiliations") or []:
            _add_company(aff)

        for em in meta.get("discovered_emails") or []:
            _add_email(em)

    return leads


async def run_iterative_pivots(
    target: TargetInput,
    initial_findings: list[Finding],
    client: httpx.AsyncClient,
    settings: SIIGSettings,
    *,
    max_hops: int = 2,
    offline: bool = False,
    opsec_hash_only: bool = False,
    check_rdap: bool = True,
) -> tuple[list[Finding], list[AdapterStatus]]:
    """Expand newly surfaced handles, domains, companies, and GitHub logins across bounded hops."""
    if offline or opsec_hash_only or max_hops <= 0:
        return [], []

    visited_handles = {h.lower() for h in target.all_candidate_usernames}
    visited_domains: set[str] = set()
    if target.domain is not None:
        visited_domains.add(target.domain.normalized)
    if target.email is not None and target.email.domain not in FREE_WEBMAIL_DOMAINS:
        visited_domains.add(target.email.domain)
    visited_companies: set[str] = set()
    if target.company and target.company.normalized_name:
        visited_companies.add(target.company.normalized_name.lower())
    if target.company and target.company.core_name:
        visited_companies.add(target.company.core_name.lower())

    has_stage1_gh = any(f.source_tool == "github_intel" for f in initial_findings)
    visited_github: set[str] = set()
    if has_stage1_gh:
        visited_github.update(
            s.handle.lower() for s in target.profile_urls if s.platform == "GitHub" and s.handle
        )
        visited_github.update(h.lower() for h in target.all_candidate_usernames[:2])
    for f in initial_findings:
        if f.source_tool == "github_intel" and f.metadata.get("login"):
            visited_github.add(str(f.metadata["login"]).lower())
    visited_emails = {target.email.normalized} if target.email is not None else set()

    all_findings = list(initial_findings)
    pivot_findings: list[Finding] = []
    statuses: list[AdapterStatus] = []

    for hop in range(1, max_hops + 1):
        leads = extract_new_leads(
            all_findings,
            visited_handles=visited_handles,
            visited_domains=visited_domains,
            visited_companies=visited_companies,
            visited_github=visited_github,
            visited_emails=visited_emails,
        )

        batch_handles = leads.handles[:4]
        batch_domains = leads.domains[:2]
        batch_companies = leads.companies[:2]
        batch_github = leads.github_logins[:3]
        visited_handles.update(batch_handles)
        visited_domains.update(batch_domains)
        visited_companies.update(c.lower() for c in batch_companies)
        visited_github.update(batch_github)
        visited_emails.update(leads.emails[:4])

        if not (batch_handles or batch_domains or batch_companies or batch_github):
            break

        hop_started = time.monotonic()
        tasks = []

        if batch_handles:
            h_target = build_target_input(manual_usernames=batch_handles, check_mx=False)
            enum = HandleEnumCollector(
                signatures_path=settings.platform_signatures_path,
                max_concurrency=settings.max_concurrency,
                max_candidates=len(batch_handles),
                http_timeout=settings.pivot_http_timeout,
                reddit_http_timeout=settings.reddit_http_timeout,
                reddit_bearer_token=settings.reddit_bearer_token,
            )
            tasks.append(enum.collect(h_target, client=client, timeout=16.0))

        if batch_github:
            gh = GitHubIntelCollector(
                github_token=settings.github_token,
                http_timeout=min(settings.http_timeout, 8.0),
            )
            for login in batch_github:
                tasks.append(gh.inspect_login(client, login, min(settings.http_timeout, 8.0)))

        if batch_domains:
            crawler = WebCrawlerCollector(http_timeout=min(settings.http_timeout, 7.0))
            dom_intel = DomainIntelAdapter(check_rdap=check_rdap, check_ct=False, dns_timeout=settings.dns_timeout)
            for dom in batch_domains:
                tasks.append(crawler.crawl_domain(client, dom, min(settings.http_timeout, 7.0)))
                d_target = build_target_input(domain=dom, check_mx=False)
                tasks.append(dom_intel.collect(d_target, client=client, timeout=14.0))

        if batch_companies and settings.data_gov_in_api_key:
            ind = IndiaRecordsCollector(
                data_gov_in_api_key=settings.data_gov_in_api_key,
                mca_resource_id=settings.mca_resource_id,
                http_timeout=min(settings.http_timeout, 8.0),
            )
            for comp in batch_companies:
                c_target = build_target_input(company_name=comp, check_mx=False)
                tasks.append(ind.collect(c_target, client=client, timeout=12.0))

        if not tasks:
            break

        results = await asyncio.gather(*tasks, return_exceptions=True)
        hop_new: list[Finding] = []
        for item in results:
            if isinstance(item, list):
                for f in item:
                    f_tagged = f.model_copy(
                        update={"metadata": {**f.metadata, "pivot_hop": hop}}
                    )
                    hop_new.append(f_tagged)
            elif hasattr(item, "findings"):
                for f in item.findings:
                    f_tagged = f.model_copy(
                        update={"metadata": {**f.metadata, "pivot_hop": hop}}
                    )
                    hop_new.append(f_tagged)

        dur_ms = round((time.monotonic() - hop_started) * 1000.0, 2)
        statuses.append(
            AdapterStatus(
                name=f"pivot_hop_{hop}",
                description=f"Iterative lead expansion hop {hop}",
                status="completed",
                duration_ms=dur_ms,
                findings_count=len(hop_new),
                positive_count=sum(1 for f in hop_new if f.exists is True),
                error_count=sum(1 for f in hop_new if f.error),
                message=(
                    f"Expanded handles={batch_handles}, domains={batch_domains}, "
                    f"github={batch_github}, companies={batch_companies}."
                ),
            )
        )
        pivot_findings.extend(hop_new)
        all_findings.extend(hop_new)

    return pivot_findings, statuses
