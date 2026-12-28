"""Clean-room Stage 1 collectors and Stage 2 enrichers factory for SIIG."""

from __future__ import annotations

from siig.adapters.attack_surface import AttackSurfaceAdapter
from siig.adapters.base import BaseAdapter
from siig.adapters.dev_forums import DevForumsAdapter
from siig.adapters.domain_intel import DomainIntelAdapter
from siig.adapters.news_intel import NewsIntelAdapter
from siig.adapters.phone_footprint import PhoneFootprintAdapter
from siig.adapters.phone_meta import PhoneMetaAdapter
from siig.adapters.social_search import SocialSearchAdapter
from siig.adapters.web_archive import WebArchiveAdapter
from siig.collectors.email_probe import EmailProbeCollector
from siig.collectors.github_intel import GitHubIntelCollector
from siig.collectors.handle_enum import HandleEnumCollector
from siig.collectors.india_records import (
    CallerIdKycProvider,
    IndiaRecordProvider,
    IndiaRecordsCollector,
)
from siig.collectors.phone_probe import PhoneProbeCollector
from siig.collectors.search_runner import SearchRunnerCollector
from siig.collectors.web_crawler import WebCrawlerCollector
from siig.config import SIIGSettings
from siig.enrichers.dork_search import DorkSearchEnricher
from siig.enrichers.google_profile import GoogleProfileEnricher
from siig.enrichers.profile_meta import ProfileMetaEnricher


def build_default_adapters(
    settings: SIIGSettings,
    *,
    offline: bool = False,
    check_rdap: bool = True,
    opsec_hash_only: bool = False,
    enable_dns_bruteforce: bool = True,
    enable_lookalike: bool = True,
) -> list[BaseAdapter]:
    """Construct Stage 1 clean-room SIIG collectors."""
    adapters: list[BaseAdapter] = [
        PhoneMetaAdapter(
            twilio_account_sid=settings.twilio_account_sid,
            twilio_auth_token=settings.twilio_auth_token,
            numverify_api_key=settings.numverify_api_key,
            offline=offline,
            opsec_hash_only=opsec_hash_only,
            http_timeout=min(settings.http_timeout, 8.0),
        ),
        PhoneFootprintAdapter(),
    ]
    if not offline:
        adapters.extend(
            [
                PhoneProbeCollector(
                    probes_path=settings.phone_probes_path,
                    http_timeout=min(settings.http_timeout, 8.0),
                    opsec_hash_only=opsec_hash_only,
                ),
                DomainIntelAdapter(
                    check_rdap=check_rdap,
                    check_ct=check_rdap,
                    dns_timeout=settings.dns_timeout,
                ),
                EmailProbeCollector(
                    probes_path=settings.email_probes_path,
                    hibp_api_key=settings.hibp_api_key,
                    http_timeout=min(settings.http_timeout, 8.0),
                    opsec_hash_only=opsec_hash_only,
                ),
                HandleEnumCollector(
                    signatures_path=settings.platform_signatures_path,
                    max_concurrency=settings.max_concurrency,
                    http_timeout=settings.pivot_http_timeout,
                    reddit_http_timeout=settings.reddit_http_timeout,
                    reddit_bearer_token=settings.reddit_bearer_token,
                    opsec_hash_only=opsec_hash_only,
                ),
                GitHubIntelCollector(
                    github_token=settings.github_token,
                    http_timeout=min(settings.http_timeout, 8.0),
                    opsec_hash_only=opsec_hash_only,
                ),
                WebCrawlerCollector(
                    http_timeout=min(settings.http_timeout, 7.0),
                ),
                SearchRunnerCollector(
                    brave_search_api_key=settings.brave_search_api_key,
                    google_cse_api_key=settings.google_cse_api_key,
                    google_cse_cx=settings.google_cse_cx,
                    http_timeout=min(settings.http_timeout, 8.0),
                    opsec_hash_only=opsec_hash_only,
                ),
                SocialSearchAdapter(
                    youtube_api_key=settings.youtube_api_key,
                    reddit_bearer_token=settings.reddit_bearer_token,
                    brave_search_api_key=settings.brave_search_api_key,
                    google_cse_api_key=settings.google_cse_api_key,
                    google_cse_cx=settings.google_cse_cx,
                    http_timeout=min(settings.http_timeout, 8.0),
                    opsec_hash_only=opsec_hash_only,
                ),
                DevForumsAdapter(
                    github_token=settings.github_token,
                    stackexchange_key=settings.stackexchange_key,
                    http_timeout=min(settings.http_timeout, 8.0),
                    opsec_hash_only=opsec_hash_only,
                ),
                NewsIntelAdapter(
                    rss_feeds=settings.rss_feeds,
                    http_timeout=min(settings.http_timeout, 8.0),
                ),
                WebArchiveAdapter(
                    urlscan_api_key=settings.urlscan_api_key,
                    http_timeout=min(settings.http_timeout, 8.0),
                ),
                AttackSurfaceAdapter(
                    shodan_api_key=settings.shodan_api_key,
                    censys_api_id=settings.censys_api_id,
                    censys_api_secret=settings.censys_api_secret,
                    enable_dns_bruteforce=enable_dns_bruteforce,
                    enable_lookalike=enable_lookalike,
                    dns_bruteforce_max=settings.dns_bruteforce_max,
                    lookalike_max=settings.lookalike_max,
                    dns_timeout=min(settings.dns_timeout, 3.5),
                    http_timeout=min(settings.http_timeout, 8.0),
                ),
            ]
        )
    adapters.append(
        IndiaRecordsCollector(
            brave_search_api_key=settings.brave_search_api_key,
            google_cse_api_key=settings.google_cse_api_key,
            google_cse_cx=settings.google_cse_cx,
            data_gov_in_api_key=settings.data_gov_in_api_key,
            mca_resource_id=settings.mca_resource_id,
            gstin_api_url=settings.gstin_api_url,
            gstin_api_key=settings.gstin_api_key,
            offline=offline,
            opsec_hash_only=opsec_hash_only,
            http_timeout=min(settings.http_timeout, 8.0),
        )
    )
    return adapters


def build_stage2_enrichers(
    settings: SIIGSettings,
    *,
    offline: bool = False,
    opsec_hash_only: bool = False,
) -> list[BaseAdapter]:
    """Construct Stage 2 name enrichment modules."""
    if offline or opsec_hash_only:
        return []
    return [
        ProfileMetaEnricher(
            http_timeout=min(settings.http_timeout, 7.0),
            enable_playwright_fallback=settings.enable_playwright_fallback,
        ),
        DorkSearchEnricher(
            brave_search_api_key=settings.brave_search_api_key,
            google_cse_api_key=settings.google_cse_api_key,
            google_cse_cx=settings.google_cse_cx,
            http_timeout=min(settings.http_timeout, 8.0),
        ),
        GoogleProfileEnricher(
            endpoint=settings.google_profile_endpoint,
            bearer_token=settings.google_profile_token,
            research_cookie=settings.google_research_cookie,
            http_timeout=min(settings.http_timeout, 8.0),
        ),
    ]


__all__ = [
    "AttackSurfaceAdapter",
    "BaseAdapter",
    "CallerIdKycProvider",
    "DevForumsAdapter",
    "DomainIntelAdapter",
    "DorkSearchEnricher",
    "EmailProbeCollector",
    "GitHubIntelCollector",
    "GoogleProfileEnricher",
    "HandleEnumCollector",
    "IndiaRecordProvider",
    "IndiaRecordsCollector",
    "NewsIntelAdapter",
    "PhoneFootprintAdapter",
    "PhoneMetaAdapter",
    "PhoneProbeCollector",
    "ProfileMetaEnricher",
    "SearchRunnerCollector",
    "SocialSearchAdapter",
    "WebArchiveAdapter",
    "WebCrawlerCollector",
    "build_default_adapters",
    "build_stage2_enrichers",
]
