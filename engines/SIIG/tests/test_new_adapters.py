"""Tests for new SIIG clean-room collectors (social, dev/forums, news, web, attack, India)."""

from __future__ import annotations

import io
import zipfile
from unittest.mock import patch

import httpx
import pytest

from siig.adapters.attack_surface import AttackSurfaceAdapter
from siig.adapters.dev_forums import DevForumsAdapter
from siig.adapters.india_records_stub import IndiaRecordsStubAdapter
from siig.adapters.news_intel import NewsIntelAdapter, parse_rss_or_atom_feed
from siig.adapters.social_search import SocialSearchAdapter
from siig.adapters.web_archive import (
    WebArchiveAdapter,
    extract_ooxml_core_metadata,
    extract_pdf_info_metadata,
)
from siig.normalizer import build_target_input, compute_gstin_check_digit
from siig.schemas import Finding


async def test_social_search_adapter_mocked() -> None:
    target = build_target_input(
        domain="staarken.example",
        company_name="Staarken Infosec",
        check_mx=False,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "searchActors" in url:
            return httpx.Response(
                200,
                json={"actors": [{"handle": "staarken.bsky.social", "displayName": "Staarken Infosec"}]},
            )
        if "mastodon.social" in url:
            return httpx.Response(
                200,
                json=[{"acct": "staarken", "url": "https://mastodon.social/@staarken", "followers_count": 42}],
            )
        if "googleapis.com/youtube/v3/search" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": {"channelId": "UC123"},
                            "snippet": {"channelTitle": "Staarken Official", "publishedAt": "2024-01-01T00:00:00Z"},
                        }
                    ]
                },
            )
        if "oauth.reddit.com" in url:
            return httpx.Response(
                200,
                json={"data": {"children": [{"data": {"permalink": "/r/netsec/comments/1/post", "title": "Staarken"}}]}},
            )
        if "api.search.brave.com" in url:
            return httpx.Response(
                200,
                json={
                    "web": {
                        "results": [
                            {"url": "https://www.linkedin.com/company/staarken", "title": "Staarken"},
                            {"url": "https://x.com/staarken", "title": "Staarken X"},
                            {"url": "https://www.instagram.com/staarken", "title": "Staarken IG"},
                        ]
                    }
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = SocialSearchAdapter(
            youtube_api_key="yt-key",
            reddit_bearer_token="rd-tok",
            brave_search_api_key="br-key",
        )
        res = await adapter.collect(target, client=client)

    assert res.status.status == "completed"
    plats = {f.platform for f in res.findings if f.exists is True}
    assert "Bluesky (search)" in plats
    assert "Mastodon (search)" in plats
    assert "YouTube Data API" in plats
    assert "Reddit (OAuth post)" in plats
    assert "LinkedIn (indexed)" in plats
    assert "X / Twitter (indexed)" in plats
    assert "Instagram (indexed)" in plats


async def test_dev_forums_adapter_mocked() -> None:
    target = build_target_input(email="dev@staarken.example", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "hn.algolia.com" in url:
            return httpx.Response(
                200,
                json={"hits": [{"objectID": "999", "title": "Show HN: staarken.example", "created_at": "2025-02-01T10:00:00Z"}]},
            )
        if "api.stackexchange.com" in url:
            return httpx.Response(
                200,
                json={"items": [{"link": "https://stackoverflow.com/questions/1", "title": "staarken.example error", "tags": ["python"]}]},
            )
        if "api.github.com/search/commits" in url:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "html_url": "https://github.com/acme/repo/commit/abc",
                            "commit": {"message": "fix config", "author": {"email": "dev@staarken.example", "date": "2025-03-01T00:00:00Z"}},
                            "repository": {"full_name": "acme/repo"},
                        }
                    ]
                },
            )
        if "api.github.com/search/code" in url:
            return httpx.Response(
                200,
                json={"items": [{"html_url": "https://github.com/acme/repo/blob/main/.env.example", "path": ".env.example", "repository": {"full_name": "acme/repo"}}]},
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await DevForumsAdapter(github_token="gh-tok").collect(target, client=client)

    assert res.status.status == "completed"
    plats = {f.platform for f in res.findings if f.exists is True}
    assert {"Hacker News (Algolia)", "Stack Exchange API", "GitHub Commits", "GitHub Code Search"} <= plats


async def test_news_intel_gdelt_and_xxe_safe_rss() -> None:
    rss_xml = """<?xml version="1.0"?>
    <rss version="2.0"><channel>
      <item><title>Staarken Infosec publishes advisory</title><link>https://news.example/1</link><pubDate>Mon, 01 Dec 2026 00:00:00 GMT</pubDate></item>
      <item><title>Unrelated news</title><link>https://news.example/2</link></item>
    </channel></rss>"""
    hits = parse_rss_or_atom_feed(rss_xml, "Staarken", "https://feed.example/rss")
    assert len(hits) == 1
    assert hits[0]["url"] == "https://news.example/1"

    with pytest.raises(ValueError, match="DOCTYPE"):
        parse_rss_or_atom_feed('<!DOCTYPE foo [<!ENTITY xxe "bad">]><rss/>', "Staarken", "https://feed.example/rss")

    target = build_target_input(company_name="Staarken Infosec", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        if "api.gdeltproject.org" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "articles": [
                        {
                            "url": "https://reuters.example/staarken",
                            "title": "Staarken Infosec expansion",
                            "domain": "reuters.example",
                            "seendate": "20261201T000000Z",
                        }
                    ]
                },
            )
        return httpx.Response(200, text=rss_xml)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await NewsIntelAdapter(rss_feeds=["https://feed.example/rss"]).collect(target, client=client)

    assert res.status.status == "completed"
    assert len([f for f in res.findings if f.exists is True]) == 2


async def test_web_archive_and_document_metadata_extractors() -> None:
    pdf_bytes = b"%PDF-1.4\n1 0 obj<< /Author (Alice Analyst) /Producer (LibreOffice) >>endobj"
    assert extract_pdf_info_metadata(pdf_bytes) == {"author": "Alice Analyst", "producer": "LibreOffice"}

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            '<cp:coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/" '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties">'
            "<dc:creator>Bob Author</dc:creator></cp:coreProperties>",
        )
    assert extract_ooxml_core_metadata(buf.getvalue()) == {"creator": "Bob Author"}

    target = build_target_input(domain="staarken.example", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "web.archive.org" in url:
            return httpx.Response(
                200,
                json=[
                    ["timestamp", "original", "mimetype", "statuscode"],
                    ["20250101000000", "https://staarken.example/backup.sql", "text/plain", "200"],
                ],
            )
        if "urlscan.io" in url:
            return httpx.Response(
                200,
                json={"results": [{"page": {"ip": "203.0.113.5", "server": "nginx", "title": "Staarken"}, "task": {"time": "2026-01-01T00:00:00Z"}}]},
            )
        if url.endswith("/robots.txt"):
            return httpx.Response(200, text="User-agent: *\nDisallow: /admin\n")
        return httpx.Response(200, text="<html><title>Staarken</title><meta name='generator' content='Hugo'></html>", headers={"Server": "nginx"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await WebArchiveAdapter().collect(target, client=client)

    by_plat = {f.platform: f for f in res.findings}
    assert by_plat["Wayback Machine CDX"].exists is True
    assert by_plat["Wayback Machine CDX"].metadata["interesting_files"]
    assert by_plat["urlscan.io"].exists is True
    assert "203.0.113.5" in by_plat["urlscan.io"].metadata["observed_ips"]
    assert by_plat["Public Web & Tech Headers"].metadata["generator"] == "Hugo"
    assert "/admin" in by_plat["Public Web & Tech Headers"].metadata["robots_disallow_sample"]


async def test_attack_surface_adapter_mocked() -> None:
    target = build_target_input(domain="staarken.example", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "internetdb.shodan.io" in url:
            return httpx.Response(200, json={"ports": [80, 443], "vulns": ["CVE-2024-0001"], "cpes": ["cpe:/a:nginx:nginx"]})
        if "api.shodan.io" in url:
            return httpx.Response(200, json={"matches": [{"ip_str": "203.0.113.10", "port": 443, "product": "nginx"}]})
        if "search.censys.io" in url:
            return httpx.Response(200, json={"result": {"hits": [{"ip": "203.0.113.10", "services": [{"port": 443, "service_name": "HTTPS"}]}]}})
        return httpx.Response(404)

    with (
        patch("siig.adapters.attack_surface._resolve_a_and_mx", return_value=(["203.0.113.10"], [])),
        patch("siig.adapters.attack_surface._bruteforce_subdomains_sync", return_value=(False, [{"subdomain": "api.staarken.example", "ips": ["203.0.113.11"]}])),
        patch("siig.adapters.attack_surface._check_lookalikes_sync", return_value=[{"domain": "staarken-login.example", "ips": ["198.51.100.7"], "mx_records": ["mx.evil.example"]}]),
    ):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            adapter = AttackSurfaceAdapter(
                shodan_api_key="sh-key",
                censys_api_id="cid",
                censys_api_secret="csec",
            )
            res = await adapter.collect(target, client=client)

    by_plat = {f.platform: f for f in res.findings}
    assert by_plat["Scoped DNS Subdomains"].exists is True
    assert by_plat["Lookalike Domain (Active DNS)"].exists is True
    assert by_plat["Lookalike Domain (Active DNS)"].metadata["phishing_risk"] == "high"
    assert by_plat["Shodan InternetDB"].exists is True
    assert by_plat["Shodan API"].exists is True
    assert by_plat["Censys API"].exists is True


async def test_india_records_mca_datagov_gstin_and_manual_ecourts() -> None:
    prefix14 = "27AABCS1234F1Z"
    gstin = prefix14 + compute_gstin_check_digit(prefix14)
    target = build_target_input(
        company_name="Staarken Infosec Pvt Ltd",
        cin="U72900MH2020PTC123456",
        gstin=gstin,
        check_mx=False,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.data.gov.in" in url:
            return httpx.Response(
                200,
                json={
                    "records": [
                        {
                            "CIN": "U72900MH2020PTC123456",
                            "CompanyName": "STAARKEN INFOSEC PRIVATE LIMITED",
                            "CompanyStatus": "Active",
                            "CompanyRegistrationdate_date": "2020-05-12",
                        }
                    ]
                },
            )
        if "gsp.example" in url:
            return httpx.Response(200, json={"data": {"lgnm": "STAARKEN INFOSEC PVT LTD", "sts": "Active", "rgdt": "01/06/2020"}})
        if "api.search.brave.com" in url:
            return httpx.Response(200, json={"web": {"results": [{"url": "https://www.sebi.gov.in/order/1", "title": "SEBI Order"}]}})
        return httpx.Response(404)

    class DinStubProvider:
        plugin_id = "din_lookup"

        async def lookup(self, target_in, *, client=None, timeout=15.0):
            return [Finding(entity_type="record", source_tool="india_records_stub", platform="din_lookup", exists=True, confidence=0.9, metadata={"din": "00001234"})]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = IndiaRecordsStubAdapter(
            providers=[DinStubProvider()],
            data_gov_in_api_key="dg-key",
            gstin_api_url="https://gsp.example/gst/{gstin}",
            gstin_api_key="gsp-key",
            brave_search_api_key="br-key",
        )
        res = await adapter.collect(target, client=client)

    plats = {f.platform for f in res.findings}
    assert "MCA CIN Decoder" in plats
    assert "GSTIN Checksum & PAN Decoder" in plats
    assert "MCA Master Data (data.gov.in)" in plats
    assert "GSTIN GSP API" in plats
    assert "din_lookup" in plats
    mca_f = next(f for f in res.findings if f.platform == "MCA Master Data (data.gov.in)")
    assert "din_lookup" in mca_f.metadata["directors_note"]
    stub_meta = next(f for f in res.findings if f.platform == "india_public_records").metadata
    assert any("e-Courts" in p["platform"] for p in stub_meta["manual_portal_links"])
