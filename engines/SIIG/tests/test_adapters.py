"""Tests for SIIG clean-room adapters using mocked HTTP transports and DNS."""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import httpx
import pytest

from siig.adapters.domain_intel import DomainIntelAdapter, fingerprint_mx_provider, grade_email_auth
from siig.adapters.email_profiles import EmailProfilesAdapter
from siig.adapters.india_records_stub import IndiaRecordsStubAdapter
from siig.adapters.phone_footprint import PhoneFootprintAdapter
from siig.adapters.phone_meta import PhoneMetaAdapter
from siig.adapters.username_pivot import DEFAULT_PLATFORMS, UsernamePivotAdapter
from siig.normalizer import build_target_input
from siig.schemas import Finding


async def test_phone_meta_live_twilio_and_vi_note() -> None:
    target = build_target_input(phone="9823449055", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "lookups.twilio.com"
        return httpx.Response(
            200,
            json={
                "valid": True,
                "country_code": "IN",
                "line_type_intelligence": {"carrier_name": "Bharti Airtel", "type": "mobile"},
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await PhoneMetaAdapter(
            twilio_account_sid="AC123",
            twilio_auth_token="secret",
        ).collect(target, client=client)

    by_plat = {f.platform: f for f in res.findings}
    assert "Vodafone Idea" in by_plat["siig_phone_parser"].metadata["carrier"]
    assert by_plat["siig_phone_parser"].metadata["mnp_verified"] is False
    assert by_plat["Twilio Lookup v2"].exists is True
    assert by_plat["Twilio Lookup v2"].metadata["carrier_name"] == "Bharti Airtel"

    # OPSEC hash-only skips outbound carrier lookup.
    called = False

    def fail_handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(fail_handler)) as client:
        res_opsec = await PhoneMetaAdapter(
            twilio_account_sid="AC123",
            twilio_auth_token="secret",
            opsec_hash_only=True,
        ).collect(target, client=client)
    assert called is False
    assert len(res_opsec.findings) == 1


async def test_phone_meta_and_footprint_offline() -> None:
    target = build_target_input(phone="9820012345", check_mx=False)

    meta_res = await PhoneMetaAdapter().collect(target)
    assert meta_res.status.status == "completed"
    assert len(meta_res.findings) == 1
    f = meta_res.findings[0]
    assert f.platform == "siig_phone_parser"
    assert f.metadata["e164"] == "+919820012345"
    assert f.metadata["region_code"] == "IN"
    assert f.metadata["location"] == "Mumbai"

    fp_res = await PhoneFootprintAdapter().collect(target)
    assert fp_res.status.status == "completed"
    platforms = {item.platform for item in fp_res.findings}
    assert "phone_indicator_hashes" in platforms
    assert "WhatsApp (manual link)" in platforms
    assert "Telegram (manual link)" in platforms
    assert "india_numbering_plan" in platforms
    for link_finding in fp_res.findings:
        if "manual link" in link_finding.platform:
            assert link_finding.exists is None
            assert link_finding.confidence == 0.0
            assert link_finding.metadata["verified"] is False


async def test_domain_intel_corporate_rdap_and_webmail_skip() -> None:
    assert fingerprint_mx_provider(["aspmx.l.google.com"]) == "Google Workspace / Gmail"
    assert fingerprint_mx_provider(["mx.zoho.in"]) == "Zoho Mail"
    assert fingerprint_mx_provider(["contoso-com.mail.protection.outlook.com"]) == "Microsoft 365 / Exchange Online"

    corp_target = build_target_input(email="alice@acme-sec.example", check_mx=False)
    corp_target.email.mx_checked = True
    corp_target.email.mx_valid = True
    corp_target.email.mx_records = ["mx.zoho.in"]

    rdap_payload = {
        "ldhName": "acme-sec.example",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2028-01-01T00:00:00Z"},
        ],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc"]]],
            }
        ],
        "nameservers": [{"ldhName": "NS1.ACME-SEC.EXAMPLE"}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.org":
            return httpx.Response(200, json=rdap_payload)
        if request.url.host == "crt.sh":
            return httpx.Response(
                200,
                json=[{"name_value": "*.acme-sec.example\napi.acme-sec.example\nmail.acme-sec.example"}],
            )
        if request.url.path == "/.well-known/security.txt":
            return httpx.Response(200, text="Contact: mailto:sec@acme-sec.example\nExpires: 2027-01-01T00:00:00Z\n")
        return httpx.Response(404)

    fake_dns = {
        "a_records": ["203.0.113.10"],
        "ns_records": ["ns1.acme-sec.example"],
        "spf_records": ["v=spf1 include:zoho.in -all"],
        "dmarc_records": ["v=DMARC1; p=reject"],
        "mta_sts_records": ["v=STSv1; id=20260101"],
        "errors": {},
    }

    with patch("siig.adapters.domain_intel._query_dns_bundle", return_value=fake_dns):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await DomainIntelAdapter(check_rdap=True, check_ct=True).collect(corp_target, client=client)

    assert res.status.status == "completed"
    dns_f = next(f for f in res.findings if f.platform == "dns_posture")
    rdap_f = next(f for f in res.findings if f.platform == "rdap")
    ct_f = next(f for f in res.findings if f.platform == "crt.sh (CT logs)")
    sec_f = next(f for f in res.findings if f.platform == "security.txt")
    # KPI fix: dns_posture must be metadata (exists=None), not a positive account hit!
    assert dns_f.exists is None
    assert dns_f.metadata["auth_grade"] == "A"
    assert dns_f.metadata["spoofing_risk"] == "low"
    assert dns_f.metadata["classification"] == "custom_or_corporate"
    assert dns_f.metadata["mail_provider"] == "Zoho Mail"
    assert rdap_f.exists is True
    assert rdap_f.metadata["registrar"] == "Example Registrar Inc"
    assert ct_f.exists is True
    assert "api.acme-sec.example" in ct_f.metadata["subdomains"]
    assert sec_f.exists is True

    weak = grade_email_auth(["v=spf1 ~all"], ["v=DMARC1; p=none"])
    assert weak["spoofing_risk"] == "high"
    assert weak["auth_grade"] in {"D", "F"}

    # Webmail domains skip RDAP requests.
    gmail_target = build_target_input(email="bob@gmail.com", check_mx=False)
    called_rdap = False

    def gmail_handler(request: httpx.Request) -> httpx.Response:
        nonlocal called_rdap
        called_rdap = True
        return httpx.Response(500)

    with patch("siig.adapters.domain_intel._query_dns_bundle", return_value=fake_dns):
        async with httpx.AsyncClient(transport=httpx.MockTransport(gmail_handler)) as client:
            res2 = await DomainIntelAdapter(check_rdap=True).collect(gmail_target, client=client)
    assert called_rdap is False
    assert res2.findings[0].metadata["classification"] == "consumer_webmail"


async def test_email_profiles_adapter_mocked_responses() -> None:
    target = build_target_input(email="alice@example.com", check_mx=False)
    sha = hashlib.sha256(b"alice@example.com").hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if f"gravatar.com/{sha}.json" in url:
            return httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "displayName": "Alice Sec",
                            "preferredUsername": "alice",
                            "profileUrl": "https://gravatar.com/alice",
                            "currentLocation": "Mumbai",
                        }
                    ]
                },
            )
        if "keys.openpgp.org" in url:
            return httpx.Response(200, text="-----BEGIN PGP PUBLIC KEY BLOCK-----\nabc\n-----END PGP PUBLIC KEY BLOCK-----")
        if "api.github.com/search/users" in url:
            return httpx.Response(403, json={"message": "API rate limit exceeded"})
        if "haveibeenpwned.com" in url:
            assert request.headers.get("hibp-api-key") == "test-key"
            return httpx.Response(200, json=[{"Name": "ExampleBreach"}])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = EmailProfilesAdapter(hibp_api_key="test-key")
        res = await adapter.collect(target, client=client)

    assert res.status.status == "partial"
    by_plat = {f.platform: f for f in res.findings}
    assert by_plat["Gravatar"].exists is True
    assert by_plat["Gravatar"].metadata["preferred_username"] == "alice"
    assert by_plat["OpenPGP Keyserver"].exists is True
    assert by_plat["GitHub (public email)"].exists is None
    assert by_plat["GitHub (public email)"].error == "rate_limited"
    assert by_plat["Have I Been Pwned"].exists is True
    assert by_plat["Have I Been Pwned"].metadata["breach_count"] == 1
    assert by_plat["Gravatar"].metadata["outbound_exposure"] == "sha256_hash"
    assert by_plat["OpenPGP Keyserver"].metadata["outbound_exposure"] == "plaintext_email"

    # OPSEC hash-only mode checks ONLY Gravatar.
    seen_urls: list[str] = []

    def opsec_handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(opsec_handler)) as client:
        opsec_res = await EmailProfilesAdapter(hibp_api_key="test-key", opsec_hash_only=True).collect(
            target, client=client
        )
    assert len(seen_urls) == 1 and "gravatar.com" in seen_urls[0]
    assert "alice@example.com" not in seen_urls[0]
    assert len(opsec_res.findings) == 1


async def test_username_pivot_adapter_handles_hits_404_429_and_timeout() -> None:
    assert len(DEFAULT_PLATFORMS) == 20
    target = build_target_input(email="alice@example.com", check_mx=False)
    specs = tuple(
        s for s in DEFAULT_PLATFORMS if s.name in {"GitHub", "GitLab", "Reddit", "Hacker News", "Telegram", "YouTube", "Medium"}
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "api.github.com/users/alice" in url:
            return httpx.Response(200, json={"login": "alice", "html_url": "https://github.com/alice", "public_repos": 12})
        if "gitlab.com/api/v4/users" in url:
            return httpx.Response(200, json=[])
        if "reddit.com" in url:
            assert request.headers.get("authorization") == "Bearer tok"
            return httpx.Response(429)
        if "hacker-news.firebaseio.com" in url:
            raise httpx.ReadTimeout("simulated timeout", request=request)
        if "t.me/alice" in url:
            return httpx.Response(200, text='<div class="tgme_page_title"><span>Alice Channel</span></div>')
        if "youtube.com/@alice" in url:
            return httpx.Response(200, text='<meta property="og:title" content="Alice YT">channel_id=UC123')
        if "medium.com/feed/@alice" in url:
            return httpx.Response(200, text='<?xml version="1.0"?><rss><channel><title><![CDATA[Alice Blog]]></title></channel></rss>')
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = UsernamePivotAdapter(platforms=specs, max_concurrency=4, reddit_bearer_token="tok")
        res = await adapter.collect(target, client=client)

    assert res.status.status == "partial"
    by_plat = {f.platform: f for f in res.findings}
    assert by_plat["GitHub"].exists is True
    assert by_plat["GitHub"].metadata["public_repos"] == 12
    assert by_plat["GitLab"].exists is False
    assert by_plat["Reddit"].error == "rate_limited"
    assert by_plat["Hacker News"].error is not None and "tarpit_or_timeout" in by_plat["Hacker News"].error
    assert by_plat["Telegram"].exists is True
    assert by_plat["Telegram"].metadata["matched_label"] == "Alice Channel"
    assert by_plat["YouTube"].exists is True
    assert by_plat["Medium"].exists is True

    # Soft-200 Telegram page without tgme_page_title must be treated as NOT found.
    def tg_miss(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><body>If you have Telegram, you can contact</body></html>")

    tg_spec = tuple(s for s in DEFAULT_PLATFORMS if s.name == "Telegram")
    async with httpx.AsyncClient(transport=httpx.MockTransport(tg_miss)) as client:
        miss_res = await UsernamePivotAdapter(platforms=tg_spec).collect(target, client=client)
    assert miss_res.findings[0].exists is False


async def test_india_records_stub_and_custom_provider() -> None:
    target = build_target_input(phone="9820012345", email="alice@example.com", check_mx=False)

    stub_res = await IndiaRecordsStubAdapter().collect(target)
    assert stub_res.status.status == "stub"
    stub_meta = stub_res.findings[0].metadata
    assert stub_meta["manual_search_dorks"]
    assert any("site:gov.in" in q for q in stub_meta["manual_search_dorks"])
    assert any("site:facebook.com" in q for q in stub_meta["manual_search_dorks"])
    assert any("site:zaubacorp.com" in q for q in stub_meta["manual_search_dorks"])
    assert any(d["google_url"].startswith("https://www.google.com/search?q=") for d in stub_meta["dork_links"])
    assert any("Facebook" in sl["platform"] for sl in stub_meta["manual_social_links"])

    # Mock Brave Search API returning an indexed Facebook match.
    def brave_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("x-subscription-token") == "brave-key"
        return httpx.Response(
            200,
            json={
                "web": {
                    "results": [
                        {
                            "url": "https://www.facebook.com/alice",
                            "title": "Alice on Facebook",
                            "description": "Public profile",
                        }
                    ]
                }
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(brave_handler)) as client:
        brave_res = await IndiaRecordsStubAdapter(brave_search_api_key="brave-key").collect(
            target, client=client
        )
    assert brave_res.status.status == "completed"
    assert any(f.exists is True and "facebook.com" in (f.url or "") for f in brave_res.findings)

    class DummyProvider:
        plugin_id = "mca_din"

        async def lookup(self, target_in, *, client=None, timeout=15.0):
            return [
                Finding(
                    entity_type="record",
                    source_tool="india_records_stub",
                    platform="mca_din",
                    exists=True,
                    confidence=0.9,
                    metadata={"cin": "U00000XX2025PTC000001"},
                )
            ]

    live_stub = IndiaRecordsStubAdapter(providers=[DummyProvider()])
    res = await live_stub.collect(target)
    assert res.status.status == "completed"
    assert res.findings[0].platform == "mca_din"
    assert res.findings[0].exists is True
