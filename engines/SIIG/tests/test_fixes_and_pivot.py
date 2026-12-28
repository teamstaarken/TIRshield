"""Regression & integration tests for OPSEC isolation, redaction, DNS grading, collectors, and pivoting."""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import patch

import httpx

from siig.adapters.domain_intel import _decode_dns_rdata, _query_dns_bundle, grade_email_auth
from siig.collectors.github_intel import GitHubIntelCollector
from siig.collectors.search_runner import SearchRunnerCollector, extract_leads_from_search_row
from siig.collectors.web_crawler import WebCrawlerCollector
from siig.config import SIIGSettings
from siig.core.pivot import run_iterative_pivots
from siig.normalizer import build_target_input
from siig.orchestrator import redact_report, run_scan
from siig.schemas import CandidateNameCluster, Finding


async def test_opsec_hash_only_zero_plaintext_outbound(tmp_path: Path, monkeypatch) -> None:
    """Ensure opsec_hash_only=True transmits ONLY Gravatar email SHA-256 and never plaintext PII."""
    secret_email = "secretalice@gmail.com"
    secret_phone = "9820012345"
    expected_gravatar_sha = hashlib.sha256(secret_email.encode("utf-8")).hexdigest()
    recorded_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        recorded_urls.append(str(request.url))
        if expected_gravatar_sha in str(request.url):
            return httpx.Response(200, json={"entry": [{"displayName": "Alice S"}]})
        return httpx.Response(404)

    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: real_async_client(
            transport=httpx.MockTransport(handler),
            headers=kw.get("headers"),
        ),
    )

    cfg = SIIGSettings(logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports")
    target = build_target_input(phone=secret_phone, email=secret_email, check_mx=False)

    report = await run_scan(
        target,
        settings=cfg,
        offline=False,
        check_rdap=False,
        opsec_hash_only=True,
        enable_dns_bruteforce=False,
        enable_lookalike=False,
        max_pivot_hops=2,
        write_audit=False,
    )

    assert any(expected_gravatar_sha in u for u in recorded_urls)
    for url in recorded_urls:
        low = url.lower()
        assert secret_phone not in low
        assert "2345" not in low
        assert "secretalice" not in low
        assert secret_email not in low

    dev_status = next(s for s in report.tool_statuses if s.name == "dev_forums")
    soc_status = next(s for s in report.tool_statuses if s.name == "social_search")
    assert dev_status.status == "skipped"
    assert soc_status.status == "skipped"


async def test_redaction_strips_email_local_part_trailing_phone_and_hashes(tmp_path: Path) -> None:
    """Verify redact_report removes email local-parts, trailing 4 phone digits, and phone SHA hashes."""
    secret_phone = "9820012345"
    secret_email = "secretalice@gmail.com"
    e164_sha = hashlib.sha256(b"+919820012345").hexdigest()
    digits_sha = hashlib.sha256(b"919820012345").hexdigest()
    email_sha = hashlib.sha256(secret_email.encode("utf-8")).hexdigest()

    target = build_target_input(
        phone=secret_phone,
        email=secret_email,
        profile_urls=["https://github.com/secretalice"],
        manual_usernames=["secretalice_dev"],
        check_mx=False,
    )
    cfg = SIIGSettings(logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports")
    report = await run_scan(target, settings=cfg, offline=True, write_audit=False)

    # Inject synthetic CandidateNameCluster and Gravatar hit containing sensitive values
    extra_finding = Finding(
        entity_type="email",
        source_tool="email_probe",
        platform="Gravatar",
        exists=True,
        url=f"https://gravatar.com/{email_sha}",
        metadata={"preferred_username": "secretalice", "email_sha256": email_sha},
        confidence=0.85,
    )
    report = report.model_copy(
        update={
            "findings": [*report.findings, extra_finding],
            "candidate_names": [
                CandidateNameCluster(
                    canonical_name="secretalice",
                    confidence=0.8,
                    tier="Medium",
                    source_count=2,
                    sources=["Gravatar", "GitHub"],
                    source_urls=["https://github.com/secretalice"],
                )
            ],
        }
    )

    redacted = redact_report(report)
    raw_json = redacted.model_dump_json()

    assert "secretalice" not in raw_json
    assert "9820012345" not in raw_json
    assert "2345" not in raw_json
    assert e164_sha not in raw_json
    assert digits_sha not in raw_json
    assert email_sha not in raw_json
    assert "••••••@gmail.com" in raw_json
    assert "[REDACTED-HASH-OMITTED]" in raw_json
    assert "[REDACTED-EMAIL-HASH]" in raw_json
    assert "https://redacted.invalid/profile" in raw_json
    assert redacted.target.phone is not None
    assert redacted.target.phone.e164 == "+91••••••••••"


def test_dns_txt_multichunk_redirect_and_errors() -> None:
    """Verify multi-chunk TXT join, 1-hop SPF redirect=, duplicate SPF PermError, and DMARC checks."""

    class FakeTxtRecord:
        def __init__(self, *chunks: bytes) -> None:
            self.strings = chunks

    rec = FakeTxtRecord(b"v=spf1 include:_spf.acme.in ", b"-all")
    assert _decode_dns_rdata(rec, "TXT") == "v=spf1 include:_spf.acme.in -all"

    # Mock dns.resolver.Resolver to test 1-hop redirect= resolution
    class FakeResolver:
        timeout = 3.0
        lifetime = 5.0

        def resolve(self, qname: str, rdtype: str):
            if qname == "example.org" and rdtype == "TXT":
                return [FakeTxtRecord(b"v=spf1 redirect=_spf.delegate.example")]
            if qname == "_spf.delegate.example" and rdtype == "TXT":
                return [FakeTxtRecord(b"v=spf1 ip4:203.0.113.0/24 ", b"-all")]
            if qname == "_dmarc.example.org" and rdtype == "TXT":
                return [FakeTxtRecord(b"v=DMARC1; p=reject; rua=mailto:dmarc@example.org")]
            return []

    with patch("siig.adapters.domain_intel.dns.resolver.Resolver", return_value=FakeResolver()):
        bundle = _query_dns_bundle("example.org")

    grade = grade_email_auth(
        bundle["spf_records"],
        bundle["dmarc_records"],
        mta_sts_present=True,
        resolved_spf_records=bundle["resolved_spf_records"],
    )
    assert grade["spf_status"] == "hard_fail"
    assert grade["auth_grade"] == "A"

    # Duplicate SPF records -> PermError
    dup = grade_email_auth(["v=spf1 -all", "v=spf1 ~all"], ["v=DMARC1; p=reject"])
    assert dup["spf_status"] == "permerror_multiple_records"
    assert dup["spf_errors"]
    assert dup["auth_grade"] != "A"

    # Missing p= in DMARC -> syntax error
    bad_dmarc = grade_email_auth(["v=spf1 -all"], ["v=DMARC1; rua=mailto:dmarc@example.org"])
    assert bad_dmarc["dmarc_status"] == "syntax_error_missing_p"
    assert bad_dmarc["dmarc_errors"]

    # Partial pct=50 DMARC -> flagged and capped below A
    pct_dmarc = grade_email_auth(["v=spf1 -all"], ["v=DMARC1; p=reject; pct=50"], mta_sts_present=True)
    assert any("50%" in err for err in pct_dmarc["dmarc_errors"])
    assert pct_dmarc["auth_grade"] == "B"


async def test_search_runner_extracts_leads() -> None:
    leads = extract_leads_from_search_row(
        "https://github.com/fortifysec",
        "Fortify Solutions Pvt Ltd on GitHub",
        "Security engineering portal at fortifysolutions.in",
    )
    assert "fortifysec" in leads["discovered_handles"]
    assert "fortifysolutions.in" in leads["discovered_domains"]
    assert any("Fortify Solutions" in c for c in leads["discovered_companies"])

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.search.brave.com":
            return httpx.Response(
                200,
                json={
                    "web": {
                        "results": [
                            {
                                "url": "https://fortifysolutions.in/about",
                                "title": "Fortify Solutions Pvt Ltd - About Us",
                                "description": "Contact hello@fortifysolutions.in or github.com/fortifysec",
                            }
                        ]
                    }
                },
            )
        return httpx.Response(404)

    target = build_target_input(company_name="Fortify Solutions", check_mx=False)
    collector = SearchRunnerCollector(brave_search_api_key="test-brave-key", max_queries=1)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await collector.collect(target, client=client)

    assert res.status.status == "completed"
    assert len(res.findings) >= 1
    meta = res.findings[0].metadata
    assert "fortifysolutions.in" in meta["discovered_domains"]
    assert "fortifysec" in meta["discovered_handles"]


async def test_web_crawler_extracts_contacts_jsonld_social_and_pdf() -> None:
    home_html = """<!doctype html>
    <html><head>
      <title>Fortify Solutions</title>
      <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Organization","name":"Fortify Solutions Pvt Ltd",
         "sameAs":["https://github.com/fortifysec","https://www.linkedin.com/company/fortify-solutions"]}
      </script>
    </head><body>
      <a href="/contact">Contact Us</a>
      <a href="/brochure.pdf">Security Brochure</a>
      <a href="mailto:sec@fortifysolutions.in">Email</a>
    </body></html>"""
    contact_html = """<!doctype html>
    <html><head><title>Contact Fortify</title></head><body>
      <p>Call <a href="tel:+919820012345">+91 98200 12345</a></p>
      <a href="https://x.com/fortifysec">X</a>
    </body></html>"""
    pdf_bytes = b"%PDF-1.4\n1 0 obj<< /Author (Jane Doe) /Creator (Fortify Writer) >>endobj\n%%EOF"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, text=home_html)
        if request.url.path == "/contact":
            return httpx.Response(200, text=contact_html)
        if request.url.path == "/brochure.pdf":
            return httpx.Response(200, content=pdf_bytes, headers={"content-type": "application/pdf"})
        return httpx.Response(404)

    target = build_target_input(domain="fortifysolutions.in", check_mx=False)
    crawler = WebCrawlerCollector(max_pages=4, max_docs=1)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await crawler.collect(target, client=client)

    assert res.status.status == "completed"
    crawl_f = next(f for f in res.findings if f.platform == "Website Crawler")
    meta = crawl_f.metadata
    assert "sec@fortifysolutions.in" in meta["discovered_emails"]
    assert "+919820012345" in meta["discovered_phones"]
    assert "fortifysec" in meta["discovered_handles"]
    assert "Fortify Solutions Pvt Ltd" in meta["discovered_companies"]
    assert "Jane Doe" in meta["candidate_names"]
    assert meta["document_metadata"][0]["author"] == "Jane Doe"
    assert any(f.platform == "GitHub (site link)" for f in res.findings)


async def test_github_intel_collects_repos_commits_and_org_members() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/users/octosec":
            return httpx.Response(
                200,
                json={
                    "login": "octosec",
                    "type": "User",
                    "name": "Octo Security",
                    "company": "@fortifysolutions",
                    "blog": "https://fortifysolutions.in",
                    "twitter_username": "octosec_x",
                    "html_url": "https://github.com/octosec",
                },
            )
        if path == "/users/octosec/repos":
            return httpx.Response(
                200,
                json=[{"full_name": "octosec/scanner", "language": "Python", "homepage": "https://docs.fortifysolutions.in", "stargazers_count": 12}],
            )
        if path == "/users/octosec/events/public":
            return httpx.Response(
                200,
                json=[
                    {
                        "type": "PushEvent",
                        "payload": {
                            "commits": [
                                {"author": {"name": "Octo Dev", "email": "dev@fortifysolutions.in"}}
                            ]
                        },
                    }
                ],
            )
        if path == "/users/octosec/orgs":
            return httpx.Response(200, json=[{"login": "fortify-org"}])
        if path == "/users/fortify-org/public_members" or path == "/orgs/fortify-org/public_members":
            return httpx.Response(200, json=[{"login": "alice_member"}])
        return httpx.Response(404)

    target = build_target_input(profile_urls=["https://github.com/octosec"], check_mx=False)
    collector = GitHubIntelCollector()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await collector.collect(target, client=client)

    assert res.status.status == "completed"
    meta = res.findings[0].metadata
    assert "dev@fortifysolutions.in" in meta["discovered_emails"]
    assert "fortifysolutions.in" in meta["discovered_domains"]
    assert "docs.fortifysolutions.in" in meta["discovered_domains"]
    assert "octosec_x" in meta["discovered_handles"]
    assert "fortify-org" in meta["organizations"]
    assert "Octo Dev" in meta["candidate_names"]


async def test_iterative_pivot_expands_leads_and_stage2_enriches_seeds(tmp_path: Path) -> None:
    """Confirm Search lead -> Hop 1 crawler/GitHub -> Hop 2 member pivot -> Stage 2 profile meta."""
    from siig.enrichers.profile_meta import ProfileMetaEnricher

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        if host == "api.github.com":
            if path == "/users/seeduser":
                return httpx.Response(
                    200,
                    json={
                        "login": "seeduser",
                        "type": "User",
                        "name": "Seed Analyst",
                        "blog": "https://pivotcorp.in",
                        "html_url": "https://github.com/seeduser",
                    },
                )
            if path == "/users/seeduser/orgs":
                return httpx.Response(200, json=[{"login": "pivotorg"}])
            if path == "/users/pivotorg":
                return httpx.Response(
                    200,
                    json={"login": "pivotorg", "type": "Organization", "html_url": "https://github.com/pivotorg"},
                )
            if path == "/orgs/pivotorg/public_members":
                return httpx.Response(200, json=[{"login": "hidden_member"}])
            return httpx.Response(404, json=[])
        if host == "pivotcorp.in" and path == "/":
            return httpx.Response(
                200,
                text='<html><head><title>Pivot Corp</title></head><body><a href="mailto:ops@pivotcorp.in">ops</a></body></html>',
            )
        if host == "github.com" and path == "/seeduser":
            return httpx.Response(
                200,
                text='<html><head><title>Seed Analyst (seeduser) · GitHub</title><meta property="og:title" content="Seed Analyst"></head><body></body></html>',
            )
        return httpx.Response(404)

    target = build_target_input(profile_urls=["https://github.com/seeduser"], check_mx=False)
    cfg = SIIGSettings(logs_dir=tmp_path / "logs", reports_dir=tmp_path / "reports", max_pivot_hops=2)

    # Initial Stage 1 synthetic search lead referencing GitHub user `seeduser` and domain `pivotcorp.in`
    initial_findings = [
        Finding(
            entity_type="record",
            source_tool="search_runner",
            platform="Search Lead (github.com)",
            exists=True,
            url="https://github.com/seeduser",
            metadata={"discovered_handles": ["seeduser"], "discovered_domains": ["pivotcorp.in"]},
            confidence=0.75,
        )
    ]

    with patch(
        "siig.adapters.domain_intel._query_dns_bundle",
        return_value={"a_records": [], "ns_records": [], "spf_records": [], "dmarc_records": [], "mta_sts_records": [], "errors": {}},
    ):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            pivot_findings, pivot_statuses = await run_iterative_pivots(
                target,
                initial_findings,
                client,
                cfg,
                max_hops=2,
                check_rdap=False,
            )
            stage2_res = await ProfileMetaEnricher().collect(
                target,
                stage1_findings=initial_findings + pivot_findings,
                client=client,
            )

    assert len(pivot_statuses) >= 1
    assert any(
        f.platform == "Website Crawler" and "ops@pivotcorp.in" in (f.metadata.get("discovered_emails") or [])
        for f in pivot_findings
    )
    assert any(
        f.platform == "GitHub Intel" and f.metadata.get("login") == "pivotorg"
        for f in pivot_findings
    )
    assert stage2_res.status.status == "completed"
    assert any(
        "Seed Analyst" in (f.metadata.get("candidate_names") or [])
        for f in stage2_res.findings
    )
