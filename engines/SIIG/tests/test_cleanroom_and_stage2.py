"""Tests for clean-room dependency removal, native phone_parser, Stage 1 collectors, Stage 2 enrichers, and name correlator."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import httpx
import pytest

from siig.collectors.email_probe import EmailProbeCollector
from siig.collectors.india_records import IndiaRecordsCollector
from siig.collectors.phone_probe import PhoneProbeCollector
from siig.core.correlator import names_match, normalize_candidate_name, rank_candidate_names
from siig.core.phone_parser import parse_and_normalize_phone
from siig.enrichers.dork_search import DorkSearchEnricher, extract_entities_from_snippet
from siig.enrichers.google_profile import GoogleProfileEnricher
from siig.enrichers.profile_meta import ProfileMetaEnricher, parse_profile_html
from siig.normalizer import build_target_input
from siig.orchestrator import run_scan
from siig.schemas import Finding


def test_zero_forbidden_third_party_imports_in_siig() -> None:
    """Ensure zero imports or subprocess calls to phonenumbers, holehe, ignorant, or blackbird."""
    forbidden = {"phonenumbers", "holehe", "ignorant", "blackbird"}
    siig_root = Path(__file__).resolve().parent.parent / "siig"
    for py_file in siig_root.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden, f"{py_file} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden, f"{py_file} imports {node.module}"


def test_native_phone_parser_india_circles_std_voip_and_intl() -> None:
    mumbai = parse_and_normalize_phone("9820012345")
    assert mumbai.e164 == "+919820012345"
    assert mumbai.location == "Mumbai"
    assert "Vodafone Idea" in (mumbai.carrier or "")
    assert mumbai.line_type == "MOBILE"
    assert mumbai.timezones == ["Asia/Kolkata"]

    mh = parse_and_normalize_phone("+91 98234 49055")
    assert mh.location == "Maharashtra & Goa"
    assert "Vodafone Idea" in (mh.carrier or "")

    blr_landline = parse_and_normalize_phone("08022223333")
    assert blr_landline.e164 == "+918022223333"
    assert blr_landline.line_type == "FIXED_LINE"
    assert "Bengaluru" in (blr_landline.location or "")

    tollfree = parse_and_normalize_phone("1800123456")
    assert tollfree.line_type == "TOLL_FREE"

    voip = parse_and_normalize_phone("1409123456")
    assert voip.line_type == "VOIP"

    uk = parse_and_normalize_phone("+44 7700 900077")
    assert uk.region_code == "GB"
    assert uk.line_type == "MOBILE"

    with pytest.raises(ValueError):
        parse_and_normalize_phone("999")


async def test_declarative_phone_probe_and_safety_guard(tmp_path: Path) -> None:
    yaml_probes = tmp_path / "phone_probes.yaml"
    yaml_probes.write_text(
        """
probes:
  - name: SafePublicDirectory
    domain: safe.example
    category: telecom
    triggers_otp: false
    method: GET
    url_template: https://safe.example/lookup?num={digits_full}
    json_equals:
      path: [registered]
      value: true
  - name: UnsafeOtpFlow
    domain: unsafe.example
    triggers_otp: true
    method: POST
    url_template: https://unsafe.example/send-otp
""",
        encoding="utf-8",
    )
    target = build_target_input(phone="9820012345", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        if "safe.example" in str(request.url):
            return httpx.Response(200, json={"registered": True})
        raise AssertionError("Unsafe OTP probe must never execute!")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await PhoneProbeCollector(probes_path=yaml_probes).collect(target, client=client)

    by_plat = {f.platform: f for f in res.findings}
    assert by_plat["SafePublicDirectory"].exists is True
    assert by_plat["UnsafeOtpFlow"].exists is None
    assert by_plat["UnsafeOtpFlow"].error == "skipped_intrusive_probe"


async def test_declarative_email_probe_captcha_and_safety_guard(tmp_path: Path) -> None:
    probes = tmp_path / "email_probes.json"
    probes.write_text(
        json.dumps(
            {
                "probes": [
                    {
                        "name": "CaptchaSite",
                        "domain": "cap.example",
                        "notifies_target": False,
                        "method": "GET",
                        "url_template": "https://cap.example/{email_encoded}",
                    },
                    {
                        "name": "ResetEmailSite",
                        "domain": "reset.example",
                        "notifies_target": True,
                        "method": "POST",
                        "url_template": "https://reset.example/forgot",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    target = build_target_input(email="alice@example.com", check_mx=False)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><div class='cf-turnstile'>Verify you are human</div></html>")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        res = await EmailProbeCollector(probes_path=probes).collect(target, client=client)

    by_plat = {f.platform: f for f in res.findings}
    assert by_plat["CaptchaSite"].error == "captcha_or_waf_gate"
    assert by_plat["ResetEmailSite"].error == "skipped_intrusive_probe"


async def test_stage2_profile_meta_dork_search_and_google_profile() -> None:
    html_sample = """
    <html>
      <head>
        <title>Rahul Sharma (@rsharma) | GitHub</title>
        <meta property="og:title" content="Rahul Sharma - Overview">
        <meta property="og:description" content="Security Architect at Staarken Infosec">
        <meta property="og:image" content="https://cdn.example/avatar.png">
        <script type="application/ld+json">
        {
          "@context": "https://schema.org",
          "@graph": [
            {
              "@type": "Person",
              "name": "Rahul Sharma",
              "alternateName": ["R. Sharma"],
              "jobTitle": "Principal Security Researcher",
              "affiliation": {"@type": "Organization", "name": "Staarken Infosec"},
              "homeLocation": {"@type": "Place", "name": "Mumbai, India"}
            }
          ]
        }
        </script>
      </head>
    </html>
    """
    extracted = parse_profile_html(html_sample, "https://github.com/rsharma")
    assert "Rahul Sharma" in extracted["candidate_names"]
    assert "R. Sharma" in extracted["alternate_names"]
    assert "Principal Security Researcher" in extracted["job_titles"]
    assert "Staarken Infosec" in extracted["affiliations"]
    assert "Mumbai, India" in extracted["locations"]
    assert extracted["image_url"] == "https://cdn.example/avatar.png"

    # Dork snippet entity extraction
    snip = extract_entities_from_snippet(
        "Rahul Sharma - Principal Security Researcher - Staarken Infosec | LinkedIn",
        "Contact Person: Rahul Sharma. Staarken Infosec Pvt Ltd, Mumbai.",
    )
    assert "Rahul Sharma" in snip["extracted_names"]
    assert any("Staarken Infosec Pvt Ltd" in b for b in snip["extracted_businesses"])
    assert snip["extracted_designations"]

    # Full two-stage orchestrated run (mocked HTTP) combining Stage 1 -> Stage 2 -> Ranked candidate_names
    target = build_target_input(
        phone="9820012345",
        email="rsharma@gmail.com",
        manual_usernames=["rsharma"],
        check_mx=False,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "github.com/rsharma" in url:
            return httpx.Response(200, text=html_sample, headers={"Content-Type": "text/html"})
        if "dev.to/rsharma" in url:
            return httpx.Response(
                200,
                text="<html><title>R. Sharma - DEV Community</title><meta property='og:title' content='R. Sharma'></html>",
                headers={"Content-Type": "text/html"},
            )
        if "api.search.brave.com" in url:
            return httpx.Response(
                200,
                json={
                    "web": {
                        "results": [
                            {
                                "url": "https://www.linkedin.com/in/rahul-sharma-sec",
                                "title": "Rahul Sharma - CISO - Staarken Infosec | LinkedIn",
                                "description": "Contact Person: Rahul Sharma (+919820012345)",
                            }
                        ]
                    }
                },
            )
        if "google-research.example" in url:
            return httpx.Response(
                200,
                json={"displayName": "Rahul Sharma", "profileUrl": "https://maps.google.com/maps/contrib/123"},
            )
        return httpx.Response(404)

    class _FakeStage1(ProfileMetaEnricher.__bases__[0]):  # BaseAdapter
        name = "fake_stage1"
        description = "stage 1 stub"
        supported_entities = ("username",)

        def is_applicable(self, t):
            return True

        async def collect(self, t, *, client=None, timeout=None):
            import time as _t
            return self.build_result(
                [
                    self.make_finding(
                        entity_type="username",
                        platform="GitHub",
                        exists=True,
                        url="https://github.com/rsharma",
                        confidence=0.8,
                        signals=["username:rsharma"],
                        metadata={"handle": "rsharma"},
                    ),
                    self.make_finding(
                        entity_type="username",
                        platform="Dev.to",
                        exists=True,
                        url="https://dev.to/rsharma",
                        confidence=0.8,
                        signals=["username:rsharma"],
                        metadata={"handle": "rsharma"},
                    ),
                ],
                started_monotonic=_t.monotonic(),
            )

    # Run Stage 2 enrichers with MockTransport
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        s1_res = await _FakeStage1().collect(target, client=client)
        pm_res = await ProfileMetaEnricher().collect(target, stage1_findings=s1_res.findings, client=client)
        dk_res = await DorkSearchEnricher(brave_search_api_key="br-key").collect(target, client=client)
        gp_res = await GoogleProfileEnricher(
            endpoint="https://google-research.example/lookup?email={email}",
            bearer_token="gtok",
        ).collect(target, client=client)

    combined = [*s1_res.findings, *pm_res.findings, *dk_res.findings, *gp_res.findings]
    ranked = rank_candidate_names(combined)
    assert ranked
    top = ranked[0]
    assert top.canonical_name == "Rahul Sharma"
    assert top.source_count >= 3
    assert top.tier == "High"
    assert top.confidence >= 0.85
    assert "R. Sharma" in top.variants


def test_correlator_initials_and_fuzzy_clustering() -> None:
    assert normalize_candidate_name("Dr. Rahul Sharma") == "Rahul Sharma"
    assert normalize_candidate_name("GitHub") is None
    assert names_match("R. Sharma", "Rahul Sharma") is True
    assert names_match("Rahul K. Sharma", "Rahul Kumar Sharma") is True
    assert names_match("Rahul Sharma", "Priya Patel") is False

    findings = [
        Finding(
            entity_type="record",
            source_tool="profile_meta",
            platform="GitHub (Stage 2 Meta)",
            exists=True,
            url="https://github.com/a",
            metadata={"source_platform": "GitHub", "candidate_names": ["Rahul Sharma"]},
        ),
        Finding(
            entity_type="record",
            source_tool="profile_meta",
            platform="Dev.to (Stage 2 Meta)",
            exists=True,
            url="https://dev.to/a",
            metadata={"source_platform": "Dev.to", "candidate_names": ["R. Sharma"]},
        ),
        Finding(
            entity_type="email",
            source_tool="google_profile",
            platform="Google / Workspace Profile",
            exists=True,
            metadata={"display_name": "rahul sharma"},
        ),
    ]
    ranked = rank_candidate_names(findings)
    assert len(ranked) == 1
    assert ranked[0].canonical_name == "Rahul Sharma"
    assert ranked[0].tier == "High"
    assert ranked[0].source_count == 3


async def test_india_records_kyc_provider_hook() -> None:
    target = build_target_input(phone="9820012345", check_mx=False)

    class DummyKyc:
        plugin_id = "kyc_caller_id"

        async def lookup_phone(self, t, *, client=None, timeout=15.0):
            return [
                Finding(
                    entity_type="phone",
                    source_tool="india_records",
                    platform="Commercial Caller-ID KYC",
                    exists=True,
                    confidence=0.95,
                    metadata={"subscriber_name": "Rahul Sharma"},
                )
            ]

    col = IndiaRecordsCollector(kyc_providers=[DummyKyc()])
    res = await col.collect(target)
    assert any(f.platform == "Commercial Caller-ID KYC" for f in res.findings)
