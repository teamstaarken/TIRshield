"""Two-stage async orchestration, deduplication, two-signal matching, name ranking & graph."""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
import urllib.parse
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from siig import __version__
from siig.adapters import BaseAdapter, build_default_adapters, build_stage2_enrichers
from siig.audit import append_audit_entry
from siig.config import SIIGSettings, get_settings
from siig.core.correlator import rank_candidate_names
from siig.core.pivot import run_iterative_pivots
from siig.enrichers.profile_meta import ProfileMetaEnricher
from siig.graph import apply_two_signal_matching, build_relationship_graph
from siig.normalizer import hash_target_input
from siig.reporter import compute_findings_sha256, export_html_report, export_json_report
from siig.schemas import (
    AdapterResult,
    AdapterStatus,
    CandidateNameCluster,
    CorrelationLink,
    CoverageItem,
    Finding,
    ScanReport,
    ScanSummary,
    TargetInput,
    utc_now,
)

ProgressCallback = Callable[[AdapterStatus], Any]


def _normalize_url_key(url: str | None) -> str:
    return (url or "").strip().rstrip("/").lower()


def _merge_metadata(primary: dict[str, Any], secondary: dict[str, Any]) -> dict[str, Any]:
    merged = dict(primary)
    for key, value in secondary.items():
        if key not in merged or merged[key] in (None, "", [], {}):
            merged[key] = value
    return merged


def _finding_rank(finding: Finding) -> tuple[int, int, float]:
    non_error = 1 if not finding.error else 0
    exists_priority = 2 if finding.exists is True else (1 if finding.exists is False else 0)
    return (non_error, exists_priority, finding.confidence)


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate identical findings while keeping the highest-signal record and merged metadata."""
    buckets: dict[tuple[str, str, str, str], Finding] = {}
    order: list[tuple[str, str, str, str]] = []

    for finding in findings:
        key = (
            finding.entity_type,
            finding.source_tool,
            finding.platform.strip().lower(),
            _normalize_url_key(finding.url),
        )
        existing = buckets.get(key)
        if existing is None:
            buckets[key] = finding
            order.append(key)
            continue

        merged_signals = list(dict.fromkeys([*existing.signals, *finding.signals]))
        if _finding_rank(finding) >= _finding_rank(existing):
            winner = finding.model_copy(
                update={
                    "metadata": _merge_metadata(finding.metadata, existing.metadata),
                    "signals": merged_signals,
                    "data_date": finding.data_date or existing.data_date,
                }
            )
        else:
            winner = existing.model_copy(
                update={
                    "metadata": _merge_metadata(existing.metadata, finding.metadata),
                    "signals": merged_signals,
                    "data_date": existing.data_date or finding.data_date,
                }
            )
        buckets[key] = winner

    return [buckets[k] for k in order]


def correlate_findings(target: TargetInput, findings: list[Finding]) -> list[CorrelationLink]:
    """Derive explicit cross-entity and cross-tool correlation links with verification status."""
    links: list[CorrelationLink] = []

    if target.company is not None:
        org_entity = (
            f"company:{target.company.normalized_name.lower()}"
            if target.company.normalized_name
            else (
                f"cin:{target.company.cin.cin}"
                if target.company.cin
                else f"gstin:{target.company.gstin.gstin}"
            )
        )
        if target.company.normalized_name and target.company.cin is not None:
            links.append(
                CorrelationLink(
                    source_entity=org_entity,
                    target_entity=f"cin:{target.company.cin.cin}",
                    relation="company_registration",
                    platforms=["MCA CIN Decoder"],
                    confidence=0.98,
                    verified=True,
                    signal_count=2,
                    evidence="Organization linked to supplied 21-char MCA CIN.",
                )
            )
        if target.company.normalized_name and target.company.gstin is not None:
            links.append(
                CorrelationLink(
                    source_entity=org_entity,
                    target_entity=f"gstin:{target.company.gstin.gstin}",
                    relation="tax_registration",
                    platforms=["GSTIN Checksum & PAN Decoder"],
                    confidence=0.98,
                    verified=True,
                    signal_count=2,
                    evidence="Organization linked to checksum-verified 15-char GSTIN.",
                )
            )
        if target.effective_domain:
            links.append(
                CorrelationLink(
                    source_entity=org_entity,
                    target_entity=f"domain:{target.effective_domain}",
                    relation="organization_domain",
                    platforms=["dns_posture"],
                    confidence=0.9,
                    verified=True,
                    signal_count=2,
                    evidence=f"Target domain '{target.effective_domain}' associated with target organization.",
                )
            )

    if target.email is not None:
        email_entity = f"email:{target.email.normalized}"
        domain_entity = f"domain:{target.email.domain}"

        if any(f.entity_type == "domain" for f in findings):
            links.append(
                CorrelationLink(
                    source_entity=email_entity,
                    target_entity=domain_entity,
                    relation="shared_domain_context",
                    platforms=["dns_posture"],
                    confidence=1.0,
                    verified=True,
                    signal_count=1,
                    evidence=f"Domain '{target.email.domain}' extracted directly from target email.",
                )
            )

        if target.pivot_username and target.email.candidate_usernames:
            prefix = target.email.candidate_usernames[0]
            pivot_conf = 0.35 if target.email.is_role_prefix else 0.65
            pivot_note = (
                f"Email prefix '{prefix}' is a generic role mailbox — low attribution confidence."
                if target.email.is_role_prefix
                else f"Handle '{prefix}' derived from email local-part (single signal until corroborated)."
            )
            links.append(
                CorrelationLink(
                    source_entity=email_entity,
                    target_entity=f"username:{prefix}",
                    relation="derived_handle",
                    platforms=[],
                    confidence=pivot_conf,
                    verified=False,
                    signal_count=1,
                    evidence=pivot_note,
                )
            )

        positive_handles = {
            str(f.metadata.get("handle", "")).lower(): f
            for f in findings
            if f.entity_type == "username" and f.exists is True and f.metadata.get("handle")
        }
        for f in findings:
            if f.entity_type == "email" and f.exists is True:
                pref_user = str(f.metadata.get("preferred_username") or "").strip().lower()
                if pref_user and pref_user in positive_handles:
                    links.append(
                        CorrelationLink(
                            source_entity=email_entity,
                            target_entity=f"username:{pref_user}",
                            relation="shared_profile_hint",
                            platforms=[f.platform, positive_handles[pref_user].platform],
                            confidence=0.92,
                            verified=True,
                            signal_count=2,
                            evidence=(
                                f"{f.platform} profile exposes preferred username '{pref_user}', "
                                "corroborated by public handle lookup (2 independent signals)."
                            ),
                        )
                    )
                for match in f.metadata.get("matches") or []:
                    login = str(match.get("login", "")).strip().lower() if isinstance(match, dict) else ""
                    if login and any(
                        u.exists is True
                        and u.platform == "GitHub"
                        and str(u.metadata.get("login", "")).lower() == login
                        for u in findings
                    ):
                        links.append(
                            CorrelationLink(
                                source_entity=email_entity,
                                target_entity=f"username:{login}",
                                relation="shared_profile_hint",
                                platforms=["GitHub (public email)", "GitHub"],
                                confidence=0.95,
                                verified=True,
                                signal_count=2,
                                evidence=(
                                    f"GitHub public email search and handle enumeration both resolve to login '{login}'."
                                ),
                            )
                        )

    for f in findings:
        if f.exists is not True:
            continue
        if f.platform == "Lookalike Domain (Active DNS)" and f.metadata.get("lookalike_domain"):
            links.append(
                CorrelationLink(
                    source_entity=f"domain:{f.metadata.get('target_domain', target.effective_domain or '')}",
                    target_entity=f"domain:{f.metadata['lookalike_domain']}",
                    relation="lookalike_risk",
                    platforms=[f.platform],
                    confidence=f.confidence,
                    verified=True,
                    signal_count=2,
                    evidence=(
                        f"Active DNS lookalike '{f.metadata['lookalike_domain']}' "
                        f"(phishing risk: {f.metadata.get('phishing_risk')})."
                    ),
                )
            )
        elif f.entity_type == "service" and f.metadata.get("ip") and target.effective_domain:
            links.append(
                CorrelationLink(
                    source_entity=f"domain:{target.effective_domain}",
                    target_entity=f"service:{f.metadata['ip']}",
                    relation="exposed_service",
                    platforms=[f.platform],
                    confidence=f.confidence,
                    verified=True,
                    signal_count=2,
                    evidence=f"Resolved domain IP {f.metadata['ip']} has exposed services on {f.platform}.",
                )
            )

    platform_tools: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.exists is True:
            platform_tools[finding.platform.strip().lower()].append(finding)

    for _platform_key, matches in platform_tools.items():
        tools = sorted({m.source_tool for m in matches})
        if len(tools) >= 2:
            best_conf = max(m.confidence for m in matches)
            entity_labels = sorted({f"{m.entity_type}:{m.platform}" for m in matches})
            sig_count = len({s for m in matches for s in m.signals}) or len(tools)
            links.append(
                CorrelationLink(
                    source_entity=entity_labels[0],
                    target_entity=entity_labels[-1],
                    relation="cross_tool_match",
                    platforms=[matches[0].platform],
                    confidence=min(0.98, round(best_conf + 0.12, 2)),
                    verified=sig_count >= 2,
                    signal_count=sig_count,
                    evidence=(
                        f"Platform '{matches[0].platform}' observed by multiple collectors: "
                        + ", ".join(tools)
                        + "."
                    ),
                )
            )

    if target.phone is not None and target.email is not None:
        links.append(
            CorrelationLink(
                source_entity=f"phone:{target.phone.e164}",
                target_entity=f"email:{target.email.normalized}",
                relation="shared_target_scan",
                platforms=[],
                confidence=0.5,
                verified=False,
                signal_count=1,
                evidence=(
                    "Phone and email were submitted together by the analyst; "
                    "co-query does not independently verify common ownership."
                ),
            )
        )

    return links


def build_coverage_matrix(
    target: TargetInput,
    findings: list[Finding],
    settings: SIIGSettings,
    *,
    offline: bool,
    opsec_hash_only: bool,
) -> list[CoverageItem]:
    """Build explicit analyst/client coverage disclosure across Stage 1 and Stage 2."""
    items: list[CoverageItem] = []
    primary_handle = target.all_candidate_usernames[0] if target.all_candidate_usernames else None
    encoded_handle = urllib.parse.quote(primary_handle, safe="") if primary_handle else None

    if target.phone is not None:
        digits = f"{target.phone.country_code}{target.phone.national_number}"
        items.append(
            CoverageItem(
                platform="SIIG Native Phone Prefix Parser",
                category="phone",
                coverage_status="checked_offline",
                note="In-house E.164 normalization, circle/STD & original carrier prefix lookup (MNP unverified).",
            )
        )
        items.append(
            CoverageItem(
                platform="Stage 1 Declarative Phone Registration Probes",
                category="phone",
                coverage_status="skipped_opsec" if opsec_hash_only else ("checked_offline" if offline else "checked_api"),
                note="Zero-OTP non-intrusive registration checks via internal JSON/YAML probe rules.",
            )
        )
        has_live_phone = bool(
            (settings.twilio_account_sid and settings.twilio_auth_token) or settings.numverify_api_key
        )
        items.append(
            CoverageItem(
                platform="Live Carrier / MNP (Twilio or Numverify)",
                category="phone",
                coverage_status=(
                    "skipped_opsec"
                    if opsec_hash_only
                    else "checked_api"
                    if (has_live_phone and not offline)
                    else "api_key_required"
                ),
                note="Requires SIIG_TWILIO_ACCOUNT_SID + SIIG_TWILIO_AUTH_TOKEN or SIIG_NUMVERIFY_API_KEY.",
            )
        )
        items.append(
            CoverageItem(
                platform="WhatsApp",
                category="meta",
                coverage_status="login_walled_manual",
                url=f"https://wa.me/{digits}",
                note="No public registration API; manual deep-link provided (unverified).",
            )
        )
        items.append(
            CoverageItem(
                platform="Truecaller / Amazon / Snapchat",
                category="phone",
                coverage_status="login_walled_manual",
                note="Closed against unauthenticated phone enumeration; SIIG supports authorized KYC plugins instead.",
            )
        )

    if target.email is not None:
        items.append(
            CoverageItem(
                platform="Gravatar (SHA-256 hash)",
                category="identity",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Only a SHA-256 hash of the email is transmitted (zero plaintext leak).",
            )
        )
        items.append(
            CoverageItem(
                platform="Stage 1 Email Probes (OpenPGP, GitHub, Mozilla, Duolingo)",
                category="email",
                coverage_status=(
                    "skipped_opsec" if opsec_hash_only else ("checked_offline" if offline else "checked_api")
                ),
                note="Zero-notification passive HTTP probes; skipped in OPSEC hash-only mode.",
            )
        )
        items.append(
            CoverageItem(
                platform="Have I Been Pwned (Breach Intel)",
                category="breach",
                coverage_status=(
                    "skipped_opsec"
                    if opsec_hash_only
                    else "checked_api"
                    if (settings.hibp_api_key and not offline)
                    else "api_key_required"
                ),
                note="Set SIIG_HIBP_API_KEY to enable breach exposure checks.",
            )
        )
        items.append(
            CoverageItem(
                platform="Stage 2 Google / Workspace Profile (Optional)",
                category="email",
                coverage_status=(
                    "skipped_opsec"
                    if opsec_hash_only
                    else "checked_api"
                    if (settings.google_profile_endpoint and (settings.google_profile_token or settings.google_research_cookie) and not offline)
                    else "api_key_required"
                ),
                note="Set SIIG_GOOGLE_PROFILE_ENDPOINT + SIIG_GOOGLE_PROFILE_TOKEN/COOKIE to resolve Workspace/Gmail display names.",
            )
        )

    seen_enum: dict[str, Finding] = {}
    for f in findings:
        if f.source_tool in {"handle_enum", "username_pivot"}:
            prev = seen_enum.get(f.platform)
            if prev is None or _finding_rank(f) > _finding_rank(prev):
                seen_enum[f.platform] = f
    for plat_name, f in sorted(seen_enum.items()):
        items.append(
            CoverageItem(
                platform=plat_name,
                category=str(f.metadata.get("category") or "social"),
                coverage_status="rate_limited_or_timeout" if f.error else "checked_api",
                url=f.url,
                note=(
                    f"Returned {f.error}."
                    if f.error
                    else ("Profile found." if f.exists is True else "Checked — no public match.")
                ),
            )
        )

    has_search_api = bool(
        settings.brave_search_api_key or (settings.google_cse_api_key and settings.google_cse_cx)
    )
    items.extend(
        [
            CoverageItem(
                platform="Stage 2 Profile Metadata Extractor (BS4 / JSON-LD)",
                category="enrichment",
                coverage_status="skipped_opsec" if opsec_hash_only else ("checked_offline" if offline else "checked_api"),
                note="Fetches Stage 1 discovered URLs to parse <title>, OpenGraph & Schema.org JSON-LD.",
            ),
            CoverageItem(
                platform="Stage 2 Dork Snippet Extractor (Brave / Google CSE)",
                category="enrichment",
                coverage_status=(
                    "skipped_opsec"
                    if opsec_hash_only
                    else "checked_api"
                    if (has_search_api and not offline)
                    else "api_key_required"
                ),
                note="Automated quoted dorks for phone/email/company names & business directory snippets.",
            ),
            CoverageItem(
                platform="Search Runner (Brave / Google CSE Lead Pivot)",
                category="enrichment",
                coverage_status=(
                    "skipped_opsec"
                    if opsec_hash_only
                    else "checked_api"
                    if (has_search_api and not offline)
                    else "api_key_required"
                ),
                note="Runs dorks through Search API to extract handles, domains, and companies for multi-hop pivoting.",
            ),
            CoverageItem(
                platform="Website Crawler (Contact / About / Team / Docs)",
                category="web_archive",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Inspects /, /contact, /about, /team for JSON-LD, mailto/tel contacts, social links & doc metadata.",
            ),
            CoverageItem(
                platform="GitHub Profile, Repos, Commits & Org Members",
                category="developer",
                coverage_status="skipped_opsec" if opsec_hash_only else ("checked_offline" if offline else "checked_api"),
                note="Extracts linked websites, PushEvent commit author emails, and organization members.",
            ),
            CoverageItem(
                platform="Iterative Lead Pivoting (siig.core.pivot)",
                category="enrichment",
                coverage_status="skipped_opsec" if opsec_hash_only else ("checked_offline" if offline else "checked_api"),
                note=f"Expands newly surfaced handles, domains, companies, and GitHub logins (up to {settings.max_pivot_hops} hops).",
            ),
            CoverageItem(
                platform="Bluesky & Mastodon Search APIs",
                category="social",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Unauthenticated public actor search for brand & handle mentions.",
            ),
            CoverageItem(
                platform="YouTube Data API v3",
                category="social",
                coverage_status="checked_api" if (settings.youtube_api_key and not offline) else "api_key_required",
                note="Set SIIG_YOUTUBE_API_KEY for channel/brand search (@handle check runs free).",
            ),
            CoverageItem(
                platform="Hacker News Algolia & Stack Exchange API",
                category="developer",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Free public search APIs for tech stack clues & domain/email mentions.",
            ),
            CoverageItem(
                platform="GitHub Commits & Code Search",
                category="developer",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Commit search runs unauthenticated; set SIIG_GITHUB_TOKEN to enable Code Search.",
            ),
            CoverageItem(
                platform="GDELT DOC 2.0 & Publisher RSS",
                category="news",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Free news & cybersecurity incident monitoring when company or domain is supplied.",
            ),
            CoverageItem(
                platform="Wayback Machine CDX & urlscan.io",
                category="web_archive",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Free historical endpoint, file exposure, IP & tech-header archive search.",
            ),
            CoverageItem(
                platform="Shodan InternetDB, Scoped DNS & Lookalikes",
                category="attack_surface",
                coverage_status="checked_offline" if offline else "checked_api",
                note="Free IP ports/CVEs via InternetDB; optional SIIG_SHODAN_API_KEY & SIIG_CENSYS_API_ID.",
            ),
            CoverageItem(
                platform="MCA Master Data (data.gov.in)",
                category="india_records",
                coverage_status=(
                    "checked_api"
                    if (settings.data_gov_in_api_key and not offline)
                    else "api_key_required"
                ),
                note="Set SIIG_DATA_GOV_IN_API_KEY. Master fields omit directors (see DIN Lookup).",
            ),
            CoverageItem(
                platform="MCA Director / DIN Lookup",
                category="india_records",
                coverage_status="stub",
                note="Separate source slot from data.gov.in company master data.",
            ),
            CoverageItem(
                platform="GSTIN (Checksum + Authorized GSP)",
                category="india_records",
                coverage_status=(
                    "checked_api"
                    if (settings.gstin_api_url and settings.gstin_api_key and not offline)
                    else "checked_offline"
                ),
                note="Offline mod-36 checksum + PAN decode always active; set SIIG_GSTIN_API_URL + KEY for live GSP.",
            ),
            CoverageItem(
                platform="e-Courts Public Records",
                category="india_records",
                coverage_status="login_walled_manual",
                url="https://services.ecourts.gov.in/ecourtindia_v6/",
                note="Kept as manual portal link (no CAPTCHA bypass) unless authorized provider is plugged in.",
            ),
            CoverageItem(
                platform="SEBI Orders, IP India & Public Tenders (GeM/CPPP)",
                category="regulatory",
                coverage_status="checked_api" if (has_search_api and not offline) else "login_walled_manual",
                note="Queried via Search API when configured, plus clickable portal & dork links.",
            ),
        ]
    )

    manual_platforms = (
        ("Facebook", "meta", "https://www.facebook.com/{h}"),
        ("Instagram", "meta", "https://www.instagram.com/{h}/"),
        ("Threads", "meta", "https://www.threads.net/@{h}"),
        ("LinkedIn", "professional", "https://www.linkedin.com/in/{h}"),
        ("X / Twitter", "social", "https://x.com/{h}"),
    )
    for plat, cat, tmpl in manual_platforms:
        items.append(
            CoverageItem(
                platform=plat,
                category=cat,
                coverage_status="login_walled_manual",
                url=tmpl.format(h=encoded_handle) if encoded_handle else None,
                note="Login-walled / anti-enumeration — open manual link or use Search API / Google dorks.",
            )
        )
    return items


def _mask_phone(e164: str) -> str:
    if len(e164) <= 4:
        return "••••••••"
    if e164.startswith("+") and len(e164) > 8:
        return f"{e164[:3]}••••••••••"
    return "••••••••••"


def _mask_email(addr: str) -> str:
    if "@" not in addr:
        return "••••••"
    _local, domain = addr.split("@", 1)
    return f"••••••@{domain}"


def redact_report(report: ScanReport) -> ScanReport:
    """Return a copy of ScanReport masking PII, email local parts, and brute-forceable phone hashes."""
    replacements: list[tuple[str, str, bool]] = []  # (needle, mask, case_insensitive)
    target_copy = report.target.model_copy(deep=True)

    def _add_replacement(raw_val: str | None, mask_val: str, *, case_insensitive: bool = False) -> None:
        if not raw_val:
            return
        replacements.append((raw_val, mask_val, case_insensitive))
        encoded_strict = urllib.parse.quote(raw_val, safe="")
        if encoded_strict != raw_val:
            replacements.append((encoded_strict, mask_val, case_insensitive))
        encoded_loose = urllib.parse.quote(raw_val)
        if encoded_loose not in (raw_val, encoded_strict):
            replacements.append((encoded_loose, mask_val, case_insensitive))

    if target_copy.phone is not None:
        p = target_copy.phone
        masked = _mask_phone(p.e164)
        for val in (p.e164, p.international, p.national, p.raw, p.rfc3966, p.national_number):
            if val and len(val) >= 4:
                _add_replacement(val, masked)
        digits_full = f"{p.country_code}{p.national_number}"
        _add_replacement(digits_full, masked.replace("+", ""))
        # Also scrub brute-forceable phone SHA-256 / SHA-1 hashes
        for phone_bytes in (p.e164.encode("utf-8"), digits_full.encode("utf-8")):
            _add_replacement(hashlib.sha256(phone_bytes).hexdigest(), "[REDACTED-PHONE-HASH]", case_insensitive=True)
            _add_replacement(hashlib.sha1(phone_bytes).hexdigest(), "[REDACTED-PHONE-HASH]", case_insensitive=True)
        p.raw = masked
        p.e164 = masked
        p.international = masked
        p.national = masked
        p.rfc3966 = ""
        p.national_number = "••••••••••"

    if target_copy.email is not None:
        e = target_copy.email
        masked_e = _mask_email(e.normalized)
        for val in (e.normalized, e.raw):
            if val:
                _add_replacement(val, masked_e, case_insensitive=True)
        # Scrub email hash (Gravatar SHA-256) and local-part/derived handles completely
        _add_replacement(
            hashlib.sha256(e.normalized.encode("utf-8")).hexdigest(),
            "[REDACTED-EMAIL-HASH]",
            case_insensitive=True,
        )
        for part in (e.local_part, e.email_prefix, *e.candidate_usernames):
            if part and len(part) >= 3:
                _add_replacement(part, "••••••", case_insensitive=True)
        e.raw = masked_e
        e.normalized = masked_e
        e.local_part = "••••••"
        e.email_prefix = "••••••"
        e.candidate_usernames = ["••••••"] if e.candidate_usernames else []

    if target_copy.manual_usernames:
        for h in target_copy.manual_usernames:
            if len(h) >= 3:
                _add_replacement(h, "••••••", case_insensitive=True)
        target_copy.manual_usernames = ["••••••"] * len(target_copy.manual_usernames)

    if target_copy.profile_urls:
        for seed in target_copy.profile_urls:
            if seed.handle and len(seed.handle) >= 3:
                _add_replacement(seed.handle, "••••••", case_insensitive=True)
            _add_replacement(seed.url, "https://redacted.invalid/profile")
            _add_replacement(seed.raw_url, "https://redacted.invalid/profile")
            seed.raw_url = "https://redacted.invalid/profile"
            seed.url = "https://redacted.invalid/profile"
            if seed.handle:
                seed.handle = "••••••"

    replacements.sort(key=lambda item: len(item[0]), reverse=True)
    compiled = [
        (re.compile(re.escape(needle), re.IGNORECASE if ci else 0), mask)
        for needle, mask, ci in replacements
    ]

    def _scrub(obj: Any) -> Any:
        if isinstance(obj, str):
            out = obj
            for pattern, mask in compiled:
                out = pattern.sub(mask, out)
            return out
        if isinstance(obj, list):
            return [_scrub(x) for x in obj]
        if isinstance(obj, dict):
            cleaned_dict: dict[str, Any] = {}
            for k, v in obj.items():
                if k in {"e164_sha256", "e164_sha1", "digits_sha256"}:
                    cleaned_dict[k] = "[REDACTED-HASH-OMITTED]"
                else:
                    cleaned_dict[k] = _scrub(v)
            return cleaned_dict
        return obj

    scrubbed_statuses = [
        st.model_copy(update={"message": _scrub(st.message)})
        for st in report.tool_statuses
    ]
    scrubbed_findings = [
        f.model_copy(update={"url": _scrub(f.url), "metadata": _scrub(f.metadata), "signals": _scrub(f.signals)})
        for f in report.findings
    ]
    scrubbed_corr = [
        c.model_copy(
            update={
                "source_entity": _scrub(c.source_entity),
                "target_entity": _scrub(c.target_entity),
                "evidence": _scrub(c.evidence),
            }
        )
        for c in report.correlations
    ]
    scrubbed_cov = [
        ci.model_copy(update={"url": _scrub(ci.url), "note": _scrub(ci.note)})
        for ci in report.coverage_matrix
    ]
    scrubbed_names = [
        cn.model_copy(
            update={
                "canonical_name": _scrub(cn.canonical_name),
                "variants": [_scrub(v) for v in cn.variants],
                "source_urls": [_scrub(u) for u in cn.source_urls],
            }
        )
        for cn in report.candidate_names
    ]
    scrubbed_graph = report.graph.model_copy(
        update={
            "nodes": [
                n.model_copy(update={"id": _scrub(n.id), "label": _scrub(n.label)})
                for n in report.graph.nodes
            ],
            "edges": [
                e.model_copy(
                    update={
                        "source": _scrub(e.source),
                        "target": _scrub(e.target),
                        "evidence": _scrub(e.evidence),
                    }
                )
                for e in report.graph.edges
            ],
        }
    )

    return report.model_copy(
        update={
            "target": target_copy,
            "candidate_names": scrubbed_names,
            "tool_statuses": scrubbed_statuses,
            "findings": scrubbed_findings,
            "correlations": scrubbed_corr,
            "coverage_matrix": scrubbed_cov,
            "graph": scrubbed_graph,
            "redacted": True,
        }
    )


def build_summary(
    findings: list[Finding],
    tool_statuses: list[AdapterStatus],
    correlations: list[CorrelationLink],
    *,
    graph_nodes_count: int = 0,
    graph_edges_count: int = 0,
    candidate_names_count: int = 0,
) -> ScanSummary:
    """Compute scan KPIs across Stage 1, Stage 2, and identity correlation."""
    by_tool = Counter(f.source_tool for f in findings)
    by_entity = Counter(f.entity_type for f in findings)
    positive = sum(1 for f in findings if f.exists is True)
    corroborated = sum(1 for f in findings if f.exists is True and f.corroborated)
    uncorroborated = sum(1 for f in findings if f.exists is True and not f.corroborated)
    negative = sum(1 for f in findings if f.exists is False and not f.error)
    errors = sum(1 for f in findings if f.error)
    metadata = sum(1 for f in findings if f.exists is None and not f.error)

    executed = [s for s in tool_statuses if s.status != "skipped"]
    succeeded = sum(1 for s in executed if s.status in {"completed", "stub", "partial"})
    with_errors = sum(1 for s in executed if s.status in {"error", "timed_out", "unavailable"})

    return ScanSummary(
        total_findings=len(findings),
        positive_findings=positive,
        corroborated_findings=corroborated,
        uncorroborated_findings=uncorroborated,
        negative_findings=negative,
        metadata_findings=metadata,
        error_findings=errors,
        tools_run=len(executed),
        tools_succeeded=succeeded,
        tools_with_errors=with_errors,
        correlations_count=len(correlations),
        graph_nodes_count=graph_nodes_count,
        graph_edges_count=graph_edges_count,
        candidate_names_count=candidate_names_count,
        findings_by_tool=dict(sorted(by_tool.items())),
        findings_by_entity=dict(sorted(by_entity.items())),
    )


def _emit_progress(callback: ProgressCallback | None, status: AdapterStatus) -> None:
    if callback is not None:
        try:
            callback(status)
        except Exception:
            pass


async def _execute_adapter(
    adapter: BaseAdapter,
    target: TargetInput,
    client: httpx.AsyncClient,
    timeout: float,
    progress_callback: ProgressCallback | None,
    *,
    stage1_findings: list[Finding] | None = None,
) -> AdapterResult:
    started = time.monotonic()

    if not adapter.is_applicable(target):
        result = adapter.build_result(
            [],
            started_monotonic=started,
            forced_status="skipped",
            message="Not applicable for supplied target.",
        )
        _emit_progress(progress_callback, result.status)
        return result

    available, reason = adapter.is_available()
    if not available:
        result = adapter.build_result(
            [],
            started_monotonic=started,
            forced_status="unavailable",
            message=reason,
        )
        _emit_progress(progress_callback, result.status)
        return result

    _emit_progress(
        progress_callback,
        AdapterStatus(
            name=adapter.name,
            description=adapter.description,
            status="running",
            message="Collecting…",
        ),
    )

    try:
        if isinstance(adapter, ProfileMetaEnricher):
            coro = adapter.collect(
                target, stage1_findings=stage1_findings, client=client, timeout=timeout
            )
        else:
            coro = adapter.collect(target, client=client, timeout=timeout)
        result = await asyncio.wait_for(coro, timeout=timeout)
    except asyncio.TimeoutError:
        err_msg = f"Timed out after {timeout:.1f}s"
        err_finding = adapter.make_finding(
            entity_type=adapter.supported_entities[0] if adapter.supported_entities else "record",
            platform=adapter.name,
            exists=None,
            error=err_msg,
        )
        result = adapter.build_result(
            [err_finding],
            started_monotonic=started,
            forced_status="timed_out",
            message=err_msg,
        )
    except Exception as exc:
        err_msg = f"{exc.__class__.__name__}: {exc}"
        err_finding = adapter.make_finding(
            entity_type=adapter.supported_entities[0] if adapter.supported_entities else "record",
            platform=adapter.name,
            exists=None,
            error=err_msg,
        )
        result = adapter.build_result(
            [err_finding],
            started_monotonic=started,
            forced_status="error",
            message=err_msg,
        )

    _emit_progress(progress_callback, result.status)
    return result


async def run_scan(
    target: TargetInput,
    *,
    settings: SIIGSettings | None = None,
    adapters: list[BaseAdapter] | None = None,
    enrichers: list[BaseAdapter] | None = None,
    adapter_timeout: float | None = None,
    offline: bool = False,
    check_rdap: bool = True,
    opsec_hash_only: bool = False,
    enable_dns_bruteforce: bool = True,
    enable_lookalike: bool = True,
    max_pivot_hops: int | None = None,
    redact: bool = False,
    mode: str = "cli",
    scan_id: str | None = None,
    output_dir: Path | None = None,
    export_json: bool = False,
    export_html: bool = False,
    write_audit: bool = True,
    progress_callback: ProgressCallback | None = None,
) -> ScanReport:
    """Run Stage 1 collectors, iterative lead pivots, Stage 2 enrichers, matching & name ranking."""
    cfg = settings or get_settings()
    chosen_id = scan_id or str(uuid.uuid4())
    started_at = utc_now()
    started_mono = time.monotonic()

    active_adapters = (
        adapters
        if adapters is not None
        else build_default_adapters(
            cfg,
            offline=offline,
            check_rdap=check_rdap,
            opsec_hash_only=opsec_hash_only,
            enable_dns_bruteforce=enable_dns_bruteforce,
            enable_lookalike=enable_lookalike,
        )
    )
    active_enrichers = (
        enrichers
        if enrichers is not None
        else (build_stage2_enrichers(cfg, offline=offline, opsec_hash_only=opsec_hash_only) if adapters is None else [])
    )

    timeout_limit = adapter_timeout if adapter_timeout is not None else cfg.adapter_timeout
    limits = httpx.Limits(max_connections=25, max_keepalive_connections=10)
    headers = {"User-Agent": cfg.user_agent}

    async with httpx.AsyncClient(verify=True, headers=headers, limits=limits) as client:
        # Stage 1: concurrent collection
        stage1_results = await asyncio.gather(
            *(
                _execute_adapter(
                    adapter,
                    target,
                    client,
                    min(timeout_limit, adapter.default_timeout) if adapter_timeout is None else timeout_limit,
                    progress_callback,
                )
                for adapter in active_adapters
            )
        )

        stage1_findings: list[Finding] = []
        tool_statuses: list[AdapterStatus] = []
        for res in stage1_results:
            tool_statuses.append(res.status)
            stage1_findings.extend(res.findings)

        # Iterative pivoting: expand newly discovered handles, domains, companies & GitHub logins
        pivot_hops = cfg.max_pivot_hops if max_pivot_hops is None else max(0, max_pivot_hops)
        if adapters is None and pivot_hops > 0 and not offline and not opsec_hash_only:
            pivot_findings, pivot_statuses = await run_iterative_pivots(
                target,
                stage1_findings,
                client,
                cfg,
                max_hops=pivot_hops,
                offline=offline,
                opsec_hash_only=opsec_hash_only,
                check_rdap=check_rdap,
            )
            for pst in pivot_statuses:
                tool_statuses.append(pst)
                _emit_progress(progress_callback, pst)
            stage1_findings.extend(pivot_findings)

        # Stage 2: name enrichment on Stage 1 + pivoted URLs + analyst seeds + dorks + Google profile
        all_findings = list(stage1_findings)
        if active_enrichers:
            stage2_results = await asyncio.gather(
                *(
                    _execute_adapter(
                        enricher,
                        target,
                        client,
                        min(timeout_limit, enricher.default_timeout) if adapter_timeout is None else timeout_limit,
                        progress_callback,
                        stage1_findings=stage1_findings,
                    )
                    for enricher in active_enrichers
                )
            )
            for res in stage2_results:
                tool_statuses.append(res.status)
                all_findings.extend(res.findings)

    deduped = deduplicate_findings(all_findings)
    matched = apply_two_signal_matching(target, deduped)
    candidate_names: list[CandidateNameCluster] = rank_candidate_names(matched)
    correlations = correlate_findings(target, matched)
    graph = build_relationship_graph(target, matched, correlations)
    coverage_matrix = build_coverage_matrix(
        target, matched, cfg, offline=offline, opsec_hash_only=opsec_hash_only
    )
    raw_sha256 = compute_findings_sha256(matched)
    input_hash = hash_target_input(target)
    completed_at = utc_now()
    duration_ms = round((time.monotonic() - started_mono) * 1000.0, 2)
    summary = build_summary(
        matched,
        tool_statuses,
        correlations,
        graph_nodes_count=len(graph.nodes),
        graph_edges_count=len(graph.edges),
        candidate_names_count=len(candidate_names),
    )

    report = ScanReport(
        scan_id=chosen_id,
        siig_version=__version__,
        started_at=started_at,
        completed_at=completed_at,
        duration_ms=duration_ms,
        target=target,
        input_hash=input_hash,
        candidate_names=candidate_names,
        offline_mode=offline,
        opsec_hash_only=opsec_hash_only,
        redacted=False,
        tool_statuses=tool_statuses,
        coverage_matrix=coverage_matrix,
        findings=matched,
        correlations=correlations,
        graph=graph,
        summary=summary,
        raw_findings_sha256=raw_sha256,
    )

    if redact:
        report = redact_report(report)

    if output_dir is not None:
        if export_json:
            export_json_report(report, output_dir / f"{chosen_id}.json")
        if export_html:
            export_html_report(report, output_dir / f"{chosen_id}.html")

    if write_audit:
        append_audit_entry(
            cfg.audit_log_path,
            scan_id=chosen_id,
            mode=mode,
            input_hash=input_hash,
            target_types=target.target_types,
            tool_statuses=tool_statuses,
            total_findings=summary.total_findings,
            positive_findings=summary.positive_findings,
            duration_ms=duration_ms,
            offline_mode=offline,
        )

    return report
