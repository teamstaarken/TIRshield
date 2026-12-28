"""Indian public/business records, regulatory checks & authorized Caller-ID/KYC interface.

Design choices (clean-room & zero CAPTCHA bypass):
- MCA Company Master Data via data.gov.in API (`SIIG_DATA_GOV_IN_API_KEY`):
  data.gov.in master fields omit directors; DIN lookup is treated as a separate
  `din_lookup` source/provider slot.
- GSTIN: validates format + mod-36 checksum offline and decodes State + PAN;
  queries authorized GSP API when `SIIG_GSTIN_API_URL` + `SIIG_GSTIN_API_KEY` are set.
- e-Courts: strictly manual portal links (`services.ecourts.gov.in`) unless an authorized
  provider is registered — never automates past CAPTCHAs.
- SEBI orders, IP India trademarks/patents, and public tenders (GeM / CPPP eProcure):
  indexed via Brave/Google CSE Search API when configured, plus clickable portal/dork links.
- Authorized commercial Caller-ID / KYC connectors plug in via `CallerIdKycProvider`.
"""

from __future__ import annotations

import asyncio
import time
import urllib.parse
from typing import Any, Protocol, runtime_checkable

import httpx

from siig.core.base import BaseAdapter, safe_http_get
from siig.core.constants import FREE_WEBMAIL_DOMAINS
from siig.schemas import AdapterResult, Finding, TargetInput

PLANNED_SOURCES: tuple[dict[str, str], ...] = (
    {
        "plugin_id": "mca_datagov",
        "label": "MCA Master Data (data.gov.in)",
        "description": "Company status, ROC, class & address (no directors — see din_lookup).",
    },
    {
        "plugin_id": "din_lookup",
        "label": "MCA Director / DIN Lookup (separate source)",
        "description": "Separate provider slot for Director Identification Number (DIN) associations.",
    },
    {
        "plugin_id": "gstin",
        "label": "GSTIN Lookup (Authorized GSP)",
        "description": "Taxpayer status & trade name via authorized GSP/GST provider + offline checksum.",
    },
    {
        "plugin_id": "ecourts",
        "label": "e-Courts Public Records (Manual Only)",
        "description": "Manual portal links only (no CAPTCHA bypass); plug in authorized API if licensed.",
    },
    {
        "plugin_id": "sebi_orders",
        "label": "SEBI Enforcement Orders",
        "description": "SEBI adjudication/settlement orders via Search API + portal links.",
    },
    {
        "plugin_id": "ip_india",
        "label": "IP India Trademarks & Patents",
        "description": "Brand ownership & patent filings via Search API + official e-Register links.",
    },
    {
        "plugin_id": "public_tenders",
        "label": "Public Tenders (GeM / CPPP eProcure)",
        "description": "Government contract & tender footprint via Search API + portal links.",
    },
)

LOGIN_WALLED_SOCIAL_PROFILES: tuple[tuple[str, str, str], ...] = (
    ("Facebook (manual link)", "meta", "https://www.facebook.com/{handle}"),
    ("Instagram (manual link)", "meta", "https://www.instagram.com/{handle}/"),
    ("Threads (manual link)", "meta", "https://www.threads.net/@{handle}"),
    ("LinkedIn (manual link)", "professional", "https://www.linkedin.com/in/{handle}"),
    ("X / Twitter (manual link)", "social", "https://x.com/{handle}"),
)


@runtime_checkable
class IndiaRecordProvider(Protocol):
    """Protocol implemented by authorized Indian public-record connectors (e.g. din_lookup, ecourts)."""

    plugin_id: str

    async def lookup(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> list[Finding]:
        ...


@runtime_checkable
class CallerIdKycProvider(Protocol):
    """Protocol for authorized commercial Caller-ID / telecom KYC API connectors."""

    plugin_id: str

    async def lookup_phone(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 15.0,
    ) -> list[Finding]:
        ...


def _dork_entry(label: str, category: str, query: str) -> dict[str, str]:
    encoded = urllib.parse.quote(query, safe="")
    return {
        "label": label,
        "category": category,
        "query": query,
        "google_url": f"https://www.google.com/search?q={encoded}",
        "ddg_url": f"https://duckduckgo.com/?q={encoded}",
    }


def build_manual_dork_links(target: TargetInput) -> list[dict[str, str]]:
    """Build URL-encoded analyst search dorks for Meta, social, corporate & regulatory portals."""
    links: list[dict[str, str]] = []

    if target.phone is not None:
        e164 = target.phone.e164
        nat = target.phone.national_number
        links.append(_dork_entry("Phone exact match", "phone", f'"{e164}" OR "{nat}"'))
        if target.phone.region_code == "IN":
            links.append(
                _dork_entry(
                    "Phone on Indian govt portals",
                    "india_records",
                    f'("{e164}" OR "{nat}") (site:gov.in OR site:nic.in)',
                )
            )
            links.append(
                _dork_entry(
                    "Phone on Indian directories",
                    "india_records",
                    f'("{e164}" OR "{nat}") (site:indiamart.com OR site:justdial.com OR site:zaubacorp.com OR site:tofler.in)',
                )
            )

    if target.email is not None:
        addr = target.email.normalized
        domain = target.email.domain
        prefix = target.email.email_prefix
        links.append(_dork_entry("Email exact match", "email", f'"{addr}"'))
        links.append(
            _dork_entry(
                "Email on Meta & social sites",
                "meta_social",
                f'"{addr}" (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com OR site:reddit.com)',
            )
        )
        links.append(
            _dork_entry(
                "Email on code & corporate sites",
                "developer",
                f'"{addr}" (site:github.com OR site:gitlab.com OR site:zaubacorp.com OR site:tofler.in)',
            )
        )
        if not target.email.is_role_prefix and len(prefix) >= 4:
            links.append(_dork_entry("Email handle + domain", "email", f'"{prefix}" "{domain}"'))

    if target.domain is not None:
        dom = target.domain.normalized
        links.append(
            _dork_entry(
                "Domain public documents (PDF/DOCX/XLSX)",
                "documents",
                f"site:{dom} (filetype:pdf OR filetype:docx OR filetype:xlsx)",
            )
        )

    org_label = (
        target.company.core_name
        if target.company and target.company.core_name
        else (
            target.domain.apex_label
            if target.domain
            else (
                target.email.domain.split(".")[0]
                if target.email and target.email.domain not in FREE_WEBMAIL_DOMAINS
                else None
            )
        )
    )
    if org_label:
        links.append(_dork_entry("SEBI enforcement orders", "regulatory", f'"{org_label}" site:sebi.gov.in'))
        links.append(
            _dork_entry(
                "IP India trademarks & patents",
                "regulatory",
                f'"{org_label}" (site:ipindia.gov.in OR site:ipindiaservices.gov.in)',
            )
        )
        links.append(
            _dork_entry(
                "Public tenders (GeM / CPPP)",
                "regulatory",
                f'"{org_label}" (site:gem.gov.in OR site:eprocure.gov.in OR site:etenders.gov.in)',
            )
        )
        links.append(
            _dork_entry(
                "Corporate filings (ZaubaCorp / Tofler)",
                "india_records",
                f'"{org_label}" (site:zaubacorp.com OR site:tofler.in)',
            )
        )

    if target.company and target.company.cin is not None:
        cin = target.company.cin.cin
        links.append(_dork_entry(f"MCA CIN '{cin}'", "india_records", f'"{cin}"'))
    if target.company and target.company.gstin is not None:
        gst = target.company.gstin.gstin
        links.append(_dork_entry(f"GSTIN '{gst}'", "india_records", f'"{gst}"'))

    for handle in target.all_candidate_usernames[:2]:
        links.append(
            _dork_entry(
                f"Handle '{handle}' on Meta/Facebook/IG/Threads",
                "meta",
                f'"{handle}" (site:facebook.com OR site:instagram.com OR site:threads.net)',
            )
        )
        links.append(
            _dork_entry(
                f"Handle '{handle}' on LinkedIn/X/YouTube/Reddit",
                "social",
                f'"{handle}" (site:linkedin.com OR site:x.com OR site:youtube.com OR site:reddit.com)',
            )
        )

    return links


def build_manual_dorks(target: TargetInput) -> list[str]:
    """Backwards-compatible helper returning raw query strings."""
    return [item["query"] for item in build_manual_dork_links(target)]


def build_manual_social_links(target: TargetInput) -> list[dict[str, str]]:
    """Build unverified quick-launch URLs for login-walled social & manual portal targets."""
    items: list[dict[str, str]] = []
    for handle in target.all_candidate_usernames[:2]:
        encoded = urllib.parse.quote(handle, safe="")
        for platform, category, template in LOGIN_WALLED_SOCIAL_PROFILES:
            items.append(
                {
                    "platform": platform,
                    "category": category,
                    "handle": handle,
                    "url": template.format(handle=encoded),
                }
            )
    return items


def build_manual_portal_links() -> list[dict[str, str]]:
    """Return official manual portal links for CAPTCHA-gated / interactive Indian registries."""
    return [
        {"platform": "e-Courts Services (Manual)", "url": "https://services.ecourts.gov.in/ecourtindia_v6/"},
        {"platform": "MCA Master Data Portal", "url": "https://www.mca.gov.in/content/mca/global/en/mca/master-data/MDS.html"},
        {"platform": "GST Search Taxpayer", "url": "https://services.gst.gov.in/services/searchtp"},
        {"platform": "SEBI Orders Portal", "url": "https://www.sebi.gov.in/sebiweb/home/HomeAction.do?doListing=yes&sid=2"},
        {"platform": "IP India Trademark Public Search", "url": "https://tmrsearch.ipindia.gov.in/tmrpublicsearch/"},
        {"platform": "CPPP eProcure Tenders", "url": "https://eprocure.gov.in/eprocure/app"},
    ]


class IndiaRecordsCollector(BaseAdapter):
    """Indian corporate, regulatory, commercial Caller-ID/KYC & manual social/portal collector."""

    name = "india_records"
    description = "MCA (data.gov.in), GSTIN, DIN/e-Courts manual links, SEBI/IP/Tenders & KYC plugins"
    default_timeout = 24.0
    requires_network = False
    supported_entities = ("record", "cin", "gstin", "regulatory", "company")

    def __init__(
        self,
        providers: list[IndiaRecordProvider] | None = None,
        kyc_providers: list[CallerIdKycProvider] | None = None,
        *,
        brave_search_api_key: str | None = None,
        google_cse_api_key: str | None = None,
        google_cse_cx: str | None = None,
        data_gov_in_api_key: str | None = None,
        mca_resource_id: str = "4dbe5667-7b6b-41d7-82af-211562424d9a",
        gstin_api_url: str | None = None,
        gstin_api_key: str | None = None,
        offline: bool = False,
        opsec_hash_only: bool = False,
        http_timeout: float = 8.0,
    ) -> None:
        self._providers: list[IndiaRecordProvider] = list(providers or [])
        self._kyc_providers: list[CallerIdKycProvider] = list(kyc_providers or [])
        self.brave_search_api_key = brave_search_api_key
        self.google_cse_api_key = google_cse_api_key
        self.google_cse_cx = google_cse_cx
        self.data_gov_in_api_key = data_gov_in_api_key
        self.mca_resource_id = mca_resource_id
        self.gstin_api_url = gstin_api_url
        self.gstin_api_key = gstin_api_key
        self.offline = offline
        self.opsec_hash_only = opsec_hash_only
        self.http_timeout = http_timeout

    def register_provider(self, provider: IndiaRecordProvider) -> None:
        """Attach an authorized IndiaRecordProvider (e.g. din_lookup or ecourts) at runtime."""
        self._providers.append(provider)

    def register_kyc_provider(self, provider: CallerIdKycProvider) -> None:
        """Attach an authorized commercial Caller-ID / KYC connector."""
        self._kyc_providers.append(provider)

    def is_applicable(self, target: TargetInput) -> bool:
        return True

    def _emit_offline_identifiers(self, target: TargetInput) -> list[Finding]:
        out: list[Finding] = []
        if target.company and target.company.cin is not None:
            cin = target.company.cin
            out.append(
                self.make_finding(
                    entity_type="cin",
                    platform="MCA CIN Decoder",
                    exists=True,
                    confidence=0.98,
                    signals=[f"cin:{cin.cin}"],
                    metadata={
                        "kind": "cin_decoded",
                        "cin": cin.cin,
                        "listing_status": cin.listing_status,
                        "nic_code": cin.nic_code,
                        "state_code": cin.state_code,
                        "incorporation_year": cin.incorporation_year,
                        "company_type": cin.company_type,
                        "roc_number": cin.roc_number,
                    },
                )
            )
        if target.company and target.company.gstin is not None:
            g = target.company.gstin
            out.append(
                self.make_finding(
                    entity_type="gstin",
                    platform="GSTIN Checksum & PAN Decoder",
                    exists=True,
                    confidence=0.98,
                    signals=[f"gstin:{g.gstin}"],
                    metadata={
                        "kind": "gstin_decoded",
                        "gstin": g.gstin,
                        "checksum_valid": g.checksum_valid,
                        "state_code": g.state_code,
                        "state_name": g.state_name,
                        "embedded_pan": g.pan,
                        "taxpayer_type": g.taxpayer_type,
                        "entity_number": g.entity_number,
                    },
                )
            )
        return out

    async def _query_mca_datagov(
        self, client: httpx.AsyncClient, target: TargetInput, timeout: float
    ) -> list[Finding]:
        assert self.data_gov_in_api_key
        params: dict[str, Any] = {
            "api-key": self.data_gov_in_api_key,
            "format": "json",
            "limit": 5,
        }
        signal = ""
        if target.company and target.company.cin is not None:
            params["filters[CIN]"] = target.company.cin.cin
            signal = f"cin:{target.company.cin.cin}"
        elif target.company and target.company.normalized_name:
            params["filters[CompanyName]"] = target.company.normalized_name.upper()
            signal = f"company:{target.company.core_name or target.company.normalized_name}"
        else:
            return []

        url = f"https://api.data.gov.in/resource/{self.mca_resource_id}?{urllib.parse.urlencode(params)}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="company",
                    platform="MCA Master Data (data.gov.in)",
                    exists=None,
                    url="https://data.gov.in/",
                    signals=[signal],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (401, 403, 429):
            return [
                self.make_finding(
                    entity_type="company",
                    platform="MCA Master Data (data.gov.in)",
                    exists=None,
                    url="https://data.gov.in/",
                    signals=[signal],
                    error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
                )
            ]
        if resp.status_code != 200:
            return [
                self.make_finding(
                    entity_type="company",
                    platform="MCA Master Data (data.gov.in)",
                    exists=None,
                    url="https://data.gov.in/",
                    signals=[signal],
                    error=f"http_{resp.status_code}",
                )
            ]
        try:
            records = resp.json().get("records") or []
        except ValueError:
            return []

        if not records:
            return [
                self.make_finding(
                    entity_type="company",
                    platform="MCA Master Data (data.gov.in)",
                    exists=False,
                    url="https://data.gov.in/",
                    confidence=0.8,
                    signals=[signal],
                )
            ]

        findings: list[Finding] = []
        for rec in records[:3]:
            if not isinstance(rec, dict):
                continue
            cin_val = rec.get("CIN") or rec.get("cin")
            comp_name = rec.get("CompanyName") or rec.get("company_name")
            reg_date = rec.get("CompanyRegistrationdate_date") or rec.get("date_of_registration")
            findings.append(
                self.make_finding(
                    entity_type="company",
                    platform="MCA Master Data (data.gov.in)",
                    exists=True,
                    url="https://www.mca.gov.in/content/mca/global/en/mca/master-data/MDS.html",
                    confidence=0.95 if cin_val else 0.72,
                    data_date=reg_date,
                    signals=[s for s in (signal, f"cin:{cin_val}" if cin_val else "") if s],
                    metadata={
                        "kind": "mca_company_master",
                        "cin": cin_val,
                        "company_name": comp_name,
                        "status": rec.get("CompanyStatus") or rec.get("company_status"),
                        "category": rec.get("CompanyCategory"),
                        "class": rec.get("CompanyClass"),
                        "roc": rec.get("CompanyROCcode"),
                        "authorized_capital": rec.get("AuthorizedCapital"),
                        "paidup_capital": rec.get("PaidupCapital"),
                        "registered_address": rec.get("Registered_Office_Address"),
                        "directors_note": "data.gov.in master fields exclude directors; use separate din_lookup source.",
                    },
                )
            )
        return findings

    async def _query_gstin_gsp(
        self, client: httpx.AsyncClient, gstin_str: str, timeout: float
    ) -> Finding:
        assert self.gstin_api_url and self.gstin_api_key
        target_url = self.gstin_api_url.format(gstin=urllib.parse.quote(gstin_str, safe=""))
        headers = {"Authorization": f"Bearer {self.gstin_api_key}", "x-api-key": self.gstin_api_key}
        resp, err = await safe_http_get(client, target_url, headers=headers, timeout=timeout)
        if err or resp is None:
            return self.make_finding(
                entity_type="gstin",
                platform="GSTIN GSP API",
                exists=None,
                signals=[f"gstin:{gstin_str}"],
                error=err or "no_response",
            )
        if resp.status_code == 429:
            return self.make_finding(
                entity_type="gstin",
                platform="GSTIN GSP API",
                exists=None,
                signals=[f"gstin:{gstin_str}"],
                error="rate_limited",
            )
        if resp.status_code != 200:
            return self.make_finding(
                entity_type="gstin",
                platform="GSTIN GSP API",
                exists=None,
                signals=[f"gstin:{gstin_str}"],
                error=f"http_{resp.status_code}",
            )
        try:
            payload = resp.json()
        except ValueError:
            return self.make_finding(
                entity_type="gstin",
                platform="GSTIN GSP API",
                exists=None,
                signals=[f"gstin:{gstin_str}"],
                error="invalid_json",
            )
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        return self.make_finding(
            entity_type="gstin",
            platform="GSTIN GSP API",
            exists=bool(data.get("lgnm") or data.get("tradeNam") or data.get("legal_name")),
            confidence=0.96,
            data_date=data.get("rgdt") or data.get("registration_date"),
            signals=[f"gstin:{gstin_str}"],
            metadata={
                "kind": "gstin_live",
                "gstin": gstin_str,
                "legal_name": data.get("lgnm") or data.get("legal_name"),
                "trade_name": data.get("tradeNam") or data.get("trade_name"),
                "status": data.get("sts") or data.get("status"),
                "constitution": data.get("ctb"),
            },
        )

    async def _run_search_api(
        self, client: httpx.AsyncClient, query: str, label: str, category: str, timeout: float
    ) -> list[Finding]:
        results: list[dict[str, Any]] = []
        engine = ""
        if self.brave_search_api_key:
            engine = "brave"
            params = urllib.parse.urlencode({"q": query, "count": 5})
            resp, err = await safe_http_get(
                client,
                f"https://api.search.brave.com/res/v1/web/search?{params}",
                headers={"Accept": "application/json", "X-Subscription-Token": self.brave_search_api_key},
                timeout=timeout,
            )
            if err or resp is None:
                return [
                    self.make_finding(
                        entity_type="regulatory" if category == "regulatory" else "record",
                        platform="Brave Search API",
                        exists=None,
                        metadata={"query_label": label, "query": query},
                        error=err or "no_response",
                    )
                ]
            if resp.status_code == 200:
                try:
                    results = (resp.json().get("web") or {}).get("results") or []
                except ValueError:
                    results = []
        elif self.google_cse_api_key and self.google_cse_cx:
            engine = "google_cse"
            params = urllib.parse.urlencode(
                {"key": self.google_cse_api_key, "cx": self.google_cse_cx, "q": query, "num": 5}
            )
            resp, err = await safe_http_get(
                client, f"https://www.googleapis.com/customsearch/v1?{params}", timeout=timeout
            )
            if err or resp is None:
                return [
                    self.make_finding(
                        entity_type="regulatory" if category == "regulatory" else "record",
                        platform="Google CSE API",
                        exists=None,
                        metadata={"query_label": label, "query": query},
                        error=err or "no_response",
                    )
                ]
            if resp.status_code == 200:
                try:
                    for row in resp.json().get("items") or []:
                        if isinstance(row, dict):
                            results.append(
                                {
                                    "url": row.get("link"),
                                    "title": row.get("title"),
                                    "description": row.get("snippet"),
                                }
                            )
                except ValueError:
                    results = []

        out: list[Finding] = []
        for row in results:
            hit_url = str(row.get("url") or "")
            if not hit_url:
                continue
            host = urllib.parse.urlparse(hit_url).netloc.lower()
            is_reg = category == "regulatory" or any(
                reg_host in host for reg_host in ("sebi.gov.in", "ipindia", "gem.gov.in", "eprocure.gov.in")
            )
            out.append(
                self.make_finding(
                    entity_type="regulatory" if is_reg else "record",
                    platform=f"Search Hit ({host})",
                    exists=True,
                    url=hit_url,
                    confidence=0.65,
                    metadata={
                        "kind": "regulatory_search_hit" if is_reg else "search_api_hit",
                        "engine": engine,
                        "outbound_exposure": "plaintext_query",
                        "query_label": label,
                        "title": row.get("title"),
                        "description": row.get("description"),
                    },
                )
            )
        return out

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        findings: list[Finding] = self._emit_offline_identifiers(target)
        dork_links = build_manual_dork_links(target)
        manual_social_links = build_manual_social_links(target)
        portal_links = build_manual_portal_links()

        per_timeout = timeout or self.default_timeout
        if self._providers:
            tasks = [
                provider.lookup(target, client=client, timeout=per_timeout)
                for provider in self._providers
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for provider, res in zip(self._providers, results):
                if isinstance(res, list):
                    findings.extend(res)
                elif isinstance(res, Exception):
                    findings.append(
                        self.make_finding(
                            entity_type="record",
                            platform=provider.plugin_id,
                            exists=None,
                            error=res.__class__.__name__,
                        )
                    )

        if self._kyc_providers and target.phone is not None and not self.offline and not self.opsec_hash_only:
            kyc_res = await asyncio.gather(
                *(
                    kp.lookup_phone(target, client=client, timeout=per_timeout)
                    for kp in self._kyc_providers
                ),
                return_exceptions=True,
            )
            for kp, res in zip(self._kyc_providers, kyc_res):
                if isinstance(res, list):
                    findings.extend(res)
                elif isinstance(res, Exception):
                    findings.append(
                        self.make_finding(
                            entity_type="phone",
                            platform=kp.plugin_id,
                            exists=None,
                            error=res.__class__.__name__,
                        )
                    )

        has_brave = bool(self.brave_search_api_key)
        has_gcse = bool(self.google_cse_api_key and self.google_cse_cx)
        has_mca = bool(
            self.data_gov_in_api_key
            and target.company is not None
            and (target.company.cin is not None or target.company.normalized_name)
        )
        has_gst_api = bool(
            self.gstin_api_url
            and self.gstin_api_key
            and target.company is not None
            and target.company.gstin is not None
        )

        search_api_ran = False
        if not self.offline and not self.opsec_hash_only:
            req_timeout = min(per_timeout, self.http_timeout)
            owns_client = client is None
            http_client = client or httpx.AsyncClient(verify=True)
            try:
                api_tasks = []
                if has_mca:
                    api_tasks.append(self._query_mca_datagov(http_client, target, req_timeout))
                if has_gst_api and target.company and target.company.gstin:
                    api_tasks.append(
                        self._query_gstin_gsp(http_client, target.company.gstin.gstin, req_timeout)
                    )
                if has_brave or has_gcse:
                    search_api_ran = True
                    prioritized = [
                        d for d in dork_links if d["category"] in {"regulatory", "meta_social", "india_records"}
                    ] or dork_links
                    for q in prioritized[:4]:
                        api_tasks.append(
                            self._run_search_api(
                                http_client, q["query"], q["label"], q["category"], req_timeout
                            )
                        )
                if api_tasks:
                    api_results = await asyncio.gather(*api_tasks, return_exceptions=True)
                    for res in api_results:
                        if isinstance(res, Finding):
                            findings.append(res)
                        elif isinstance(res, list):
                            findings.extend(res)
            finally:
                if owns_client:
                    await http_client.aclose()

        findings.append(
            self.make_finding(
                entity_type="record",
                platform="india_public_records",
                exists=None,
                confidence=0.0,
                metadata={
                    "kind": "stub_registry",
                    "configured_providers": [p.plugin_id for p in self._providers],
                    "configured_kyc_providers": [kp.plugin_id for kp in self._kyc_providers],
                    "mca_datagov_active": has_mca and not self.offline and not self.opsec_hash_only,
                    "gstin_gsp_active": has_gst_api and not self.offline and not self.opsec_hash_only,
                    "search_api_active": search_api_ran,
                    "planned_sources": list(PLANNED_SOURCES),
                    "manual_search_dorks": [d["query"] for d in dork_links],
                    "dork_links": dork_links,
                    "manual_social_links": manual_social_links,
                    "manual_portal_links": portal_links,
                    "note": (
                        "e-Courts and CAPTCHA-gated portals remain manual links unless an authorized provider is "
                        "registered. MCA via data.gov.in excludes directors (use separate din_lookup provider)."
                    ),
                },
            )
        )

        if (
            self._providers
            or self._kyc_providers
            or search_api_ran
            or has_mca
            or has_gst_api
            or (target.company and (target.company.cin or target.company.gstin))
        ):
            msg = "Indian corporate/regulatory checks & manual portal links prepared."
            return self.build_result(findings, started_monotonic=started, message=msg)

        return self.build_result(
            findings,
            started_monotonic=started,
            forced_status="stub",
            message="Emitted clickable Meta/regulatory dorks and Indian public-record links.",
        )


IndiaRecordsStubAdapter = IndiaRecordsCollector

__all__ = [
    "CallerIdKycProvider",
    "IndiaRecordProvider",
    "IndiaRecordsCollector",
    "IndiaRecordsStubAdapter",
    "LOGIN_WALLED_SOCIAL_PROFILES",
    "PLANNED_SOURCES",
    "build_manual_dork_links",
    "build_manual_dorks",
    "build_manual_portal_links",
    "build_manual_social_links",
]
