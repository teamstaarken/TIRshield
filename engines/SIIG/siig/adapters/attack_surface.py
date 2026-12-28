"""Clean-room external attack surface collector.

Sources:
- Shodan InternetDB (free, zero-key IP port/CPE/CVE lookup on resolved A records)
- Optional Shodan API (`SIIG_SHODAN_API_KEY`) & Censys Search API (`SIIG_CENSYS_API_ID` + SECRET)
- Wildcard-aware scoped DNS subdomain brute-force strictly within target domain
- Active lookalike / typosquat domain DNS detection
"""

from __future__ import annotations

import asyncio
import time
import urllib.parse
import uuid
from typing import Any

import dns.exception
import dns.resolver
import httpx

from siig.adapters.base import BaseAdapter, safe_http_get
from siig.adapters.domain_intel import DISPOSABLE_DOMAINS, FREE_WEBMAIL_DOMAINS
from siig.normalizer import generate_lookalike_domains
from siig.schemas import AdapterResult, Finding, TargetInput

COMMON_SUBDOMAINS: tuple[str, ...] = (
    "www",
    "mail",
    "webmail",
    "mx",
    "autodiscover",
    "api",
    "app",
    "portal",
    "vpn",
    "sso",
    "auth",
    "login",
    "admin",
    "dev",
    "staging",
    "test",
    "beta",
    "git",
    "gitlab",
    "jenkins",
    "jira",
    "confluence",
    "erp",
    "crm",
)


def _resolve_a_and_mx(hostname: str, timeout: float = 3.0) -> tuple[list[str], list[str]]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = min(timeout, 2.0)
    resolver.lifetime = timeout
    ips: list[str] = []
    mxs: list[str] = []
    try:
        ips = sorted({str(r) for r in resolver.resolve(hostname, "A")})
    except (dns.exception.DNSException, OSError):
        pass
    try:
        mxs = sorted({str(r.exchange).rstrip(".").lower() for r in resolver.resolve(hostname, "MX")})
    except (dns.exception.DNSException, OSError):
        pass
    return ips, mxs


def _has_wildcard_dns(domain: str, timeout: float = 3.0) -> set[str]:
    probe = f"siig-wildcard-{uuid.uuid4().hex[:10]}.{domain}"
    ips, _ = _resolve_a_and_mx(probe, timeout=timeout)
    return set(ips)


def _bruteforce_subdomains_sync(
    domain: str, words: tuple[str, ...], dns_timeout: float
) -> tuple[bool, list[dict[str, Any]]]:
    wildcard_ips = _has_wildcard_dns(domain, timeout=dns_timeout)
    if wildcard_ips:
        return True, []

    hits: list[dict[str, Any]] = []
    for word in words:
        fqdn = f"{word}.{domain}"
        ips, _ = _resolve_a_and_mx(fqdn, timeout=dns_timeout)
        if ips:
            hits.append({"subdomain": fqdn, "ips": ips})
    return False, hits


def _check_lookalikes_sync(candidates: list[str], dns_timeout: float) -> list[dict[str, Any]]:
    active: list[dict[str, Any]] = []
    for cand in candidates:
        ips, mxs = _resolve_a_and_mx(cand, timeout=dns_timeout)
        if ips or mxs:
            active.append({"domain": cand, "ips": ips, "mx_records": mxs})
    return active


class AttackSurfaceAdapter(BaseAdapter):
    """Collects exposed service intel (Shodan/Censys), scoped subdomains, and lookalike domains."""

    name = "attack_surface"
    description = "Attack surface: Shodan InternetDB/API, Censys, scoped DNS & lookalike domains"
    default_timeout = 28.0
    requires_network = True
    supported_entities = ("service", "domain")

    def __init__(
        self,
        *,
        shodan_api_key: str | None = None,
        censys_api_id: str | None = None,
        censys_api_secret: str | None = None,
        enable_dns_bruteforce: bool = True,
        enable_lookalike: bool = True,
        dns_bruteforce_max: int = 24,
        lookalike_max: int = 20,
        dns_timeout: float = 3.5,
        http_timeout: float = 8.0,
    ) -> None:
        self.shodan_api_key = shodan_api_key
        self.censys_api_id = censys_api_id
        self.censys_api_secret = censys_api_secret
        self.enable_dns_bruteforce = enable_dns_bruteforce
        self.enable_lookalike = enable_lookalike
        self.dns_bruteforce_max = dns_bruteforce_max
        self.lookalike_max = lookalike_max
        self.dns_timeout = dns_timeout
        self.http_timeout = http_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        dom = target.effective_domain
        return bool(dom and dom not in FREE_WEBMAIL_DOMAINS and dom not in DISPOSABLE_DOMAINS)

    async def _query_internetdb(
        self, client: httpx.AsyncClient, ip: str, domain: str, timeout: float
    ) -> Finding:
        url = f"https://internetdb.shodan.io/{ip}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return self.make_finding(
                entity_type="service",
                platform="Shodan InternetDB",
                exists=None,
                url=f"https://www.shodan.io/host/{ip}",
                metadata={"ip": ip},
                signals=[f"domain:{domain}"],
                error=err or "no_response",
            )
        if resp.status_code == 404:
            return self.make_finding(
                entity_type="service",
                platform="Shodan InternetDB",
                exists=False,
                url=f"https://www.shodan.io/host/{ip}",
                confidence=0.8,
                signals=[f"domain:{domain}"],
                metadata={"ip": ip},
            )
        if resp.status_code == 429:
            return self.make_finding(
                entity_type="service",
                platform="Shodan InternetDB",
                exists=None,
                url=f"https://www.shodan.io/host/{ip}",
                signals=[f"domain:{domain}"],
                error="rate_limited",
            )
        if resp.status_code != 200:
            return self.make_finding(
                entity_type="service",
                platform="Shodan InternetDB",
                exists=None,
                url=f"https://www.shodan.io/host/{ip}",
                signals=[f"domain:{domain}"],
                error=f"http_{resp.status_code}",
            )
        try:
            data = resp.json()
        except ValueError:
            return self.make_finding(
                entity_type="service",
                platform="Shodan InternetDB",
                exists=None,
                url=f"https://www.shodan.io/host/{ip}",
                signals=[f"domain:{domain}"],
                error="invalid_json",
            )

        ports = data.get("ports") or []
        vulns = data.get("vulns") or []
        return self.make_finding(
            entity_type="service",
            platform="Shodan InternetDB",
            exists=bool(ports),
            url=f"https://www.shodan.io/host/{ip}",
            confidence=0.92,
            signals=[f"domain:{domain}", f"ip:{ip}"],
            metadata={
                "kind": "exposed_ports_cves",
                "ip": ip,
                "ports": ports,
                "hostnames": data.get("hostnames") or [],
                "cpes": data.get("cpes") or [],
                "vulns": vulns,
                "tags": data.get("tags") or [],
            },
        )

    async def _query_shodan_api(
        self, client: httpx.AsyncClient, domain: str, timeout: float
    ) -> list[Finding]:
        assert self.shodan_api_key
        params = urllib.parse.urlencode({"key": self.shodan_api_key, "query": f"hostname:{domain}"})
        url = f"https://api.shodan.io/shodan/host/search?{params}"
        resp, err = await safe_http_get(client, url, timeout=timeout)
        if err or resp is None:
            return [
                self.make_finding(
                    entity_type="service",
                    platform="Shodan API",
                    exists=None,
                    signals=[f"domain:{domain}"],
                    error=err or "no_response",
                )
            ]
        if resp.status_code in (401, 403, 429):
            return [
                self.make_finding(
                    entity_type="service",
                    platform="Shodan API",
                    exists=None,
                    signals=[f"domain:{domain}"],
                    error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            matches = resp.json().get("matches") or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for row in matches[:5]:
            if not isinstance(row, dict) or not row.get("ip_str"):
                continue
            ip = str(row["ip_str"])
            findings.append(
                self.make_finding(
                    entity_type="service",
                    platform="Shodan API",
                    exists=True,
                    url=f"https://www.shodan.io/host/{ip}",
                    confidence=0.95,
                    data_date=row.get("timestamp"),
                    signals=[f"domain:{domain}", f"ip:{ip}"],
                    metadata={
                        "kind": "shodan_service",
                        "ip": ip,
                        "port": row.get("port"),
                        "transport": row.get("transport"),
                        "org": row.get("org"),
                        "product": row.get("product"),
                        "version": row.get("version"),
                    },
                )
            )
        return findings

    async def _query_censys_api(
        self, client: httpx.AsyncClient, domain: str, timeout: float
    ) -> list[Finding]:
        assert self.censys_api_id and self.censys_api_secret
        params = urllib.parse.urlencode({"q": f"services.tls.certificates.leaf_data.names:{domain}", "per_page": 5})
        url = f"https://search.censys.io/api/v2/hosts/search?{params}"
        try:
            resp = await client.get(
                url,
                auth=(self.censys_api_id, self.censys_api_secret),
                timeout=timeout,
            )
        except httpx.TimeoutException:
            return [
                self.make_finding(
                    entity_type="service",
                    platform="Censys API",
                    exists=None,
                    signals=[f"domain:{domain}"],
                    error=f"timeout ({timeout:.1f}s)",
                )
            ]
        except httpx.RequestError as exc:
            return [
                self.make_finding(
                    entity_type="service",
                    platform="Censys API",
                    exists=None,
                    signals=[f"domain:{domain}"],
                    error=f"network_error ({exc.__class__.__name__})",
                )
            ]

        if resp.status_code in (401, 403, 429):
            return [
                self.make_finding(
                    entity_type="service",
                    platform="Censys API",
                    exists=None,
                    signals=[f"domain:{domain}"],
                    error="rate_limited" if resp.status_code == 429 else f"http_{resp.status_code}",
                )
            ]
        if resp.status_code != 200:
            return []
        try:
            hits = ((resp.json().get("result") or {}).get("hits")) or []
        except ValueError:
            return []

        findings: list[Finding] = []
        for hit in hits[:5]:
            if not isinstance(hit, dict) or not hit.get("ip"):
                continue
            ip = str(hit["ip"])
            services = [
                f"{s.get('port')}/{s.get('service_name')}"
                for s in (hit.get("services") or [])
                if isinstance(s, dict)
            ]
            findings.append(
                self.make_finding(
                    entity_type="service",
                    platform="Censys API",
                    exists=True,
                    url=f"https://search.censys.io/hosts/{ip}",
                    confidence=0.95,
                    data_date=hit.get("last_updated_at"),
                    signals=[f"domain:{domain}", f"ip:{ip}"],
                    metadata={
                        "kind": "censys_host",
                        "ip": ip,
                        "services": services,
                        "autonomous_system": (hit.get("autonomous_system") or {}).get("name"),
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

        findings: list[Finding] = []
        req_timeout = min(timeout or self.default_timeout, self.http_timeout)

        # 1. Resolve target A records and optionally run scoped subdomain brute-force & lookalikes
        apex_ips, _ = await asyncio.to_thread(_resolve_a_and_mx, domain, self.dns_timeout)
        sub_ips: set[str] = set(apex_ips)

        if self.enable_dns_bruteforce:
            words = COMMON_SUBDOMAINS[: self.dns_bruteforce_max]
            is_wildcard, sub_hits = await asyncio.to_thread(
                _bruteforce_subdomains_sync, domain, words, self.dns_timeout
            )
            for item in sub_hits:
                sub_ips.update(item["ips"])
            findings.append(
                self.make_finding(
                    entity_type="domain",
                    platform="Scoped DNS Subdomains",
                    exists=bool(sub_hits),
                    confidence=0.92 if not is_wildcard else 0.3,
                    signals=[f"domain:{domain}"],
                    metadata={
                        "kind": "scoped_dns_bruteforce",
                        "domain": domain,
                        "wildcard_detected": is_wildcard,
                        "wordlist_checked": len(words),
                        "resolved_count": len(sub_hits),
                        "subdomains": sub_hits,
                    },
                )
            )

        if self.enable_lookalike:
            lookalikes = (
                target.domain.lookalike_candidates[: self.lookalike_max]
                if target.domain is not None and target.domain.normalized == domain
                else generate_lookalike_domains(domain, limit=self.lookalike_max)
            )
            active_lookalikes = await asyncio.to_thread(
                _check_lookalikes_sync, lookalikes, self.dns_timeout
            )
            for item in active_lookalikes:
                findings.append(
                    self.make_finding(
                        entity_type="domain",
                        platform="Lookalike Domain (Active DNS)",
                        exists=True,
                        url=f"https://{item['domain']}",
                        confidence=0.86,
                        signals=[f"domain:{domain}"],
                        metadata={
                            "kind": "lookalike_domain",
                            "target_domain": domain,
                            "lookalike_domain": item["domain"],
                            "ips": item["ips"],
                            "mx_records": item["mx_records"],
                            "phishing_risk": "high" if item["mx_records"] else "medium",
                        },
                    )
                )

        # 2. Query Shodan InternetDB (free) + optional Shodan / Censys APIs
        owns_client = client is None
        http_client = client or httpx.AsyncClient(verify=True)
        try:
            tasks = [
                self._query_internetdb(http_client, ip, domain, req_timeout)
                for ip in sorted(sub_ips)[:3]
            ]
            if self.shodan_api_key:
                tasks.append(self._query_shodan_api(http_client, domain, req_timeout))
            if self.censys_api_id and self.censys_api_secret:
                tasks.append(self._query_censys_api(http_client, domain, req_timeout))
            batches = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if owns_client:
                await http_client.aclose()

        for batch in batches:
            if isinstance(batch, Finding):
                findings.append(batch)
            elif isinstance(batch, list):
                findings.extend(batch)
            elif isinstance(batch, Exception):
                findings.append(
                    self.make_finding(
                        entity_type="service",
                        platform="attack_surface",
                        exists=None,
                        error=batch.__class__.__name__,
                    )
                )

        return self.build_result(
            findings,
            started_monotonic=started,
            message=f"Attack surface checked for {domain} ({len(sub_ips)} IP(s) inspected).",
        )
