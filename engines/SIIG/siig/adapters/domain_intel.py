"""Clean-room DNS, email spoofing posture, Certificate Transparency, security.txt & RDAP."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any

import dns.exception
import dns.resolver
import httpx

from siig.adapters.base import BaseAdapter, safe_http_get
from siig.core.constants import DISPOSABLE_DOMAINS, FREE_WEBMAIL_DOMAINS
from siig.normalizer import lookup_mx_records
from siig.schemas import AdapterResult, Finding, TargetInput

_MX_PROVIDER_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("protection.outlook.com", "Microsoft 365 / Exchange Online"),
    ("outlook.com", "Microsoft 365 / Outlook"),
    ("zoho.", "Zoho Mail"),
    ("protonmail.", "Proton Mail"),
    ("proton.ch", "Proton Mail"),
    ("rediffmail", "Rediffmail"),
    ("yahoodns.net", "Yahoo Mail"),
    ("icloud.com", "Apple iCloud Mail"),
    ("messagingengine.com", "Fastmail"),
    ("cloudflare.net", "Cloudflare Email Routing"),
    ("amazonses.com", "Amazon SES"),
    ("secureserver.net", "GoDaddy Mail"),
    ("migadu.com", "Migadu"),
    ("yandex.", "Yandex Mail"),
    ("mailgun.org", "Mailgun"),
    ("sendgrid.net", "SendGrid"),
)


def fingerprint_mx_provider(mx_hosts: list[str]) -> str:
    """Identify the likely mail hosting provider from MX hostnames."""
    for host in mx_hosts:
        lower = host.lower()
        for fragment, label in _MX_PROVIDER_SIGNATURES:
            if fragment in lower:
                return label
    return "Custom / Unknown" if mx_hosts else "None"


def grade_email_auth(
    spf_records: list[str],
    dmarc_records: list[str],
    mta_sts_present: bool = False,
    *,
    resolved_spf_records: list[str] | None = None,
) -> dict[str, Any]:
    """Assess SPF/DMARC/MTA-STS spoofing resistance and surface RFC syntax/config errors."""
    notes: list[str] = []
    spf_errors: list[str] = []
    dmarc_errors: list[str] = []
    score = 0
    effective_spf = resolved_spf_records if resolved_spf_records else spf_records

    # 1. SPF evaluation (RFC 7208)
    if not spf_records:
        spf_status = "missing"
        spf_errors.append("No v=spf1 record published.")
        notes.append("No SPF record published — domain easier to spoof.")
    elif len(spf_records) > 1:
        spf_status = "permerror_multiple_records"
        spf_errors.append(f"Multiple SPF records ({len(spf_records)}) violate RFC 7208 (PermError).")
        notes.append("Multiple SPF TXT records published (RFC 7208 PermError — mail receivers fail SPF).")
    else:
        spf_lower = " ".join(effective_spf).lower()
        if re.search(r"(?:^|\s)(?:\+all|\?all|all)(?:\s|$)", spf_lower):
            spf_status = "permissive_error"
            score += 5
            spf_errors.append("Permissive qualifier (?all, +all, or bare all) allows arbitrary senders.")
            notes.append("SPF uses permissive qualifier (?all/+all/all) — weak spoofing protection.")
        elif re.search(r"(?:^|\s)-all(?:\s|$)", spf_lower):
            spf_status = "hard_fail"
            score += 40
            notes.append("SPF enforces hard fail (-all).")
        elif re.search(r"(?:^|\s)~all(?:\s|$)", spf_lower):
            spf_status = "soft_fail"
            score += 25
            notes.append("SPF uses softfail (~all); consider tightening to -all after audit.")
        elif re.search(r"(?:^|\s)redirect=\S+", spf_lower):
            spf_status = "redirect"
            score += 30
            notes.append("SPF delegates policy via redirect= modifier.")
        else:
            spf_status = "incomplete_no_all"
            score += 15
            spf_errors.append("SPF lacks an explicit 'all' or resolved 'redirect=' mechanism.")
            notes.append("SPF record present without explicit 'all' qualifier.")

    # 2. DMARC evaluation (RFC 7489)
    if not dmarc_records:
        dmarc_status = "missing"
        dmarc_errors.append("No v=DMARC1 record published at _dmarc subdomain.")
        notes.append("No DMARC record published — high email spoofing risk.")
    elif len(dmarc_records) > 1:
        dmarc_status = "permerror_multiple_records"
        dmarc_errors.append(f"Multiple DMARC records ({len(dmarc_records)}) violate RFC 7489.")
        notes.append("Multiple DMARC TXT records published (evaluators ignore DMARC).")
    else:
        dmarc_lower = dmarc_records[0].lower()
        tags: dict[str, str] = {}
        for part in dmarc_lower.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip()] = v.strip()

        policy = tags.get("p")
        sub_policy = tags.get("sp")
        pct_raw = tags.get("pct")

        if policy not in {"none", "quarantine", "reject"}:
            dmarc_status = "syntax_error_missing_p"
            score += 5
            dmarc_errors.append("DMARC record missing valid required 'p=' policy tag.")
            notes.append("DMARC syntax error: missing valid p= tag.")
        elif policy == "reject":
            dmarc_status = "reject"
            score += 50
            notes.append("DMARC enforces reject (p=reject).")
        elif policy == "quarantine":
            dmarc_status = "quarantine"
            score += 35
            notes.append("DMARC enforces quarantine (p=quarantine).")
        else:
            dmarc_status = "monitor_only"
            score += 10
            if sub_policy in {"quarantine", "reject"}:
                notes.append(
                    f"DMARC root policy is monitor-only (p=none; sp={sub_policy}) — primary domain remains spoofable."
                )
            else:
                notes.append("DMARC is monitor-only (p=none) — spoofing risk remains.")

        if pct_raw is not None:
            try:
                pct_val = int(pct_raw)
                if pct_val < 100:
                    dmarc_errors.append(f"DMARC pct={pct_val}% limits enforcement to partial traffic.")
                    score = max(0, score - 10)
            except ValueError:
                dmarc_errors.append(f"Invalid DMARC pct={pct_raw!r} value.")

        if "rua" not in tags:
            notes.append("No aggregate reporting address (rua=) configured (recommended for visibility).")

    if mta_sts_present:
        score += 10
        notes.append("MTA-STS DNS policy published.")

    score = max(0, min(100, score))
    if score >= 90 and not spf_errors and not dmarc_errors:
        grade, risk = "A", "low"
    elif score >= 70:
        grade, risk = "B", "low"
    elif score >= 50:
        grade, risk = "C", "medium"
    elif score >= 25:
        grade, risk = "D", "high"
    else:
        grade, risk = "F", "high"

    return {
        "auth_grade": grade,
        "auth_score": score,
        "spoofing_risk": risk,
        "spf_status": spf_status,
        "spf_errors": spf_errors,
        "dmarc_status": dmarc_status,
        "dmarc_errors": dmarc_errors,
        "auth_notes": notes,
    }


def _decode_dns_rdata(record: Any, rdtype: str) -> str:
    if rdtype == "TXT":
        strings = getattr(record, "strings", None)
        if strings:
            return b"".join(strings).decode("utf-8", errors="replace").strip()
        return str(record).strip().strip('"')
    return str(record).strip('"').rstrip(".")


def _query_dns_bundle(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    """Query A, NS, TXT (SPF + 1 redirect hop), DMARC, and MTA-STS records cleanly."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = min(timeout, 3.0)
    resolver.lifetime = timeout

    def _resolve_text(qname: str, rdtype: str) -> tuple[list[str], str | None]:
        try:
            answers = resolver.resolve(qname, rdtype)
            return [_decode_dns_rdata(r, rdtype) for r in answers], None
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return [], None
        except dns.exception.Timeout:
            return [], f"timeout ({timeout:.1f}s)"
        except (dns.exception.DNSException, OSError) as exc:
            return [], exc.__class__.__name__

    a_records, a_err = _resolve_text(domain, "A")
    ns_records, ns_err = _resolve_text(domain, "NS")
    txt_records, txt_err = _resolve_text(domain, "TXT")
    dmarc_raw, dmarc_err = _resolve_text(f"_dmarc.{domain}", "TXT")
    mta_sts_raw, mta_sts_err = _resolve_text(f"_mta-sts.{domain}", "TXT")

    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc_records = [r for r in dmarc_raw if r.lower().startswith("v=dmarc1")]
    mta_sts_records = [r for r in mta_sts_raw if r.lower().startswith("v=stsv1")]

    # Follow single SPF redirect= hop (e.g. gmail.com -> _spf.google.com) cleanly
    resolved_spf_records = list(spf_records)
    if len(spf_records) == 1:
        for token in spf_records[0].split():
            if token.lower().startswith("redirect="):
                target_spf_dom = token.split("=", 1)[1].strip()
                if target_spf_dom:
                    redir_txt, _ = _resolve_text(target_spf_dom, "TXT")
                    redir_spf = [r for r in redir_txt if r.lower().startswith("v=spf1")]
                    if redir_spf:
                        resolved_spf_records.extend(redir_spf)
                break

    errors = {
        k: v
        for k, v in (
            ("A", a_err),
            ("NS", ns_err),
            ("TXT", txt_err),
            ("DMARC", dmarc_err),
            ("MTA-STS", mta_sts_err),
        )
        if v
    }

    return {
        "a_records": sorted(set(a_records)),
        "ns_records": sorted(set(ns_records)),
        "spf_records": spf_records,
        "resolved_spf_records": resolved_spf_records,
        "dmarc_records": dmarc_records,
        "mta_sts_records": mta_sts_records,
        "errors": errors,
    }


def _parse_rdap_summary(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract concise non-sensitive registration metadata from an RDAP JSON document."""
    events: dict[str, str] = {}
    for ev in payload.get("events", []) or []:
        if isinstance(ev, dict):
            action = ev.get("eventAction")
            date = ev.get("eventDate")
            if isinstance(action, str) and isinstance(date, str):
                events[action] = date

    registrar_name: str | None = None
    for entity in payload.get("entities", []) or []:
        if not isinstance(entity, dict):
            continue
        roles = entity.get("roles", []) or []
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                for entry in vcard[1]:
                    if isinstance(entry, list) and len(entry) >= 4 and entry[0] == "fn":
                        registrar_name = str(entry[3])
                        break
            if not registrar_name and entity.get("handle"):
                registrar_name = str(entity["handle"])
            break

    nameservers = [
        str(ns.get("ldhName")).lower()
        for ns in (payload.get("nameservers", []) or [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]

    return {
        "ldh_name": payload.get("ldhName"),
        "status": payload.get("status", []),
        "registrar": registrar_name,
        "registration_date": events.get("registration"),
        "expiration_date": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "nameservers": sorted(set(nameservers)),
    }


def _parse_crtsh_subdomains(payload: Any, domain: str, limit: int = 50) -> list[str]:
    if not isinstance(payload, list):
        return []
    suffix = f".{domain.lower()}"
    found: set[str] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        raw_names = str(row.get("name_value") or "")
        for name in raw_names.splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean == domain.lower() or clean.endswith(suffix):
                found.add(clean)
    return sorted(found)[:limit]


def _parse_security_txt(body: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        norm_key = key.strip().lower()
        if norm_key in {"contact", "policy", "expires", "encryption", "acknowledgments", "preferred-languages"}:
            fields.setdefault(norm_key, []).append(value.strip())
    return fields


class DomainIntelAdapter(BaseAdapter):
    """Collects DNS posture, spoofing grade, RDAP, Certificate Transparency, and security.txt."""

    name = "domain_intel"
    description = "Email domain DNS (MX/SPF/DMARC/MTA-STS), spoofing grade, RDAP & crt.sh"
    default_timeout = 20.0
    requires_network = True
    supported_entities = ("domain", "email")

    def __init__(
        self,
        *,
        check_rdap: bool = True,
        check_ct: bool = True,
        dns_timeout: float = 5.0,
    ) -> None:
        self.check_rdap = check_rdap
        self.check_ct = check_ct
        self.dns_timeout = dns_timeout

    def is_applicable(self, target: TargetInput) -> bool:
        return target.effective_domain is not None

    async def _fetch_rdap(self, client: httpx.AsyncClient, domain: str, timeout: float) -> Finding:
        rdap_url = f"https://rdap.org/domain/{domain}"
        response, err = await safe_http_get(
            client,
            rdap_url,
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=timeout,
        )
        if err or response is None:
            return self.make_finding(
                entity_type="domain",
                platform="rdap",
                exists=None,
                url=rdap_url,
                metadata={"kind": "rdap", "domain": domain, "outbound_exposure": "domain_only"},
                error=err or "no_response",
            )
        if response.status_code == 200:
            try:
                data = response.json()
                summary = _parse_rdap_summary(data if isinstance(data, dict) else {})
                return self.make_finding(
                    entity_type="domain",
                    platform="rdap",
                    exists=True,
                    url=rdap_url,
                    confidence=0.95,
                    data_date=summary.get("registration_date"),
                    signals=[f"domain:{domain}"],
                    metadata={"kind": "rdap", "domain": domain, "outbound_exposure": "domain_only", **summary},
                )
            except ValueError:
                return self.make_finding(
                    entity_type="domain",
                    platform="rdap",
                    exists=None,
                    url=rdap_url,
                    metadata={"kind": "rdap", "domain": domain},
                    error="invalid_json",
                )
        if response.status_code == 404:
            return self.make_finding(
                entity_type="domain",
                platform="rdap",
                exists=False,
                url=rdap_url,
                confidence=0.7,
                metadata={"kind": "rdap", "domain": domain},
            )
        err_label = "rate_limited" if response.status_code == 429 else f"http_{response.status_code}"
        return self.make_finding(
            entity_type="domain",
            platform="rdap",
            exists=None,
            url=rdap_url,
            metadata={"kind": "rdap", "domain": domain},
            error=err_label,
        )

    async def _fetch_crtsh(self, client: httpx.AsyncClient, domain: str, timeout: float) -> Finding:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        response, err = await safe_http_get(client, url, timeout=timeout)
        if err or response is None:
            return self.make_finding(
                entity_type="domain",
                platform="crt.sh (CT logs)",
                exists=None,
                url=f"https://crt.sh/?q=%25.{domain}",
                metadata={"kind": "certificate_transparency", "outbound_exposure": "domain_only"},
                error=err or "no_response",
            )
        if response.status_code == 429:
            return self.make_finding(
                entity_type="domain",
                platform="crt.sh (CT logs)",
                exists=None,
                url=f"https://crt.sh/?q=%25.{domain}",
                metadata={"kind": "certificate_transparency"},
                error="rate_limited",
            )
        if response.status_code != 200:
            return self.make_finding(
                entity_type="domain",
                platform="crt.sh (CT logs)",
                exists=None,
                url=f"https://crt.sh/?q=%25.{domain}",
                metadata={"kind": "certificate_transparency"},
                error=f"http_{response.status_code}",
            )
        try:
            subdomains = _parse_crtsh_subdomains(response.json(), domain, limit=50)
        except ValueError:
            return self.make_finding(
                entity_type="domain",
                platform="crt.sh (CT logs)",
                exists=None,
                url=f"https://crt.sh/?q=%25.{domain}",
                metadata={"kind": "certificate_transparency"},
                error="invalid_json",
            )
        return self.make_finding(
            entity_type="domain",
            platform="crt.sh (CT logs)",
            exists=bool(subdomains),
            url=f"https://crt.sh/?q=%25.{domain}",
            confidence=0.9 if subdomains else 0.7,
            metadata={
                "kind": "certificate_transparency",
                "outbound_exposure": "domain_only",
                "domain": domain,
                "subdomain_count": len(subdomains),
                "subdomains": subdomains,
            },
        )

    async def _fetch_security_txt(self, client: httpx.AsyncClient, domain: str, timeout: float) -> Finding:
        url = f"https://{domain}/.well-known/security.txt"
        response, err = await safe_http_get(client, url, timeout=timeout)
        if err or response is None:
            return self.make_finding(
                entity_type="domain",
                platform="security.txt",
                exists=None,
                url=url,
                metadata={"kind": "security_txt", "outbound_exposure": "domain_only"},
                error=err or "no_response",
            )
        if response.status_code == 200 and "contact:" in response.text.lower():
            parsed = _parse_security_txt(response.text)
            return self.make_finding(
                entity_type="domain",
                platform="security.txt",
                exists=True,
                url=url,
                confidence=0.95,
                metadata={
                    "kind": "security_txt",
                    "outbound_exposure": "domain_only",
                    "fields": parsed,
                },
            )
        if response.status_code in (200, 404):
            return self.make_finding(
                entity_type="domain",
                platform="security.txt",
                exists=False,
                url=url,
                confidence=0.8,
                metadata={"kind": "security_txt", "outbound_exposure": "domain_only"},
            )
        return self.make_finding(
            entity_type="domain",
            platform="security.txt",
            exists=None,
            url=url,
            metadata={"kind": "security_txt"},
            error=f"http_{response.status_code}",
        )

    async def collect(
        self,
        target: TargetInput,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float | None = None,
    ) -> AdapterResult:
        started = time.monotonic()
        domain = target.effective_domain
        if not domain:
            return self.build_result(
                [], started_monotonic=started, forced_status="skipped", message="No target domain."
            )

        is_free = domain in FREE_WEBMAIL_DOMAINS
        is_disposable = domain in DISPOSABLE_DOMAINS
        domain_class = (
            "disposable"
            if is_disposable
            else "consumer_webmail"
            if is_free
            else "custom_or_corporate"
        )

        if target.email is not None and target.email.domain == domain and target.email.mx_checked:
            mx_checked = True
            mx_valid = target.email.mx_valid
            mx_records = list(target.email.mx_records)
            mx_error = target.email.mx_error
        else:
            mx_checked = True
            mx_valid, mx_records, mx_error = await asyncio.to_thread(
                lookup_mx_records, domain, self.dns_timeout
            )

        provider = fingerprint_mx_provider(mx_records)
        dns_bundle = await asyncio.to_thread(_query_dns_bundle, domain, self.dns_timeout)
        auth_posture = grade_email_auth(
            dns_bundle["spf_records"],
            dns_bundle["dmarc_records"],
            mta_sts_present=bool(dns_bundle["mta_sts_records"]),
            resolved_spf_records=dns_bundle.get("resolved_spf_records"),
        )

        domain_signal = f"domain:{domain}"
        findings: list[Finding] = [
            self.make_finding(
                entity_type="domain",
                platform="dns_posture",
                exists=None,
                confidence=0.95,
                signals=[domain_signal],
                metadata={
                    "kind": "domain_dns",
                    "outbound_exposure": "domain_only",
                    "domain": domain,
                    "classification": domain_class,
                    "is_free_webmail": is_free,
                    "is_disposable": is_disposable,
                    "mx_checked": mx_checked,
                    "mx_valid": mx_valid,
                    "mx_records": mx_records,
                    "mx_error": mx_error,
                    "mail_provider": provider,
                    "a_records": dns_bundle["a_records"],
                    "ns_records": dns_bundle["ns_records"],
                    "spf_present": bool(dns_bundle["spf_records"]),
                    "spf_records": dns_bundle["spf_records"],
                    "dmarc_present": bool(dns_bundle["dmarc_records"]),
                    "dmarc_records": dns_bundle["dmarc_records"],
                    "mta_sts_present": bool(dns_bundle["mta_sts_records"]),
                    **auth_posture,
                },
                error=(
                    "; ".join(f"{k}: {v}" for k, v in dns_bundle["errors"].items())
                    if dns_bundle["errors"]
                    else None
                ),
            )
        ]

        if not is_free and not is_disposable and (self.check_rdap or self.check_ct):
            req_timeout = min(timeout or self.default_timeout, 8.0)
            owns_client = client is None
            http_client = client or httpx.AsyncClient(verify=True)
            try:
                tasks = []
                if self.check_rdap:
                    tasks.append(self._fetch_rdap(http_client, domain, req_timeout))
                if self.check_ct:
                    tasks.append(self._fetch_crtsh(http_client, domain, req_timeout))
                    tasks.append(self._fetch_security_txt(http_client, domain, min(req_timeout, 5.0)))
                extra = await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                if owns_client:
                    await http_client.aclose()

            for item in extra:
                if isinstance(item, Finding):
                    findings.append(item)
                elif isinstance(item, Exception):
                    findings.append(
                        self.make_finding(
                            entity_type="domain",
                            platform="domain_recon",
                            exists=None,
                            error=item.__class__.__name__,
                        )
                    )

        return self.build_result(
            findings,
            started_monotonic=started,
            message=(
                f"{domain} ({domain_class}, {provider}) — "
                f"auth grade {auth_posture['auth_grade']} (spoofing risk: {auth_posture['spoofing_risk']})."
            ),
        )
