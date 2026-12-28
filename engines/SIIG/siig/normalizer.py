"""Input normalization for persons and organizations.

Uses SIIG's in-house `siig.core.phone_parser` (zero external phone libraries)
and `dnspython` (ISC) for MX lookups.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from urllib.parse import urlparse

import dns.exception
import dns.resolver

from siig.core.phone_parser import parse_and_normalize_phone
from siig.schemas import (
    CinInfo,
    CompanyInfo,
    DomainInfo,
    EmailInfo,
    GstinInfo,
    PhoneInfo,
    ProfileSeedInfo,
    TargetInput,
)

ROLE_PREFIXES: frozenset[str] = frozenset(
    {
        "abuse",
        "admin",
        "administrator",
        "billing",
        "careers",
        "contact",
        "enquiries",
        "enquiry",
        "feedback",
        "help",
        "helpdesk",
        "hr",
        "info",
        "jobs",
        "legal",
        "mail",
        "marketing",
        "news",
        "newsletter",
        "no-reply",
        "noreply",
        "office",
        "postmaster",
        "press",
        "privacy",
        "sales",
        "security",
        "service",
        "support",
        "team",
        "webmaster",
    }
)

GMAIL_DOMAINS: frozenset[str] = frozenset({"gmail.com", "googlemail.com"})

_TIMEZONE_ALIASES: dict[str, str] = {
    "Asia/Calcutta": "Asia/Kolkata",
    "Asia/Bombay": "Asia/Kolkata",
    "Asia/Madras": "Asia/Kolkata",
}

_CIN_COMPANY_TYPES: dict[str, str] = {
    "PTC": "Private Limited Company",
    "PLC": "Public Limited Company",
    "OPC": "One Person Company",
    "FTC": "Subsidiary of Foreign Company",
    "LLC": "Foreign Company",
    "NPL": "Section 8 / Not-for-Profit",
    "GOI": "Government of India Company",
    "SGC": "State Government Company",
    "ULL": "Unlimited Liability Private",
    "ULT": "Unlimited Liability Public",
    "GAP": "General Association / Society",
}

_GST_STATE_CODES: dict[str, str] = {
    "01": "Jammu & Kashmir",
    "02": "Himachal Pradesh",
    "03": "Punjab",
    "04": "Chandigarh",
    "05": "Uttarakhand",
    "06": "Haryana",
    "07": "Delhi",
    "08": "Rajasthan",
    "09": "Uttar Pradesh",
    "10": "Bihar",
    "11": "Sikkim",
    "12": "Arunachal Pradesh",
    "13": "Nagaland",
    "14": "Manipur",
    "15": "Mizoram",
    "16": "Tripura",
    "17": "Meghalaya",
    "18": "Assam",
    "19": "West Bengal",
    "20": "Jharkhand",
    "21": "Odisha",
    "22": "Chhattisgarh",
    "23": "Madhya Pradesh",
    "24": "Gujarat",
    "26": "Dadra & Nagar Haveli and Daman & Diu",
    "27": "Maharashtra",
    "29": "Karnataka",
    "30": "Goa",
    "31": "Lakshadweep",
    "32": "Kerala",
    "33": "Tamil Nadu",
    "34": "Puducherry",
    "35": "Andaman & Nicobar Islands",
    "36": "Telangana",
    "37": "Andhra Pradesh",
    "38": "Ladakh",
    "97": "Other Territory",
    "99": "Centre Jurisdiction",
}

_PAN_ENTITY_TYPES: dict[str, str] = {
    "C": "Company",
    "P": "Individual / Sole Proprietor",
    "H": "Hindu Undivided Family (HUF)",
    "F": "Partnership Firm / LLP",
    "A": "Association of Persons (AOP)",
    "T": "Trust",
    "B": "Body of Individuals (BOI)",
    "L": "Local Authority",
    "J": "Artificial Juridical Person",
    "G": "Government",
}

_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:private\s+limited|pvt\.?\s*ltd\.?|public\s+limited|limited|ltd\.?|llp|inc\.?|corp\.?|llc|co\.?)\b\.?",
    re.IGNORECASE,
)

_GSTIN_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_CIN_RE = re.compile(r"^([LU])(\d{5})([A-Z]{2})(\d{4})([A-Z]{3})(\d{6})$")
_GSTIN_RE = re.compile(r"^(\d{2})([A-Z]{5}\d{4}[A-Z])([1-9A-Z])Z([0-9A-Z])$")

_LOCAL_PART_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_HANDLE_SAFE_RE = re.compile(r"^[a-z0-9._-]+$")
_PHONE_CLEAN_RE = re.compile(r"[\s().-]+")


def _extract_region(default_region: str) -> str:
    region = (default_region or "IN").strip().upper()
    if len(region) != 2 or not region.isalpha():
        raise ValueError(f"Invalid default region code: {default_region!r}. Use ISO-3166 alpha-2 (e.g. 'IN').")
    return region


def normalize_phone(raw_phone: str, default_region: str = "IN") -> PhoneInfo:
    """Parse and normalize a phone number via SIIG's native phone_parser (default region IN/+91)."""
    return parse_and_normalize_phone(raw_phone, default_region=default_region)


def _validate_domain_syntax(domain: str) -> str:
    domain_lower = domain.strip().lower().rstrip(".")
    if not domain_lower or len(domain_lower) > 253 or "." not in domain_lower:
        raise ValueError(f"Invalid domain syntax: {domain!r}")
    labels = domain_lower.split(".")
    if len(labels[-1]) < 2 or not labels[-1].isalpha():
        raise ValueError(f"Invalid top-level domain: {domain!r}")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid DNS label in domain: {domain!r}")
    return domain_lower


def _validate_email_syntax(address: str) -> tuple[str, str]:
    if not address or len(address) > 254:
        raise ValueError(f"Invalid email length: {address!r}")
    if address.count("@") != 1:
        raise ValueError(f"Invalid email address syntax: {address!r}")

    local_part, domain = address.split("@", 1)
    if not local_part or len(local_part) > 64:
        raise ValueError(f"Invalid email local-part: {address!r}")
    if local_part.startswith(".") or local_part.endswith(".") or ".." in local_part:
        raise ValueError(f"Invalid dot placement in email local-part: {address!r}")
    if not _LOCAL_PART_RE.match(local_part):
        raise ValueError(f"Unsupported characters in email local-part: {address!r}")

    domain_lower = _validate_domain_syntax(domain)
    return local_part, domain_lower


def derive_candidate_usernames(local_part: str, domain: str) -> tuple[str, list[str], bool]:
    """Derive a primary base handle and safe secondary pivot candidates from an email."""
    lowered_local = local_part.lower()
    base_prefix = lowered_local.split("+", 1)[0].strip()
    is_role = base_prefix in ROLE_PREFIXES

    candidates: list[str] = []

    def _add(handle: str) -> None:
        cleaned = handle.strip("._- ")
        if len(cleaned) >= 3 and _HANDLE_SAFE_RE.match(cleaned) and cleaned not in candidates:
            candidates.append(cleaned)

    _add(base_prefix)
    if domain.lower() in GMAIL_DOMAINS and "." in base_prefix:
        _add(base_prefix.replace(".", ""))

    return base_prefix, candidates, is_role


def lookup_mx_records(domain: str, timeout: float = 5.0) -> tuple[bool | None, list[str], str | None]:
    """Resolve MX records for a domain with graceful offline/timeout handling."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = min(timeout, 3.0)
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(domain, "MX")
        ordered = sorted(
            ((int(r.preference), str(r.exchange).rstrip(".").lower()) for r in answers),
            key=lambda item: (item[0], item[1]),
        )
        hosts = [host for _, host in ordered if host]
        return (len(hosts) > 0, hosts, None)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return (False, [], "No MX records published for domain.")
    except dns.resolver.NoNameservers as exc:
        return (None, [], f"Nameservers failed to answer MX query: {exc}")
    except dns.exception.Timeout:
        return (None, [], f"MX lookup timed out after {timeout:.1f}s.")
    except dns.exception.DNSException as exc:
        return (None, [], f"DNS lookup error: {exc}")
    except OSError as exc:
        return (None, [], f"Network error during MX lookup: {exc}")


def normalize_email(
    raw_email: str,
    *,
    check_mx: bool = True,
    dns_timeout: float = 5.0,
) -> EmailInfo:
    """Validate email syntax, extract pivot handles, and optionally check MX records."""
    if not raw_email or not raw_email.strip():
        raise ValueError("Email address cannot be empty.")

    stripped = raw_email.strip()
    local_part, domain = _validate_email_syntax(stripped)
    normalized = f"{local_part.lower()}@{domain}"
    base_prefix, candidates, is_role = derive_candidate_usernames(local_part, domain)

    mx_checked = False
    mx_valid: bool | None = None
    mx_records: list[str] = []
    mx_error: str | None = None

    if check_mx:
        mx_checked = True
        mx_valid, mx_records, mx_error = lookup_mx_records(domain, timeout=dns_timeout)

    return EmailInfo(
        raw=stripped,
        normalized=normalized,
        local_part=local_part,
        domain=domain,
        email_prefix=base_prefix,
        candidate_usernames=candidates,
        is_role_prefix=is_role,
        is_valid=True,
        mx_checked=mx_checked,
        mx_valid=mx_valid,
        mx_records=mx_records,
        mx_error=mx_error,
    )


def generate_lookalike_domains(domain: str, limit: int = 20) -> list[str]:
    """Generate clean typosquat / brand-impersonation lookalike domains for defensive recon."""
    labels = domain.lower().split(".")
    if len(labels) < 2:
        return []
    # Split root vs TLD (handles two-part ccTLDs like .co.in or .com.au simply)
    if len(labels) >= 3 and labels[-2] in {"co", "com", "org", "net", "gov", "ac"} and len(labels[-1]) == 2:
        apex = labels[-3]
        tld = f"{labels[-2]}.{labels[-1]}"
    else:
        apex = labels[-2]
        tld = labels[-1]

    candidates: list[str] = []

    def _add(cand: str) -> None:
        if cand != domain and cand not in candidates:
            try:
                _validate_domain_syntax(cand)
                candidates.append(cand)
            except ValueError:
                pass

    # 1. Alternative TLDs commonly used for brand lookalikes in India/global phishing
    for alt_tld in ("in", "co.in", "com", "org", "net", "co", "io", "ai", "info"):
        if alt_tld != tld:
            _add(f"{apex}.{alt_tld}")

    # 2. High-signal phishing suffixes on the same TLD
    for suffix in ("login", "portal", "support", "sec", "secure", "official", "india"):
        _add(f"{apex}-{suffix}.{tld}")

    # 3. Single character omission & adjacent transposition on the apex label
    if len(apex) >= 4:
        for i in range(len(apex)):
            omitted = apex[:i] + apex[i + 1 :]
            _add(f"{omitted}.{tld}")
            if i + 1 < len(apex) and apex[i] != apex[i + 1]:
                swapped = apex[:i] + apex[i + 1] + apex[i] + apex[i + 2 :]
                _add(f"{swapped}.{tld}")

    return candidates[:limit]


def normalize_domain(raw_domain: str, *, lookalike_limit: int = 20) -> DomainInfo:
    """Normalize a raw domain or URL into a validated DomainInfo."""
    if not raw_domain or not raw_domain.strip():
        raise ValueError("Domain cannot be empty.")
    candidate = raw_domain.strip()
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = parsed.hostname or ""
    elif "/" in candidate:
        candidate = candidate.split("/", 1)[0]
    if ":" in candidate:
        candidate = candidate.split(":", 1)[0]

    normalized = _validate_domain_syntax(candidate)
    labels = normalized.split(".")
    apex = labels[-3] if (len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net"}) else labels[-2]
    tld = ".".join(labels[-2:]) if (len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "org", "net"}) else labels[-1]
    lookalikes = generate_lookalike_domains(normalized, limit=lookalike_limit)

    return DomainInfo(
        raw=raw_domain.strip(),
        normalized=normalized,
        apex_label=apex,
        tld=tld,
        lookalike_candidates=lookalikes,
    )


def parse_cin(raw_cin: str) -> CinInfo:
    """Validate and decode an Indian MCA 21-character Corporate Identity Number (CIN)."""
    cleaned = re.sub(r"\s+", "", (raw_cin or "").strip().upper())
    match = _CIN_RE.match(cleaned)
    if not match:
        raise ValueError(
            f"Invalid MCA CIN format: {raw_cin!r}. Expected 21 chars like 'U72900MH2020PTC123456'."
        )
    listing_code, nic, state_code, year_str, ctype, roc = match.groups()
    year = int(year_str)
    if year < 1850 or year > 2035:
        raise ValueError(f"Implausible incorporation year {year} in CIN {cleaned!r}.")

    return CinInfo(
        raw=raw_cin.strip(),
        cin=cleaned,
        listing_status="Listed" if listing_code == "L" else "Unlisted",
        nic_code=nic,
        state_code=state_code,
        incorporation_year=year,
        company_type=_CIN_COMPANY_TYPES.get(ctype, ctype),
        roc_number=roc,
    )


def compute_gstin_check_digit(prefix_14: str) -> str:
    """Compute the GSTN mod-36 check character for the first 14 characters of a GSTIN."""
    if len(prefix_14) != 14:
        raise ValueError("GSTIN prefix must be exactly 14 characters.")
    total = 0
    for idx, ch in enumerate(prefix_14.upper()):
        code = _GSTIN_CHARS.find(ch)
        if code < 0:
            raise ValueError(f"Invalid character {ch!r} in GSTIN.")
        factor = 2 if (idx % 2) == 1 else 1
        prod = code * factor
        total += (prod // 36) + (prod % 36)
    check_val = (36 - (total % 36)) % 36
    return _GSTIN_CHARS[check_val]


def parse_gstin(raw_gstin: str) -> GstinInfo:
    """Validate format, verify mod-36 checksum, and decode a 15-character Indian GSTIN."""
    cleaned = re.sub(r"\s+", "", (raw_gstin or "").strip().upper())
    match = _GSTIN_RE.match(cleaned)
    if not match:
        raise ValueError(
            f"Invalid GSTIN format: {raw_gstin!r}. Expected 15 chars like '27AABCS1234F1Z5'."
        )
    state_code, pan, entity_num, provided_check = match.groups()
    if state_code not in _GST_STATE_CODES:
        raise ValueError(f"Unknown Indian state code {state_code!r} in GSTIN {cleaned!r}.")
    expected_check = compute_gstin_check_digit(cleaned[:14])
    checksum_ok = provided_check == expected_check
    if not checksum_ok:
        raise ValueError(
            f"Invalid GSTIN checksum for {cleaned!r}: expected check char '{expected_check}', got '{provided_check}'."
        )

    pan_type_code = pan[3]
    return GstinInfo(
        raw=raw_gstin.strip(),
        gstin=cleaned,
        state_code=state_code,
        state_name=_GST_STATE_CODES[state_code],
        pan=pan,
        taxpayer_type=_PAN_ENTITY_TYPES.get(pan_type_code, f"Type {pan_type_code}"),
        entity_number=entity_num,
        checksum_valid=checksum_ok,
    )


def normalize_company_name(raw_name: str) -> tuple[str, str, list[str]]:
    """Normalize company display name, extract core brand name, and derive handle candidates."""
    collapsed = re.sub(r"\s+", " ", (raw_name or "").strip())
    if len(collapsed) < 2:
        raise ValueError("Company name must contain at least 2 characters.")
    core = _LEGAL_SUFFIX_RE.sub("", collapsed).strip(" ,.-") or collapsed
    core_collapsed = re.sub(r"\s+", " ", core).strip()
    slug_hyphen = re.sub(r"[^a-z0-9]+", "-", core_collapsed.lower()).strip("-")
    slug_joined = re.sub(r"[^a-z0-9]+", "", core_collapsed.lower())

    handles: list[str] = []
    for cand in (slug_joined, slug_hyphen):
        if len(cand) >= 3 and _HANDLE_SAFE_RE.match(cand) and cand not in handles:
            handles.append(cand)
    return collapsed, core_collapsed, handles


def normalize_manual_usernames(raw_usernames: list[str] | str | None) -> list[str]:
    """Sanitize optional analyst-supplied handles/aliases for username pivoting."""
    if not raw_usernames:
        return []
    tokens: list[str] = []
    if isinstance(raw_usernames, str):
        tokens = [t for t in re.split(r"[,;]+", raw_usernames) if t.strip()]
    else:
        for item in raw_usernames:
            tokens.extend(t for t in re.split(r"[,;]+", str(item)) if t.strip())

    cleaned: list[str] = []
    for token in tokens:
        handle = token.strip().lstrip("@").lower()
        if 2 <= len(handle) <= 64 and _HANDLE_SAFE_RE.match(handle) and handle not in cleaned:
            cleaned.append(handle)
    return cleaned


_PROFILE_PLATFORM_HOSTS: tuple[tuple[str, str], ...] = (
    ("github.com", "GitHub"),
    ("gitlab.com", "GitLab"),
    ("linkedin.com", "LinkedIn"),
    ("x.com", "X / Twitter"),
    ("twitter.com", "X / Twitter"),
    ("instagram.com", "Instagram"),
    ("facebook.com", "Facebook"),
    ("threads.net", "Threads"),
    ("youtube.com", "YouTube"),
    ("t.me", "Telegram"),
    ("bsky.app", "Bluesky"),
    ("mastodon.social", "Mastodon"),
    ("medium.com", "Medium"),
    ("dev.to", "Dev.to"),
    ("keybase.io", "Keybase"),
    ("huggingface.co", "Hugging Face"),
    ("reddit.com", "Reddit"),
)


_NON_PROFILE_SEGMENTS: frozenset[str] = frozenset(
    {
        "search",
        "watch",
        "channel",
        "about",
        "contact",
        "contact-us",
        "team",
        "privacy",
        "terms",
        "login",
        "signup",
        "register",
        "explore",
        "topics",
        "orgs",
        "company",
        "in",
        "user",
        "users",
    }
)


def parse_profile_seed(raw_url: str) -> ProfileSeedInfo:
    """Validate an analyst-supplied public profile URL and extract its platform + handle."""
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Profile URL cannot be empty.")
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid profile URL: {raw_url!r}")

    host = parsed.netloc.lower()
    if host.startswith("www."):
        host = host[4:]

    matched_platform = next((lbl for frag, lbl in _PROFILE_PLATFORM_HOSTS if frag in host), None)
    platform = matched_platform or host
    segments = [seg for seg in parsed.path.split("/") if seg]
    handle: str | None = None
    if matched_platform and segments:
        if "linkedin.com" in host and segments[0] in {"in", "company"} and len(segments) >= 2:
            handle = segments[1]
        elif "reddit.com" in host and segments[0] in {"user", "u"} and len(segments) >= 2:
            handle = segments[1]
        elif "bluesky" in platform.lower() and segments[0] == "profile" and len(segments) >= 2:
            handle = segments[1].split(".")[0]
        elif segments[0].lower() not in _NON_PROFILE_SEGMENTS:
            handle = segments[0].lstrip("@")
        if handle:
            handle = handle.lower().strip()
            if (
                not (2 <= len(handle) <= 64 and _HANDLE_SAFE_RE.match(handle))
                or handle in _NON_PROFILE_SEGMENTS
            ):
                handle = None

    clean_url = f"{parsed.scheme.lower()}://{parsed.netloc}{parsed.path}".rstrip("/") or candidate
    return ProfileSeedInfo(raw_url=raw_url.strip(), url=clean_url, platform=platform, handle=handle)


def normalize_profile_urls(raw_urls: list[str] | str | None) -> list[ProfileSeedInfo]:
    """Normalize a list or comma/newline-separated string of profile URLs."""
    if not raw_urls:
        return []
    items: list[str] = []
    if isinstance(raw_urls, str):
        items = [p.strip() for p in re.split(r"[,;\n]+", raw_urls) if p.strip()]
    else:
        for entry in raw_urls:
            items.extend(p.strip() for p in re.split(r"[,;\n]+", str(entry)) if p.strip())

    seen: set[str] = set()
    seeds: list[ProfileSeedInfo] = []
    for raw in items:
        seed = parse_profile_seed(raw)
        if seed.url not in seen:
            seen.add(seed.url)
            seeds.append(seed)
    return seeds


def build_target_input(
    *,
    phone: str | None = None,
    email: str | None = None,
    domain: str | None = None,
    company_name: str | None = None,
    cin: str | None = None,
    gstin: str | None = None,
    profile_urls: list[str] | str | None = None,
    manual_usernames: list[str] | str | None = None,
    default_region: str = "IN",
    check_mx: bool = True,
    dns_timeout: float = 5.0,
    pivot_username: bool = True,
    lookalike_limit: int = 20,
) -> TargetInput:
    """Normalize raw person/organization/profile-seed inputs into a validated TargetInput."""
    region = _extract_region(default_region)
    phone_info = normalize_phone(phone, default_region=region) if phone and phone.strip() else None
    email_info = (
        normalize_email(email, check_mx=check_mx, dns_timeout=dns_timeout)
        if email and email.strip()
        else None
    )
    domain_info = (
        normalize_domain(domain, lookalike_limit=lookalike_limit)
        if domain and domain.strip()
        else None
    )

    cin_info = parse_cin(cin) if cin and cin.strip() else None
    gstin_info = parse_gstin(gstin) if gstin and gstin.strip() else None
    company_info: CompanyInfo | None = None
    if (company_name and company_name.strip()) or cin_info is not None or gstin_info is not None:
        norm_name: str | None = None
        core_name: str | None = None
        handles: list[str] = []
        if company_name and company_name.strip():
            norm_name, core_name, handles = normalize_company_name(company_name)
        company_info = CompanyInfo(
            raw_name=company_name.strip() if company_name else None,
            normalized_name=norm_name,
            core_name=core_name,
            candidate_handles=handles,
            cin=cin_info,
            gstin=gstin_info,
        )

    seeds = normalize_profile_urls(profile_urls)
    extra_handles = normalize_manual_usernames(manual_usernames)
    return TargetInput(
        phone=phone_info,
        email=email_info,
        domain=domain_info,
        company=company_info,
        profile_urls=seeds,
        manual_usernames=extra_handles,
        default_region=region,
        pivot_username=pivot_username,
    )


async def async_build_target_input(
    *,
    phone: str | None = None,
    email: str | None = None,
    domain: str | None = None,
    company_name: str | None = None,
    cin: str | None = None,
    gstin: str | None = None,
    profile_urls: list[str] | str | None = None,
    manual_usernames: list[str] | str | None = None,
    default_region: str = "IN",
    check_mx: bool = True,
    dns_timeout: float = 5.0,
    pivot_username: bool = True,
    lookalike_limit: int = 20,
) -> TargetInput:
    """Non-blocking wrapper for async contexts (runs DNS MX lookup on a worker thread)."""
    return await asyncio.to_thread(
        build_target_input,
        phone=phone,
        email=email,
        domain=domain,
        company_name=company_name,
        cin=cin,
        gstin=gstin,
        profile_urls=profile_urls,
        manual_usernames=manual_usernames,
        default_region=default_region,
        check_mx=check_mx,
        dns_timeout=dns_timeout,
        pivot_username=pivot_username,
        lookalike_limit=lookalike_limit,
    )


def hash_target_input(target: TargetInput) -> str:
    """Return a deterministic SHA-256 hash of canonical target identifiers (no raw PII logged)."""
    canonical_parts = [
        f"phone:{target.phone.e164}" if target.phone else "phone:",
        f"email:{target.email.normalized}" if target.email else "email:",
    ]
    if target.domain is not None:
        canonical_parts.append(f"domain:{target.domain.normalized}")
    if target.company is not None:
        if target.company.normalized_name:
            canonical_parts.append(f"company:{target.company.normalized_name.lower()}")
        if target.company.cin is not None:
            canonical_parts.append(f"cin:{target.company.cin.cin}")
        if target.company.gstin is not None:
            canonical_parts.append(f"gstin:{target.company.gstin.gstin}")
    if target.profile_urls:
        canonical_parts.append(f"profiles:{','.join(sorted(p.url for p in target.profile_urls))}")
    if target.manual_usernames:
        canonical_parts.append(f"handles:{','.join(sorted(target.manual_usernames))}")
    digest_input = "|".join(canonical_parts).encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()
