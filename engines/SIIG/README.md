# SIIG — Staarken Infosec Information Gathering

**SIIG** is a clean-room, modular Python OSINT & external attack-surface engine (CLI + FastAPI web UI) built for **Staarken Infosec**. Enter a **phone number**, **email ID**, **domain**, **company name**, **MCA CIN**, **GSTIN**, or any combination to run asynchronous public-source collectors, apply two-signal entity matching, build an entity-relationship graph, run scheduled diff monitoring, and export standardized JSON plus a standalone printable HTML report with a SHA-256 integrity hash.

> **100% Clean-Room In-House Architecture:** SIIG contains **zero references, imports, or subprocess calls** to `python-phonenumbers`, `holehe`, `ignorant`, or `blackbird`. All phone parsing, Stage 1 probes, Stage 2 name enrichment, and correlation are implemented natively using permissive packages (`pydantic` MIT, `dnspython` ISC, `httpx` BSD-3-Clause, `beautifulsoup4` MIT, `PyYAML` MIT, `fastapi` MIT, `uvicorn` BSD-3-Clause, `jinja2` BSD-3-Clause, `rich` MIT; optional `playwright` Apache-2.0).

---

## Project Layout

```text
siig/
  config.py                 # Pathlib settings & environment overrides
  schemas.py                # Pydantic v2 models (person & org targets, provenance, graph, monitors)
  normalizer.py             # Phone (IN/+91), email/MX, domain lookalikes, CIN & GSTIN checksum decoder
  graph.py                  # Two-signal entity matching, relationship graph & inline SVG renderer
  monitor.py                # Scheduled re-scan diff engine & alerting for lookalikes/leaks/news
  audit.py                  # Append-only logs/siig_audit.jsonl (SHA-256 input hash, no raw PII)
  orchestrator.py           # Async runner, timeout isolation, dedup, 2-signal matching, graph & SHA-256
  reporter.py               # JSON & standalone offline HTML exporter (Jinja2, XSS-hardened)
  doctor.py                 # Shared preflight diagnostics
  cli.py                    # `siig scan`, `siig monitor`, `siig doctor`, `siig serve`
  app.py                    # Lightweight FastAPI web UI, scan API & monitor endpoints
  core/
    phone_parser.py         # Native E.164 normalization & Indian circle/STD/carrier prefix engine
    correlator.py           # Cross-platform identity clustering & ranked candidate_names scoring
    doc_meta.py             # Bounded PDF /Info & OOXML docProps/core.xml metadata extractors
    pivot.py                # Bounded multi-hop pivoting across discovered handles, domains, companies & GitHub logins
  data/
    india_telecom_prefixes.json  # Internal Indian mobile circle, carrier, STD & VoIP prefix DB
    email_probes.json       # Declarative zero-notification email endpoint definitions
    phone_probes.json       # Declarative zero-OTP phone registration probe definitions
    platform_signatures.json     # Internal 20-platform public handle signature registry
  collectors/
    email_probe.py          # Native declarative async HTTP email registration/existence probes
    phone_probe.py          # Native declarative async HTTP phone registration probes (zero OTP)
    handle_enum.py          # Async username & email-prefix enumeration engine
    search_runner.py        # Brave / Google CSE automated dork runner & lead extractor
    web_crawler.py          # Confirmed-domain crawler (/, /contact, /about, /team, JSON-LD, docs)
    github_intel.py         # GitHub user, repo websites, PushEvent commit emails & org members
    india_records.py        # Extensible MCA/DIN, GSTIN, e-Courts & commercial Caller-ID/KYC interface
  enrichers/
    profile_meta.py         # Stage 2 HTML <title>, OpenGraph & Schema.org JSON-LD extractor (+ optional Playwright)
    dork_search.py          # Stage 2 quoted search dork & directory/PDF snippet name extractor
    google_profile.py       # Stage 2 optional Google / Workspace public display-name connector
  adapters/
    base.py                 # BaseAdapter ABC + TLS-verified httpx helper
    phone_meta.py           # Native prefix engine + optional Twilio/Numverify live MNP lookup
    phone_footprint.py      # Non-reversible hashes + unverified manual WhatsApp/Telegram links
    domain_intel.py         # DNS (MX/SPF/DMARC/MTA-STS), spoofing grade, RDAP, crt.sh, security.txt
    social_search.py        # Bluesky/Mastodon search, YouTube Data API, Reddit OAuth & indexed LinkedIn/X/IG
    dev_forums.py           # GitHub code & commit search, Stack Exchange API, HN Algolia search
    news_intel.py           # GDELT DOC 2.0 API & XXE-safe publisher RSS feeds
    web_archive.py          # Wayback CDX, urlscan.io & public web/PDF/OOXML metadata inspection
    attack_surface.py       # Shodan InternetDB/API, Censys, wildcard-safe DNS brute-force & lookalikes
    india_records_stub.py   # MCA (data.gov.in), GSTIN checksum/GSP, separate DIN/e-Courts slots, SEBI/IP/Tenders
  templates/
    report.html.j2          # Standalone offline printable HTML report + SVG relationship graph
    index.html.j2           # Single-page FastAPI web UI (zero external CDNs)
tests/                      # Mocked unit & integration pytest suite
```

---

## Windows PowerShell Setup

```powershell
# 1. Create and activate the virtual environment (Python 3.11+)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install SIIG and test dependencies
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

# 3. Verify environment health and clean-room isolation
python -m siig.cli doctor
```

*(If PowerShell script execution is restricted, run commands directly via `.\.venv\Scripts\python.exe`.)*

---

## Running SIIG

### CLI Scan

```powershell
# Phone + email (defaults bare 10-digit Indian numbers to +91)
python -m siig.cli scan --phone "9820012345" --email "user@example.com"

# Phone only
python -m siig.cli scan --phone "+91 98765 43210"

# Organization recon + analyst profile seed (multi-hop pivoting up to 2 hops)
python -m siig.cli scan --domain "fortifysolutions.in" --company "Fortify Solutions" --profile-url "https://github.com/octocat"

# Offline mode (native phone_parser, CIN/GSTIN decoder, hashes, manual links only)
python -m siig.cli scan --phone "9820012345" --email "user@example.com" --offline

# Useful flags
#   --domain example.com      Organization root domain (crawls contact/about/team + DNS/RDAP/Wayback/Shodan/lookalikes)
#   --company "Name Pvt Ltd"  Organization name (triggers GDELT/social/MCA/regulatory queries)
#   --cin U72900MH2020PTC...  21-char Indian MCA CIN
#   --gstin 27AABCU9603R1ZM   15-char Indian GSTIN (checksum verified offline)
#   --profile-url URL         Analyst seed URL (GitHub/LinkedIn/website; repeatable)
#   --max-pivot-hops 2        Bounded multi-hop lead pivoting (0-3; default 2)
#   --username handle1,h2     Optional known handles/aliases for pivoting (repeatable)
#   --region US               Default ISO-3166 region code (default: IN)
#   --timeout 20              Per-collector timeout in seconds
#   --format json|html|both   Output report formats (default: both)
#   --output-dir reports      Report destination directory
#   --no-mx / --no-rdap       Skip MX or RDAP / crt.sh checks
#   --no-dns-bruteforce       Skip scoped DNS subdomain checks
#   --no-lookalike            Skip lookalike domain checks
#   --skip-username-pivot     Disable email/company-handle pivoting
#   --opsec-hash-only         Skip plaintext-email/phone outbound API calls (Gravatar SHA-256 only)
#   --redact                  Mask raw phone/email/handle identifiers in exported reports
```

### Scheduled Monitoring & Alerts

```powershell
# Register a target to watch for new lookalike domains, code leaks, or news
python -m siig.cli monitor add --name "Staarken Watch" --domain "example.com" --company "Staarken Infosec" --interval-hours 24

# List configured monitors and run due checks (ideal for Windows Task Scheduler)
python -m siig.cli monitor list
python -m siig.cli monitor run --due
```

### FastAPI Web UI

```powershell
# Start locally on http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m uvicorn siig.app:app --host 127.0.0.1 --port 8000

# Or via the CLI shortcut
python -m siig.cli serve --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser to run scans, watch live per-collector status, and open/download the standalone HTML or JSON reports.

### Running Tests

```powershell
pytest
# If Windows restricts %TEMP%\pytest-of-<USER> symlinks:
pytest --basetemp=.pytest_tmp
```

---

## Optional Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `SIIG_DEFAULT_REGION` | `IN` | Default phone parsing region code |
| `SIIG_HIBP_API_KEY` (or `HIBP_API_KEY`) | unset | Enables optional Have I Been Pwned API v3 lookup |
| `SIIG_BRAVE_SEARCH_API_KEY` | unset | Enables Brave Search API for indexed Meta/social/India hits |
| `SIIG_GOOGLE_CSE_API_KEY` + `SIIG_GOOGLE_CSE_CX` | unset | Enables Google Programmable Search API (fallback when Brave unset) |
| `SIIG_TWILIO_ACCOUNT_SID` + `SIIG_TWILIO_AUTH_TOKEN` | unset | Enables Twilio Lookup v2 live carrier/MNP lookup |
| `SIIG_NUMVERIFY_API_KEY` | unset | Enables Numverify live carrier lookup (when Twilio unset) |
| `SIIG_REDDIT_BEARER_TOKEN` | unset | Enables authenticated Reddit OAuth profile & search lookups |
| `SIIG_YOUTUBE_API_KEY` | unset | Enables YouTube Data API v3 channel/brand search |
| `SIIG_GITHUB_TOKEN` | unset | Enables GitHub Code Search & raises commit/user API limits |
| `SIIG_STACKEXCHANGE_KEY` | unset | Optional key raising Stack Exchange API v2.3 daily quota |
| `SIIG_URLSCAN_API_KEY` | unset | Optional key raising urlscan.io search quota |
| `SIIG_SHODAN_API_KEY` | unset | Enables Shodan Host Search (InternetDB runs free on resolved IPs) |
| `SIIG_CENSYS_API_ID` + `SIIG_CENSYS_API_SECRET` | unset | Enables Censys v2 host/certificate search |
| `SIIG_DATA_GOV_IN_API_KEY` | unset | Enables MCA company master data lookup on data.gov.in (no directors) |
| `SIIG_MCA_RESOURCE_ID` | `4dbe5667-...` | Configurable data.gov.in MCA resource ID |
| `SIIG_GSTIN_API_URL` + `SIIG_GSTIN_API_KEY` | unset | Enables authorized GSP GSTIN lookup (offline checksum always runs) |
| `SIIG_RSS_FEEDS` | THN + BleepingComputer | Comma-separated RSS/Atom feeds checked by `news_intel` |
| `SIIG_ALERT_WEBHOOK_URL` | unset | Optional HTTP webhook POSTed when `siig monitor run` raises alerts |
| `SIIG_HTTP_TIMEOUT` | `12.0` | General HTTP timeout (seconds) |
| `SIIG_PIVOT_HTTP_TIMEOUT` | `6.0` | Per-platform username pivot timeout (seconds) |
| `SIIG_REDDIT_HTTP_TIMEOUT` | `4.0` | Tighter timeout for Reddit to prevent tarpit drag |
| `SIIG_ADAPTER_TIMEOUT` | `30.0` | Per-collector timeout ceiling (seconds) |
| `SIIG_DNS_TIMEOUT` | `5.0` | DNS query timeout (seconds) |
| `SIIG_MAX_CONCURRENCY` | `8` | Max concurrent username pivot requests |
| `SIIG_MAX_PIVOT_HOPS` | `2` | Maximum iterative lead-pivoting hops (`0` disables) |
| `SIIG_ENABLE_PLAYWRIGHT` | `false` | Enables optional Playwright fallback for Stage 2 JS-rendered profiles |
| `SIIG_GOOGLE_PROFILE_ENDPOINT` | unset | Optional Stage 2 Google/Workspace display-name connector URL |
| `SIIG_LOG_DIR` | `./logs` | Directory for `siig_audit.jsonl` |
| `SIIG_REPORT_DIR` | `./reports` | Directory for generated `.json` / `.html` reports |

---

## Extending Indian Public Records

Register authorized connectors (MCA/CIN/DIN, GSTIN, e-Courts) by implementing `IndiaRecordProvider` and passing them to `IndiaRecordsCollector(providers=[...])` or calling `.register_provider(provider)`. Search-engine dorks generate clickable links in all modes and run automated lead/snippet extraction when `SIIG_BRAVE_SEARCH_API_KEY` or Google CSE credentials are configured (and `--opsec-hash-only` is off).

---

## Privacy, Audit & Public-Data Policy

- SIIG queries **only publicly accessible data** over TLS-verified connections.
- It does **not** bypass authentication, CAPTCHAs, or anti-bot protections, and does **not** probe messaging apps via private keys.
- `logs/siig_audit.jsonl` records only the query timestamp, scan ID, SHA-256 hash of canonicalized inputs (no raw phone/email), collectors executed, and counts.
- Carrier lookups from numbering prefixes reflect original allocations; Mobile Number Portability (MNP) in India may differ. Always verify correlations manually.
