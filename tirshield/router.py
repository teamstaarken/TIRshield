"""Deterministic, explainable smart routing engine for the 11 TIR engines."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from tirshield.config import DEFAULT_ENGINE_FOLDERS
from tirshield.models import ArtifactRecord, RoutingDecision, RoutingPlan

_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.IGNORECASE)
_IPV4_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_PHONE_RE = re.compile(r"(?:\+?91[\s\-]?)?[6-9]\d{9}\b|\+\d{1,3}[\s\-]\d{6,12}\b")
_DB_URI_RE = re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|mongodb(?:\+srv)?|redis)://[^\s\"']+", re.IGNORECASE)
_CIN_RE = re.compile(r"\b[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b")
_GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b")
_AWS_ARN_RE = re.compile(r"\barn:aws[a-z\-]*:[^\s\"']+", re.IGNORECASE)

_IGNORED_DOMAIN_EXTS = {
    "apk", "aab", "apks", "xapk", "ipa", "exe", "dll", "msi", "asar", "pcap", "pcapng",
    "zip", "json", "yaml", "yml", "xml", "csv", "txt", "pdf", "html", "py", "js", "ts",
    "java", "kt", "swift", "db", "sqlite", "sqlite3", "dmp", "proto", "graphql", "gql", "har",
    "md", "log",
}

_ANDROID_EXTS = {".apk", ".aab", ".apks", ".xapk"}
_IOS_EXTS = {".ipa"}
_THICK_EXTS = {".exe", ".dll", ".msi", ".asar", ".pcap", ".pcapng", ".dmp"}
_DB_EXTS = {".sqlite", ".sqlite3", ".db"}
_FIREWALL_EXTS = {".conf", ".cfg", ".rsc", ".set"}
_WEB_SPEC_EXTS = {".graphql", ".gql", ".proto", ".har"}
_SOURCE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".py", ".js", ".ts", ".java", ".php", ".go", ".cs", ".rb"}
_CONFIG_EXTS = {".yaml", ".yml", ".json"}


def detect_artifact_kind(file_path: Path) -> str:
    """Classify an uploaded file safely by extension and lightweight header inspection."""
    ext = file_path.suffix.lower()
    if ext in _ANDROID_EXTS:
        return "android_package"
    if ext in _IOS_EXTS:
        return "ios_package"
    if ext in _THICK_EXTS:
        return "thick_client_artifact"
    if ext in _DB_EXTS:
        return "database_file"
    if ext in _FIREWALL_EXTS:
        return "firewall_config"
    if ext in _WEB_SPEC_EXTS:
        return "api_spec"
    if ext == ".xml":
        try:
            head = file_path.read_text(encoding="utf-8", errors="ignore")[:4096].lower()
            if "<nmaprun" in head:
                return "nmap_xml"
            if any(tok in head for tok in ("<pfsense", "<opnsense", "<config>\n  <devices>", "<entry name=", "pan-os", "sophos", "fw-policy")):
                return "firewall_config"
        except OSError:
            pass
    if ext == ".zip":
        if "bloodhound" in file_path.name.lower() or "sharphound" in file_path.name.lower():
            return "bloodhound_zip"
        return "source_archive"
    if ext in _CONFIG_EXTS:
        sniff = _sniff_structured_kind(file_path)
        if sniff:
            return sniff
        return "structured_config"
    if ext in _SOURCE_EXTS:
        return "source_file"
    return "generic_artifact"


def _sniff_structured_kind(file_path: Path) -> str | None:
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")[:8192]
    except OSError:
        return None
    low = text.lower()
    if '"openapi"' in low or '"swagger"' in low or re.search(r"^\s*(openapi|swagger)\s*:", low, re.MULTILINE):
        return "api_spec"
    if any(k in low for k in ("provider_type", "llm_endpoint", "guardrails", "system_prompt", "rag_config", "model_name")) and (
        "tirllm" in low or "manifest" in file_path.name.lower() or "llm" in low or "rag" in low
    ):
        return "llm_manifest"
    if any(k in low for k in ("ad_snapshot", "tirad", "tirnet", "segmentation_snapshot", "entra_snapshot")):
        return "thick_client_snapshot"
    if any(tok in low for tok in ("fortigate", "fortios", "checkpoint", "big-ip", "awaf", "aws_netfw", "network_firewall", "policy_package", "nsx-t")):
        return "firewall_config"
    if any(k in low for k in ("aws", "azure", "gcp", "kubernetes", "k8s", "iam")) and (
        "cloud" in file_path.name.lower() or "scope_id" in low or "subscription_id" in low
    ):
        return "cloud_snapshot"
    return None


def _is_valid_ip(raw: str) -> bool:
    try:
        ipaddress.ip_network(raw, strict=False)
        return True
    except ValueError:
        return False


def build_routing_plan(
    prompt: str,
    artifacts: list[ArtifactRecord] | None = None,
    *,
    offline_mode: bool = True,
    authorized: bool = False,
) -> RoutingPlan:
    """Deterministically route a prompt + uploaded artifacts to the right TIR engines."""
    artifacts = artifacts or []
    text = (prompt or "").strip()
    low = text.lower()

    urls = list(dict.fromkeys(u.rstrip(".,;:!?)") for u in _URL_RE.findall(text) if u.rstrip(".,;:!?)")))
    emails = list(dict.fromkeys(_EMAIL_RE.findall(text)))
    phones = list(dict.fromkeys(m.strip() for m in _PHONE_RE.findall(text) if len(re.sub(r"\D", "", m)) >= 10))
    db_uris = list(dict.fromkeys(u.rstrip(".,;:!?)") for u in _DB_URI_RE.findall(text)))
    ips = list(dict.fromkeys(m for m in _IPV4_CIDR_RE.findall(text) if _is_valid_ip(m)))
    cins = list(dict.fromkeys(_CIN_RE.findall(text)))
    gstins = list(dict.fromkeys(_GSTIN_RE.findall(text)))
    arns = list(dict.fromkeys(_AWS_ARN_RE.findall(text)))

    # Extract standalone domains excluding email hosts & file extensions
    email_hosts = {e.split("@", 1)[1].lower() for e in emails}
    url_hosts: set[str] = set()
    for u in urls:
        host = re.sub(r"^https?://", "", u, flags=re.IGNORECASE).split("/", 1)[0].split(":", 1)[0].lower()
        if host:
            url_hosts.add(host)

    domains: list[str] = []
    for cand in _DOMAIN_RE.findall(text):
        d = cand.lower()
        ext = d.rsplit(".", 1)[-1]
        if ext in _IGNORED_DOMAIN_EXTS:
            continue
        if d in domains or d.endswith(".local"):
            continue
        domains.append(d)
    for uh in sorted(url_hosts):
        if "." in uh and uh not in domains and not _is_valid_ip(uh):
            domains.append(uh)

    decisions: dict[str, RoutingDecision] = {}

    def add_signal(
        engine_id: str,
        confidence: float,
        reason: str,
        *,
        artifact_name: str | None = None,
        target: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> None:
        _, display_name = DEFAULT_ENGINE_FOLDERS[engine_id]
        if engine_id not in decisions:
            decisions[engine_id] = RoutingDecision(
                engine_id=engine_id,
                display_name=display_name,
                confidence=min(1.0, confidence),
                reasons=[reason],
                matched_artifacts=[artifact_name] if artifact_name else [],
                matched_targets=[target] if target else [],
                parameters=dict(params or {}),
            )
        else:
            d = decisions[engine_id]
            d.confidence = min(1.0, max(d.confidence, confidence) + 0.05)
            if reason not in d.reasons:
                d.reasons.append(reason)
            if artifact_name and artifact_name not in d.matched_artifacts:
                d.matched_artifacts.append(artifact_name)
            if target and target not in d.matched_targets:
                d.matched_targets.append(target)
            if params:
                d.parameters.update(params)

    # 1. Artifact-driven routing
    for art in artifacts:
        kind = art.detected_kind
        if kind == "android_package":
            add_signal("tir", 0.98, f"Android artifact uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "ios_package":
            add_signal("tir_ios", 0.98, f"iOS .ipa artifact uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "thick_client_artifact":
            add_signal("tirtcp", 0.95, f"Thick-client/network capture artifact ({art.original_name})", artifact_name=art.original_name)
        elif kind == "thick_client_snapshot":
            add_signal("tirad", 0.94, f"AD / internal network snapshot artifact ({art.original_name})", artifact_name=art.original_name)
            add_signal("tirtcp", 0.85, f"TIRnet/TIRad snapshot artifact ({art.original_name})", artifact_name=art.original_name)
        elif kind == "bloodhound_zip":
            add_signal("tirad", 0.97, f"BloodHound/SharpHound archive uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "database_file":
            add_signal("tirdb", 0.96, f"SQLite/database artifact uploaded ({art.original_name})", artifact_name=art.original_name, params={"database": "sqlite"})
        elif kind == "api_spec":
            add_signal("tirweb", 0.92, f"API/GraphQL/HAR specification uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "llm_manifest":
            add_signal("tirllm", 0.95, f"LLM target manifest uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "cloud_snapshot":
            add_signal("tircloud", 0.90, f"Cloud posture snapshot uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "nmap_xml":
            add_signal("tirinfra", 0.95, f"Nmap XML inventory uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind == "firewall_config":
            add_signal("tirfirewall", 0.96, f"Firewall configuration artifact uploaded ({art.original_name})", artifact_name=art.original_name)
        elif kind in {"source_archive", "source_file"}:
            add_signal("tirscr", 0.93, f"Source code artifact uploaded ({art.original_name})", artifact_name=art.original_name)

    # 2. Target entity extraction routing
    if urls:
        for u in urls:
            if any(k in u.lower() for k in ("/v1/chat", "/api/generate", "/api/tags", "ollama", "/llm", ":11434")):
                add_signal("tirllm", 0.85, f"LLM API endpoint detected ({u})", target=u)
            else:
                add_signal("tirweb", 0.90, f"Web/API URL detected ({u})", target=u)

    if db_uris:
        for uri in db_uris:
            scheme = uri.split("://", 1)[0].lower()
            db_map = {"postgres": "postgresql", "sqlserver": "mssql", "mongodb+srv": "mongodb"}
            add_signal("tirdb", 0.95, f"Database connection URI detected ({scheme})", target=uri, params={"database": db_map.get(scheme, scheme)})

    if emails or phones or cins or gstins:
        if emails:
            add_signal("siig", 0.90, f"Email identifier detected ({len(emails)})", target=emails[0], params={"emails": emails})
        if phones:
            add_signal("siig", 0.90, f"Phone identifier detected ({len(phones)})", target=phones[0], params={"phones": phones})
        if cins:
            add_signal("siig", 0.93, f"Indian MCA CIN detected ({cins[0]})", target=cins[0], params={"cin": cins[0]})
        if gstins:
            add_signal("siig", 0.93, f"Indian GSTIN detected ({gstins[0]})", target=gstins[0], params={"gstin": gstins[0]})

    # 3. Keyword / intent routing across all 11 engines
    keyword_rules: list[tuple[str, tuple[str, ...], float, str]] = [
        ("tir", ("android", "apk", "aab", "masvs-storage", "adb", "mobile android", "dex", "smali"), 0.82, "Android mobile assessment requested"),
        ("tir_ios", ("ios", "ipa", "iphone", "mach-o", "plist", "dvia", "xcode", "macos worker", "testflight"), 0.82, "iOS mobile assessment requested"),
        ("tirweb", ("web app", "website", "api ", "graphql", "rest api", "openapi", "swagger", "bola", "idor", "cors", "wstg", "grpc", "websocket", "csrf", "csp", "burp"), 0.80, "Web/API/GraphQL assessment requested"),
        ("tirwifi", ("wifi", "wi-fi", "wireless", "bluetooth", "ble ", "ssid", "bssid", "wpa2", "wpa3", "802.1x", "radius", "rogue ap", "evil twin"), 0.90, "Wireless/Bluetooth assessment requested"),
        ("tirtcp", ("thick client", "desktop app", "electron", "asar", "pefile", "authenticode", "dll hijack", "procmon", "pcap", "active directory", "tirad", "tirnet", "kerberos", "smb", "ldap", "internal network", "adcs"), 0.86, "Thick-client / internal network / AD assessment requested"),
        ("tirinfra", ("printer", "mfp", "cctv", "nvr", "hikvision", "dahua", "biometric", "zkteco", "essl", "ipmi", "bmc", "ups", "hypervisor", "vlan", "segmentation", "nmap", "ot/ics", "scope.yaml", "infrastructure posture"), 0.88, "Infrastructure / OT / IoT / network device assessment requested"),
        ("tirfirewall", ("tirfirewall", "firewall", "fortigate", "fortios", "palo alto", "pan-os", "cisco asa", "checkpoint", "sophos xg", "sophos xgs", "juniper srx", "pfsense", "opnsense", "mikrotik", "f5 awaf", "big-ip", "rulebase", "seg-matrix", "stig-ckl", "nspm"), 0.92, "Multi-vendor firewall configuration audit requested"),
        ("tirad", ("active directory", "tirad", "bloodhound", "sharphound", "adcs", "esc1", "esc8", "kerberos", "kerberoast", "dcsync", "rbcd", "shadow credential", "sysvol", "domain controller", "ntlm relay", "laps", "gmsa", "masscan"), 0.92, "Active Directory / internal network attack-path assessment requested"),
        ("tirllm", ("llm", "rag", "prompt injection", "guardrail", "chatbot", "agentic security", "owasp llm", "mitre atlas", "ai model", "embedding", "vllm", "huggingface", "ollama security"), 0.88, "LLM/AI security assessment requested"),
        ("tirai", ("tirai", "garak", "pyrit", "promptfoo", "ai security", "ai assessment", "llm pentest", "ai guardrail", "owasp llm top 10"), 0.92, "TIRai centralized AI security assessment requested"),
        ("tirdb", ("database", "postgres", "postgresql", "mysql", "mariadb", "mssql", "sql server", "oracle db", "mongodb", "sqlite", "redis", "nosql", "sqli", "db pentest"), 0.85, "Database security assessment requested"),
        ("tircloud", ("cloud", "aws", "azure", "gcp", "s3 bucket", "iam", "kubernetes", "k8s", "eks", "aks", "gke", "subscription", "cloud posture", "cspm", "arn:aws"), 0.86, "Cloud & IAM posture assessment requested"),
        ("tirscr", ("source code", "code review", "sast", "sca ", "secrets scan", "sbom", "vex", "repo", "repository", "git diff", "opengrep", "gitleaks", "checkov", "osv"), 0.88, "Source code / SAST / SCA / secrets review requested"),
        ("siig", ("osint", "recon", "reconnaissance", "information gathering", "footprint", "whois", "rdap", "lookalike", "subdomain", "attack surface", "mca ", "gstin", "company info"), 0.84, "OSINT / external footprint recon requested"),
        ("staarken_ai", ("triage", "summarize", "summarise", "correlate", "executive summary", "explain findings", "ai copilot", "staarken", "aai", "remediation plan", "gap assessment"), 0.78, "Local AI triage/synthesis requested"),
    ]

    for engine_id, keywords, conf, reason in keyword_rules:
        if any(kw in low for kw in keywords):
            add_signal(engine_id, conf, reason)

    if arns:
        add_signal("tircloud", 0.94, f"AWS ARN detected ({arns[0]})", target=arns[0])

    # Domain fallback -> SIIG (+ TIRweb only when not offline/OSINT-only)
    if domains:
        target_domain = domains[0]
        osint_only = (
            any(w in low for w in ("osint", "recon", "reconnaissance", "information gathering", "footprint", "whois", "rdap", "siig only"))
            and not urls
            and not any(w in low for w in ("web app", "api ", "graphql", "rest api", "openapi", "swagger", "wstg", "bola", "idor", "cors", "scan web"))
        )
        if "siig" in decisions or osint_only or not urls:
            add_signal("siig", 0.78, f"Domain detected for recon ({target_domain})", target=target_domain, params={"domains": domains})
        if (
            "tirweb" not in decisions
            and not osint_only
            and not offline_mode
            and not any(e in decisions for e in ("tirdb", "tircloud", "tirwifi", "tir", "tir_ios", "tirscr", "tirtcp"))
        ):
            add_signal("tirweb", 0.65, f"Domain may expose web/API surface ({target_domain})", target=f"https://{target_domain}")

    # IP/CIDR fallback -> TIRdb or TIRtcp
    if ips and not any(e in decisions for e in ("tirdb", "tirtcp", "tirwifi", "tirweb", "tirllm")):
        add_signal("tirtcp", 0.68, f"Host/CIDR scope detected ({ips[0]})", target=ips[0])

    # Explicit engine ID mention override (e.g. "run tirweb and siig")
    explicit_aliases = {
        "tir": ("run tir ", "using tir ", "engine tir"),
        "tirweb": ("tirweb",),
        "tir_ios": ("tirios", "tir-ios", "tir_ios"),
        "tirwifi": ("tirwifi",),
        "tirtcp": ("tirtcp",),
        "tirinfra": ("tirinfra",),
        "tirfirewall": ("tirfirewall",),
        "tirad": ("tirad",),
        "tirllm": ("tirllm",),
        "tirai": ("tirai",),
        "tirdb": ("tirdb",),
        "tircloud": ("tircloud",),
        "tirscr": ("tirscr",),
        "staarken_ai": ("staarken-ai", "staarken_ai"),
        "siig": ("siig",),
    }
    for engine_id, aliases in explicit_aliases.items():
        if any(a in low for a in aliases):
            add_signal(engine_id, 0.99, f"Explicitly requested engine '{engine_id}'")

    # Always include staarken-ai as final synthesis step if 2+ engines matched and user didn't exclude it
    if len(decisions) >= 2 and "staarken_ai" not in decisions:
        add_signal("staarken_ai", 0.55, "Auto-included for cross-engine triage & executive summary")

    # Ultimate fallback when prompt is completely open-ended
    if not decisions:
        add_signal("staarken_ai", 0.60, "No specific artifact or target detected; routed to local AI assistant for planning")

    ordered = sorted(decisions.values(), key=lambda d: (-d.confidence, d.engine_id))

    # Extract cloud scopes lightly
    cloud_scopes = list(arns)
    acct_match = re.findall(r"\b\d{12}\b", text)
    if "aws" in low or arns:
        for acct in acct_match:
            scope = f"aws:{acct}"
            if scope not in cloud_scopes:
                cloud_scopes.append(scope)

    note = f"Routed to {len(ordered)} engine(s) deterministically."
    if offline_mode:
        note += " Offline/air-gapped defaults enforced."
    if not authorized and any(d.engine_id in {"tirweb", "tirdb", "tirwifi", "tirtcp"} for d in ordered):
        note += " Passive/safe checks only until Authorization Confirmed is checked."

    return RoutingPlan(
        prompt=text,
        offline_mode=offline_mode,
        authorized=authorized,
        extracted_urls=urls,
        extracted_domains=[d for d in domains if d not in email_hosts or d in url_hosts],
        extracted_ips=ips,
        extracted_emails=emails,
        extracted_phones=phones,
        extracted_db_targets=db_uris,
        extracted_cloud_scopes=cloud_scopes,
        decisions=ordered,
        planner_note=note,
        ai_assisted=False,
    )
