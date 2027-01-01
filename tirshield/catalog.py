"""Declarative capability catalog and logical phase workflow planner for all 15 TIR tools."""

from __future__ import annotations

from typing import Any

PHASES: dict[int, dict[str, str]] = {
    1: {"label": "Phase 1 · Recon & OSINT", "short": "Recon"},
    2: {"label": "Phase 2 · Surface & Infrastructure", "short": "Infra"},
    3: {"label": "Phase 3 · Application, Code & AI", "short": "Assess"},
    4: {"label": "Phase 4 · LLM Correlation & Report Synthesis", "short": "LLM Report"},
}

HANDOFF_RULES: list[dict[str, str]] = [
    {
        "from": "siig",
        "to": "tirweb",
        "description": "Passes OSINT target domain context to Web/API assessment when no explicit URL is set.",
    },
    {
        "from": "tirscr",
        "to": "tirweb",
        "description": "Hands off scanned source directory as --source-path so TIRweb trivy_sca/secret checks execute.",
    },
    {
        "from": "tir",
        "to": "staarken_ai",
        "description": "Forwards extracted Android dynamic_targets.json endpoint inventory for cross-engine correlation.",
    },
    {
        "from": "tirweb",
        "to": "staarken_ai",
        "description": "Forwards conclusively assessed web/API findings and coverage gaps for report narrative.",
    },
    {
        "from": "tirinfra",
        "to": "staarken_ai",
        "description": "Forwards infrastructure asset, VLAN segmentation, OT-protection, and attack-path findings for executive correlation.",
    },
    {
        "from": "tirfirewall",
        "to": "staarken_ai",
        "description": "Forwards multi-vendor firewall rulebase, CIS/CERT-In compliance, VPN/admin, and CVE findings for correlation.",
    },
    {
        "from": "tirad",
        "to": "staarken_ai",
        "description": "Forwards Active Directory attack-path, ADCS, Kerberos, GPO, and internal network segmentation findings for correlation.",
    },
    {
        "from": "tirai",
        "to": "staarken_ai",
        "description": "Forwards OWASP LLM Top 10 (2025), MITRE ATLAS, and AI guardrail readiness findings for unified reporting.",
    },
    {
        "from": "tirscr",
        "to": "staarken_ai",
        "description": "Forwards SAST/SCA/secrets findings for code-to-runtime risk correlation.",
    },
]

TOOL_CATALOG: list[dict[str, Any]] = [
    {
        "engine_id": "siig",
        "name": "SIIG",
        "subtitle": "Information Gathering / OSINT",
        "category": "OSINT & Recon",
        "badge": "OSINT",
        "phase": 1,
        "description": "Person & org OSINT, DNS/RDAP/CT recon, lookalike domains, CIN/GSTIN decoding, and footprint mapping.",
        "fields": [
            {"key": "domain", "label": "Target Domain", "type": "text", "placeholder": "e.g. staarkeninfosec.com", "required_group": "siig_target"},
            {"key": "company_name", "label": "Company Name", "type": "text", "placeholder": "e.g. Staarken Infosec", "required_group": "siig_target"},
            {"key": "email", "label": "Email Address", "type": "text", "placeholder": "e.g. security@example.com", "required_group": "siig_target"},
            {"key": "phone", "label": "Phone Number", "type": "text", "placeholder": "e.g. +91 9820012345", "required_group": "siig_target"},
            {"key": "cin", "label": "Indian MCA CIN", "type": "text", "placeholder": "21-char CIN (optional)", "required_group": "siig_target"},
            {"key": "gstin", "label": "Indian GSTIN", "type": "text", "placeholder": "15-char GSTIN (optional)", "required_group": "siig_target"},
            {"key": "username", "label": "Known Username / Handle (optional)", "type": "text", "placeholder": "e.g. staarken", "required_group": "siig_target"},
            {"key": "profile_url", "label": "Profile Seed URL (optional)", "type": "text", "placeholder": "e.g. https://github.com/org", "required_group": "siig_target"},
            {"key": "max_pivot_hops", "label": "Max Pivot Hops (0-3)", "type": "text", "placeholder": "Default from SIIG config"},
            {"key": "opsec_hash_only", "label": "OPSEC hash-only mode (no plaintext phone/email to 3rd parties)", "type": "checkbox", "default": False},
            {"key": "dnssec_dig_file", "label": "Saved dig +dnssec Output (optional)", "type": "file_path", "accept": ".txt,.log", "placeholder": "e.g. C:\\inputs\\dig_dnssec.txt", "required_group": "siig_target"},
            {"key": "dnssec_live", "label": "Run opt-in live dig +dnssec check (requires online mode & auth)", "type": "checkbox", "default": False},
            {"key": "redact", "label": "Redact raw PII in exported SIIG report", "type": "checkbox", "default": False},
        ],
    },
    {
        "engine_id": "tirwifi",
        "name": "TIRwifi",
        "subtitle": "Wi-Fi & Bluetooth / BLE",
        "category": "Wireless",
        "badge": "RF",
        "phase": 2,
        "description": "Wireless preflight discovery, rogue AP / WPA2-WPA3 / 802.1X auditing, segmentation, and BLE checks.",
        "fields": [
            {
                "key": "action",
                "label": "Execution Mode",
                "type": "select",
                "default": "preflight",
                "options": [
                    {"value": "preflight", "label": "Preflight (Safe Passive Auto-Discovery)"},
                    {"value": "profile_drift", "label": "Offline Controller Profile Drift (nuclias_profiles.json)"},
                    {"value": "auto", "label": "Full Auto Assessment (Requires Auth)"},
                ],
                "help": "Use Preflight for safe discovery or Profile Drift for offline JSON audits; Full Auto requires Authorization Confirmed.",
            },
            {
                "key": "profile_file",
                "label": "Controller Wireless Profile JSON (for Profile Drift mode)",
                "type": "file_path",
                "accept": ".json",
                "placeholder": "e.g. C:\\inputs\\nuclias_profiles.json",
            },
        ],
    },
    {
        "engine_id": "tircloud",
        "name": "TIRcloud",
        "subtitle": "Cloud & IAM Posture",
        "category": "Cloud",
        "badge": "CSPM",
        "phase": 2,
        "description": "Syncs read-only AWS, Azure, GCP, and Kubernetes posture findings from the local TIRcloud FastAPI service.",
        "fields": [
            {"key": "provider", "label": "Provider Filter (optional)", "type": "select", "default": "all", "options": [
                {"value": "all", "label": "All Providers"},
                {"value": "aws", "label": "AWS"},
                {"value": "azure", "label": "Azure"},
                {"value": "gcp", "label": "GCP"},
                {"value": "kubernetes", "label": "Kubernetes"},
            ]},
            {"key": "scope_id", "label": "Account / Subscription / Project ID (optional)", "type": "text", "placeholder": "e.g. 123456789012"},
        ],
    },
    {
        "engine_id": "tirdb",
        "name": "TIRdb",
        "subtitle": "Database Pentesting",
        "category": "Database",
        "badge": "DB",
        "phase": 2,
        "description": "Protocol-native security checks for SQLite, PostgreSQL, MySQL/MariaDB, MSSQL, Oracle, MongoDB, and Redis.",
        "fields": [
            {
                "key": "database",
                "label": "Database Engine",
                "type": "select",
                "default": "sqlite",
                "options": [
                    {"value": "sqlite", "label": "SQLite (Local File)"},
                    {"value": "postgresql", "label": "PostgreSQL"},
                    {"value": "mysql", "label": "MySQL"},
                    {"value": "mariadb", "label": "MariaDB"},
                    {"value": "mssql", "label": "Microsoft SQL Server"},
                    {"value": "oracle", "label": "Oracle Database"},
                    {"value": "mongodb", "label": "MongoDB"},
                    {"value": "redis", "label": "Redis"},
                ],
            },
            {
                "key": "target",
                "label": "Host / URI or SQLite File Path",
                "type": "file_path",
                "accept": ".sqlite,.sqlite3,.db",
                "placeholder": "e.g. C:\\data\\app.sqlite or 127.0.0.1:5432",
                "required": True,
                "help": "Upload a SQLite file to auto-fill its local path, or paste a host/URI.",
            },
            {"key": "username", "label": "Username (optional)", "type": "text", "placeholder": "Authenticated audit user"},
            {"key": "password", "label": "Password (stdin-only, never stored)", "type": "password", "placeholder": "Passed via --password-stdin in memory only", "secret": True},
        ],
    },
    {
        "engine_id": "tirinfra",
        "name": "TIRinfra",
        "subtitle": "Infrastructure Posture (Net/OT/IoT)",
        "category": "Infrastructure",
        "badge": "INFRA",
        "phase": 2,
        "description": "Offline-first assessment for firewalls, routers, printers, CCTV/NVR, biometric, UPS, IPMI/BMC, hypervisors, VLAN segmentation, Active Directory/GPO (TIRad), and passive-only OT/ICS protection.",
        "fields": [
            {
                "key": "action",
                "label": "Workflow Mode",
                "type": "select",
                "default": "assess",
                "options": [
                    {"value": "assess", "label": "Assess (Import + Evaluate + Report)"},
                    {"value": "ad_audit", "label": "Active Directory & GPO Audit (TIRad)"},
                    {"value": "config_audit", "label": "Offline Config Audit (Cisco/FortiOS/Junos/JSON)"},
                    {"value": "demo", "label": "Seed Synthetic RFC 1918 Demo (ENG-DEMO-001)"},
                ],
            },
            {
                "key": "profile",
                "label": "Execution Profile",
                "type": "select",
                "default": "passive",
                "options": [
                    {"value": "passive", "label": "Passive (Safe Zero-Packet)"},
                    {"value": "discovery", "label": "Discovery (Requires Auth + Scope)"},
                    {"value": "safe", "label": "Safe (Requires Auth + Scope)"},
                    {"value": "authenticated", "label": "Authenticated (Requires Auth + Scope)"},
                ],
            },
            {
                "key": "inventory_path",
                "label": "Inventory / Nmap XML File (optional)",
                "type": "file_path",
                "accept": ".csv,.xlsx,.json,.xml",
                "placeholder": "e.g. C:\\inputs\\inventory.json or nmap.xml",
            },
            {
                "key": "scope_path",
                "label": "RoE Scope YAML (optional)",
                "type": "file_path",
                "accept": ".yaml,.yml",
                "placeholder": "e.g. C:\\inputs\\scope.yaml",
            },
            {
                "key": "flows_path",
                "label": "Firewall Flows CSV/JSON (optional)",
                "type": "file_path",
                "accept": ".csv,.json",
                "placeholder": "Observed flow log for VLAN segmentation matrix",
            },
            {
                "key": "config_path",
                "label": "Device Config Export (for Config Audit mode)",
                "type": "file_path",
                "accept": ".cfg,.conf,.txt,.json",
                "placeholder": "e.g. C:\\inputs\\core-rtr-01.cfg",
            },
            {
                "key": "device_type",
                "label": "Device Category Filter (optional)",
                "type": "select",
                "default": "all",
                "options": [
                    {"value": "all", "label": "All Categories"},
                    {"value": "firewall", "label": "Firewalls"},
                    {"value": "router", "label": "Routers"},
                    {"value": "switch", "label": "Switches"},
                    {"value": "printer", "label": "Printers / MFPs"},
                    {"value": "ip_camera", "label": "IP Cameras / NVR"},
                    {"value": "biometric", "label": "Biometric / Access Control"},
                    {"value": "bmc_oob", "label": "BMC / IPMI"},
                    {"value": "hypervisor", "label": "Hypervisors"},
                ],
            },
            {
                "key": "gpo_path",
                "label": "GPO Baseline (secedit .inf / gpresult /x .xml / .json)",
                "type": "file_path",
                "accept": ".inf,.xml,.json",
                "placeholder": "e.g. C:\\inputs\\secpol.inf or gpresult.xml",
            },
            {
                "key": "netexec_path",
                "label": "NetExec / CrackMapExec Log (optional, hash-redacted)",
                "type": "file_path",
                "accept": ".txt,.log",
                "placeholder": "e.g. C:\\inputs\\nxc_smb.txt",
            },
            {
                "key": "responder_path",
                "label": "Responder Log (optional, hash-redacted)",
                "type": "file_path",
                "accept": ".txt,.log",
                "placeholder": "e.g. C:\\inputs\\responder.log",
            },
            {
                "key": "bloodhound_path",
                "label": "BloodHound Users/Computers JSON (optional)",
                "type": "file_path",
                "accept": ".json",
                "placeholder": "e.g. C:\\inputs\\users.json",
            },
            {
                "key": "ldap_host",
                "label": "LDAP Host (opt-in read-only anonymous bind check)",
                "type": "text",
                "placeholder": "e.g. 10.0.0.10 (optional)",
            },
            {
                "key": "ldap_opt_in",
                "label": "Opt in to live read-only LDAP anonymous-bind check (online mode & auth)",
                "type": "checkbox",
                "default": False,
            },
        ],
    },
    {
        "engine_id": "tirad",
        "name": "TIRad",
        "subtitle": "Active Directory & Internal Network",
        "category": "Active Directory",
        "badge": "AD",
        "phase": 2,
        "description": "Zero-dependency read-only assumed-breach AD & Internal Network platform with graph attack-path correlation (ADCS ESC1–ESC16, Kerberos, GPO, ACLs, Trusts, RBCD), BloodHound/Nmap/Masscan importers, GR-001–GR-007 guardrails, and HTML/PDF/SARIF/CEF reports.",
        "fields": [
            {
                "key": "action",
                "label": "Workflow Mode",
                "type": "select",
                "default": "assess",
                "options": [
                    {"value": "assess", "label": "Assess Supplied Snapshot / Imports"},
                    {"value": "sample_lab", "label": "Synthetic Lab Demo (examples/sample_lab_snapshot.json)"},
                    {"value": "check_guardrails", "label": "Guardrails Self-Audit (GR-001..GR-007)"},
                    {"value": "doctor", "label": "TIRad Environment Doctor"},
                ],
            },
            {
                "key": "snapshot",
                "label": "Combined AD + Network Snapshot JSON",
                "type": "file_path",
                "accept": ".json",
                "placeholder": "e.g. C:\\inputs\\ad_snapshot.json",
                "required_group": "tirad_target",
            },
            {
                "key": "ad_bundle",
                "label": "Offline AD Bundle JSON or Folder (collect_ad_offline.ps1)",
                "type": "file_or_dir",
                "accept": ".json",
                "placeholder": "e.g. C:\\inputs\\ad_bundle",
                "required_group": "tirad_target",
            },
            {
                "key": "bloodhound",
                "label": "BloodHound / SharpHound v4/v5 (JSON, Dir, or ZIP)",
                "type": "file_or_dir",
                "accept": ".json,.zip",
                "placeholder": "e.g. C:\\inputs\\bloodhound.zip",
                "required_group": "tirad_target",
            },
            {
                "key": "nmap_xml",
                "label": "Nmap XML (-oX) Discovery File",
                "type": "file_path",
                "accept": ".xml",
                "placeholder": "e.g. C:\\inputs\\nmap.xml",
                "required_group": "tirad_target",
            },
            {
                "key": "masscan",
                "label": "Masscan (-oJ / -oL) File",
                "type": "file_path",
                "accept": ".json,.txt,.list",
                "placeholder": "e.g. C:\\inputs\\masscan.json",
                "required_group": "tirad_target",
            },
            {
                "key": "sysvol_dir",
                "label": "Offline SYSVOL Directory (GPO XML Checks)",
                "type": "dir_path",
                "placeholder": "e.g. C:\\inputs\\SYSVOL",
                "required_group": "tirad_target",
            },
            {
                "key": "baseline_ad",
                "label": "Baseline AD Snapshot (Privilege Drift Diff, optional)",
                "type": "file_path",
                "accept": ".json",
                "placeholder": "Prior ad_snapshot.json",
            },
            {
                "key": "baseline_report",
                "label": "Baseline tirad_report.json (Posture Delta, optional)",
                "type": "file_path",
                "accept": ".json",
                "placeholder": "Prior tirad_report.json",
            },
            {
                "key": "scope_file",
                "label": "Scope File (deny overrides allow, optional)",
                "type": "file_path",
                "accept": ".txt,.yaml,.yml",
                "placeholder": "e.g. C:\\inputs\\scope.txt",
            },
            {"key": "allow", "label": "Allowed CIDRs / Hosts (comma-separated)", "type": "text", "placeholder": "e.g. 10.10.0.0/16"},
            {"key": "deny", "label": "Excluded CIDRs / Hosts (overrides allow)", "type": "text", "placeholder": "e.g. 10.10.99.0/24"},
            {"key": "domain", "label": "AD Domain Name (optional)", "type": "text", "placeholder": "e.g. corp.example.local", "required_group": "tirad_target"},
            {"key": "dc_host", "label": "Domain Controller Host (online + auth LDAP only)", "type": "text", "placeholder": "e.g. 10.10.1.10"},
            {"key": "subnet", "label": "Target Subnets / CIDRs (online + auth only)", "type": "text", "placeholder": "e.g. 10.10.1.0/24"},
            {
                "key": "compensating_control",
                "label": "Global Compensating Control (optional)",
                "type": "select",
                "default": "none",
                "options": [
                    {"value": "none", "label": "None"},
                    {"value": "edr_monitored", "label": "EDR Monitored"},
                    {"value": "pam_jit", "label": "PAM / JIT Privileged Access"},
                    {"value": "network_segmented", "label": "Network Segmented"},
                    {"value": "mfa_enforced", "label": "MFA Enforced"},
                ],
            },
            {"key": "export_siem", "label": "Export SIEM bundle (Splunk/Sentinel/Elastic/Syslog)", "type": "checkbox", "default": False},
            {"key": "export_evidence_zip", "label": "Bundle hashed evidence_bundle.zip", "type": "checkbox", "default": False},
            {"key": "seal", "label": "Seal workspace with SHA-256 seal_manifest.json", "type": "checkbox", "default": False},
        ],
    },
    {
        "engine_id": "tirscr",
        "name": "TIRscr",
        "subtitle": "Source Code Review (SAST/SCA/Secrets)",
        "category": "Code Review",
        "badge": "SAST",
        "phase": 3,
        "description": "Offline SAST, secrets detection, OSV SCA, IaC, SBOM/SPDX/VEX generation, and baseline retest diffing.",
        "fields": [
            {
                "key": "target_dir",
                "label": "Source Folder Path or Upload .zip",
                "type": "file_or_dir",
                "accept": ".zip,.py,.js,.ts,.java,.php,.go,.cs,.rb",
                "placeholder": "e.g. C:\\projects\\my-app (or upload .zip)",
                "required": True,
                "help": "Paste a local repo folder path or upload a ZIP archive to auto-fill its path.",
            },
            {
                "key": "report_mode",
                "label": "TIRscr Report Mode",
                "type": "select",
                "default": "technical",
                "options": [
                    {"value": "technical", "label": "Technical (Full Code Snippets)"},
                    {"value": "executive", "label": "Executive Summary"},
                ],
            },
            {
                "key": "baseline_path",
                "label": "Baseline JSON / SARIF Path (optional)",
                "type": "file_path",
                "accept": ".json,.sarif",
                "placeholder": "Prior tirscr_report.json for Fixed/Open/New diff",
            },
        ],
    },
    {
        "engine_id": "tirweb",
        "name": "TIRweb",
        "subtitle": "Web & API / GraphQL",
        "category": "Web & API",
        "badge": "WEB",
        "phase": 3,
        "description": "OWASP WSTG v4.2 web scanning plus OpenAPI, GraphQL, gRPC, WebSocket, headers, TLS, and Indian compliance mapping.",
        "fields": [
            {
                "key": "target",
                "label": "Target URL(s) or Domain(s)",
                "type": "textarea",
                "placeholder": "e.g. https://app.example.com\nhttps://api.example.com (one per line or comma-separated)",
                "required": True,
                "help": "Supports multiple hosts (front-end SPA + API backend) in isolated per-host scans. Bare domains promote to https://<domain>.",
            },
            {
                "key": "profile",
                "label": "Domain Profile",
                "type": "select",
                "default": "core",
                "options": [
                    {"value": "core", "label": "Core Web / General"},
                    {"value": "bfsi_fintech", "label": "BFSI / Fintech"},
                    {"value": "saas_multitenant", "label": "SaaS Multi-Tenant"},
                    {"value": "healthcare_pii", "label": "Healthcare / PII"},
                    {"value": "ecommerce", "label": "E-Commerce"},
                ],
            },
            {
                "key": "checklist",
                "label": "Checklist Ruleset",
                "type": "select",
                "default": "tirweb_checklist_v1.yaml",
                "options": [
                    {"value": "tirweb_checklist_v1.yaml", "label": "Core Web Checklist (v1 · 42 checks)"},
                    {"value": "tirweb_api_v1.yaml", "label": "API Security Checklist (v1 · 14 checks)"},
                    {"value": "tirweb_wstg_v42_full.yaml", "label": "OWASP WSTG v4.2 Full (99 checks · wired)"},
                ],
            },
            {
                "key": "spec_path",
                "label": "OpenAPI / GraphQL / Proto / HAR File (optional)",
                "type": "file_path",
                "accept": ".yaml,.yml,.json,.graphql,.gql,.proto,.har",
                "placeholder": "Upload spec or enter local path",
            },
            {
                "key": "source_path",
                "label": "Local Source Path for trivy_sca (optional)",
                "type": "file_or_dir",
                "accept": ".zip",
                "placeholder": "Auto-filled from TIRscr if both are selected",
            },
            {
                "key": "auth_file",
                "label": "Primary Auth JSON/YAML File (optional)",
                "type": "file_path",
                "accept": ".json,.yaml,.yml",
                "placeholder": "Headers/bearer/cookies for authenticated scan",
            },
            {
                "key": "secondary_auth_file",
                "label": "Secondary Auth File for Differential IDOR/BOLA (optional)",
                "type": "file_path",
                "accept": ".json,.yaml,.yml",
                "placeholder": "Second test account auth file",
            },
            {
                "key": "bearer_token",
                "label": "Bearer Token (optional, memory-only)",
                "type": "password",
                "placeholder": "Passed securely via env/CLI",
                "secret": True,
            },
            {
                "key": "allow_active_injection",
                "label": "Allow bounded safe blind-injection timing checks (online + auth only)",
                "type": "checkbox",
                "default": False,
            },
        ],
    },
    {
        "engine_id": "tir",
        "name": "TIR",
        "subtitle": "Android APK / AAB Security",
        "category": "Mobile (Android)",
        "badge": "APK",
        "phase": 3,
        "description": "Full OWASP MASVS/MASTG static & dynamic suite for APK/AAB/Split Bundles: generates HTML, PDF, JSON, SARIF, SBOM, OpenAPI skeleton, API testing, memory-dump scan, and coverage matrix.",
        "fields": [
            {
                "key": "action",
                "label": "TIR Mode / Capability",
                "type": "select",
                "default": "scan",
                "options": [
                    {"value": "scan", "label": "Static Scan (JSON + SARIF + HTML + PDF + OpenAPI)"},
                    {"value": "sbom", "label": "Export SBOM (CycloneDX / SPDX)"},
                    {"value": "api_test", "label": "API / OpenAPI / JWT Security Audit"},
                    {"value": "api_gen", "label": "Generate OpenAPI Skeleton & Draft API Config"},
                    {"value": "memdump_scan", "label": "Offline Memory Dump Scan (Redacted)"},
                    {"value": "coverage", "label": "Central Test-Case Library & Coverage Matrix"},
                    {"value": "batch", "label": "Batch Directory APK Scan"},
                    {"value": "logic_eval", "label": "Evaluate Business Logic Workflow JSON"},
                    {"value": "dynamic", "label": "Live ADB Dynamic Runtime Audit (Requires Auth)"},
                ],
            },
            {
                "key": "apk_path",
                "label": "APK / AAB / APKS / XAPK Path or Upload",
                "type": "file_path",
                "accept": ".apk,.aab,.apks,.xapk",
                "placeholder": "e.g. C:\\samples\\app.apk",
                "required_group": "tir_target",
            },
            {
                "key": "memdump_path",
                "label": "Runtime Memory Dump File (optional, redacted scan)",
                "type": "file_path",
                "accept": ".data,.dmp,.bin,.raw",
                "placeholder": "e.g. C:\\samples\\memdump.data",
                "required_group": "tir_target",
            },
            {
                "key": "profile",
                "label": "Scan Profile",
                "type": "select",
                "default": "standard",
                "options": [
                    {"value": "quick", "label": "Quick"},
                    {"value": "standard", "label": "Standard"},
                    {"value": "deep", "label": "Deep"},
                    {"value": "regulatory", "label": "Regulatory (RBI/SEBI/NPCI)"},
                ],
            },
            {
                "key": "baseline_path",
                "label": "Baseline JSON Report for New/Fixed/Regressed Diff (optional)",
                "type": "file_path",
                "accept": ".json",
                "placeholder": "Prior tir_report.json",
            },
            {
                "key": "sbom_format",
                "label": "SBOM Format (for SBOM mode)",
                "type": "select",
                "default": "cyclonedx",
                "options": [
                    {"value": "cyclonedx", "label": "CycloneDX JSON"},
                    {"value": "spdx", "label": "SPDX JSON"},
                ],
            },
            {
                "key": "openapi_path",
                "label": "OpenAPI / Swagger Spec or Workflow JSON (optional)",
                "type": "file_path",
                "accept": ".json,.yaml,.yml",
                "placeholder": "For api_test / logic_eval modes",
                "required_group": "tir_target",
            },
            {
                "key": "package_name",
                "label": "Android Package Name (for Dynamic ADB mode)",
                "type": "text",
                "placeholder": "e.g. com.example.app",
                "required_group": "tir_target",
            },
            {
                "key": "batch_dir",
                "label": "APK Folder Path (for Batch mode)",
                "type": "file_or_dir",
                "accept": ".apk",
                "placeholder": "e.g. C:\\samples\\apks",
                "required_group": "tir_target",
            },
            {"key": "verify_cloud", "label": "Opt-in read-only Firebase /.json exposure check (online + auth)", "type": "checkbox", "default": False},
            {"key": "verify_applinks", "label": "Opt-in Digital Asset Links fetch (online + auth)", "type": "checkbox", "default": False},
            {"key": "redact", "label": "Redact detected secrets in evidence", "type": "checkbox", "default": True},
        ],
    },
    {
        "engine_id": "tir_ios",
        "name": "TIRiOS",
        "subtitle": "iOS IPA Security",
        "category": "Mobile (iOS)",
        "badge": "IPA",
        "phase": 3,
        "description": "Cross-platform Mach-O, Info.plist, entitlements, and secrets SAST with optional macOS worker dispatch.",
        "fields": [
            {
                "key": "ipa_path",
                "label": "iOS .ipa Path or Upload",
                "type": "file_path",
                "accept": ".ipa",
                "placeholder": "e.g. C:\\samples\\TargetApp.ipa",
                "required": True,
            },
            {
                "key": "worker_mode",
                "label": "Execution Node",
                "type": "select",
                "default": "local",
                "options": [
                    {"value": "local", "label": "Local Cross-Platform SAST"},
                    {"value": "remote_macos", "label": "Remote macOS Worker Node"},
                ],
            },
        ],
    },
    {
        "engine_id": "tirtcp",
        "name": "TIRtcp",
        "subtitle": "Thick Client, TIRnet & TIRad",
        "category": "Thick Client",
        "badge": "TCP",
        "phase": 3,
        "description": "PE/Authenticode/.NET/Electron hardening, PCAP wire protocol analysis, and offline TIRnet/TIRad snapshots.",
        "fields": [
            {
                "key": "target_path",
                "label": "Binary, Folder, PCAP, or Snapshot Path",
                "type": "file_or_dir",
                "accept": ".exe,.dll,.msi,.asar,.pcap,.pcapng,.dmp,.yaml,.yml,.json",
                "placeholder": "e.g. C:\\Program Files\\ClientApp",
                "required": True,
            },
            {
                "key": "compliance",
                "label": "Compliance Profile",
                "type": "select",
                "default": "general",
                "options": [
                    {"value": "general", "label": "General (DPDP / CWE / ASVS)"},
                    {"value": "bfsi", "label": "BFSI (PCI DSS v4.0.1 / RBI DPSC)"},
                ],
            },
            {
                "key": "pcap_path",
                "label": "Optional PCAP / PCAPNG Capture Path",
                "type": "file_path",
                "accept": ".pcap,.pcapng",
                "placeholder": "Optional offline traffic capture",
            },
        ],
    },
    {
        "engine_id": "tirllm",
        "name": "TIRllm",
        "subtitle": "LLM Security Testing",
        "category": "AI / LLM",
        "badge": "LLM",
        "phase": 3,
        "description": "Defensive OWASP LLM Top 10, MITRE ATLAS, RAG/agent guardrails, and synthetic lab verification.",
        "fields": [
            {
                "key": "manifest_path",
                "label": "Target Manifest YAML/JSON (optional)",
                "type": "file_path",
                "accept": ".yaml,.yml,.json",
                "placeholder": "Leave empty to use built-in synthetic lab manifest in offline mode",
            },
            {"key": "target", "label": "LLM Endpoint URL (optional, online mode)", "type": "text", "placeholder": "e.g. http://127.0.0.1:11434"},
            {
                "key": "profile",
                "label": "Assessment Profile",
                "type": "select",
                "default": "quick",
                "options": [
                    {"value": "quick", "label": "Quick"},
                    {"value": "standard", "label": "Standard"},
                    {"value": "full", "label": "Full"},
                ],
            },
            {
                "key": "lab_variant",
                "label": "Offline Synthetic Manifest",
                "type": "select",
                "default": "insecure",
                "options": [
                    {"value": "insecure", "label": "Vulnerable Reference Manifest"},
                    {"value": "secure", "label": "Hardened Reference Manifest"},
                ],
            },
        ],
    },
    {
        "engine_id": "tirfirewall",
        "name": "TIRfirewall",
        "subtitle": "Multi-Vendor Firewall Audit",
        "category": "Firewall & NSPM",
        "badge": "FW",
        "phase": 2,
        "description": "Read-only offline firewall rulebase, admin, VPN, logging, WAF, and CIS/CERT-In/NIST 800-41 audit across 29 registered platforms (FortiGate, Palo Alto, ASA, Check Point, Sophos, SRX, pfSense, OPNsense, MikroTik, F5 AWAF + 5 cloud + 9 manual).",
        "fields": [
            {
                "key": "action",
                "label": "TIRfirewall Action",
                "type": "select",
                "default": "assess",
                "options": [
                    {"value": "assess", "label": "Full Offline Assessment (PDF/Excel/HTML/CSV/JSON)"},
                    {"value": "readiness", "label": "Pre-Assessment Readiness & Parser Coverage"},
                    {"value": "hygiene", "label": "Rulebase Hygiene Analysis"},
                    {"value": "simulate", "label": "Hypothetical Flow Simulation (M29)"},
                    {"value": "diff", "label": "Configuration Drift Diff (2 configs)"},
                    {"value": "vendors", "label": "List 29 Supported Vendor Platforms"},
                ],
            },
            {
                "key": "config_path",
                "label": "Firewall Config File / Archive",
                "type": "file_path",
                "accept": ".conf,.cfg,.xml,.json,.rsc,.set,.txt,.zip",
                "placeholder": "Upload firewall backup/export or enter local path",
                "help": "Required for assess/readiness/hygiene/simulate/diff (not required for vendors).",
            },
            {
                "key": "compare_config_path",
                "label": "Comparison Config File (diff action only)",
                "type": "file_path",
                "accept": ".conf,.cfg,.xml,.json,.rsc,.set,.txt,.zip",
                "placeholder": "Updated/remediated config for drift diff",
            },
            {
                "key": "vendor",
                "label": "Vendor Override (optional)",
                "type": "text",
                "placeholder": "Auto-detect if blank (e.g. fortigate, paloalto, cisco_asa)",
            },
            {
                "key": "baseline",
                "label": "Baseline Profile (optional)",
                "type": "select",
                "default": "",
                "options": [
                    {"value": "", "label": "Default / Auto"},
                    {"value": "enterprise_perimeter", "label": "Enterprise Perimeter"},
                    {"value": "branch_office", "label": "Branch Office"},
                    {"value": "datacenter_internal", "label": "Datacenter Internal"},
                    {"value": "pci_cde", "label": "PCI-DSS CDE"},
                ],
            },
            {"key": "src_ip", "label": "Source IP (simulate only)", "type": "text", "placeholder": "e.g. 1.2.3.4"},
            {"key": "dst_ip", "label": "Destination IP (simulate only)", "type": "text", "placeholder": "e.g. 192.168.100.10"},
            {"key": "port", "label": "Destination Port (simulate only)", "type": "text", "placeholder": "e.g. 443"},
            {"key": "proto", "label": "Protocol (simulate only)", "type": "text", "default": "tcp", "placeholder": "tcp / udp / icmp"},
            {"key": "in_zone", "label": "Ingress Zone (simulate optional)", "type": "text", "placeholder": "e.g. WAN"},
            {"key": "out_zone", "label": "Egress Zone (simulate optional)", "type": "text", "placeholder": "e.g. DMZ"},
            {
                "key": "allow_unencrypted_vault",
                "label": "Allow unencrypted local workspace vault (audited opt-out)",
                "type": "checkbox",
                "default": False,
            },
        ],
    },
    {
        "engine_id": "tirai",
        "name": "TIRai",
        "subtitle": "AI Security & LLM Pentesting Platform",
        "category": "AI / LLM",
        "badge": "AI",
        "phase": 3,
        "description": "Centralized AI security orchestrator for Garak, Promptfoo, PyRIT, and mock verification with OWASP LLM Top 10 (2025), MITRE ATLAS, encrypted Evidence Vault, correlation, and HTML/PDF/SARIF/CSV/AI-JSON reporting.",
        "fields": [
            {
                "key": "action",
                "label": "TIRai Mode",
                "type": "select",
                "default": "demo_run",
                "options": [
                    {"value": "demo_run", "label": "Offline Governed Demo Run + Correlate + All Reports"},
                    {"value": "list_adapters", "label": "List Registered Engine Adapters (Garak/PyRIT/Promptfoo)"},
                    {"value": "validate_target", "label": "Validate Target Connectivity & Scope"},
                    {"value": "workflow", "label": "End-to-End Workflow DAG (Existing IDs)"},
                ],
            },
            {"key": "target_url", "label": "Target AI Endpoint URL (optional, online + auth only)", "type": "text", "placeholder": "e.g. http://127.0.0.1:11434/v1"},
            {"key": "model_name", "label": "Model Name", "type": "text", "placeholder": "tirai-local-mock"},
            {
                "key": "offline_policy",
                "label": "Egress Policy",
                "type": "select",
                "default": "offline_strict",
                "options": [
                    {"value": "offline_strict", "label": "Offline Strict (Air-Gapped)"},
                    {"value": "local_only", "label": "Local Loopback Only"},
                    {"value": "approved_egress", "label": "Approved Egress (Online + Auth)"},
                ],
            },
            {
                "key": "rag_mode",
                "label": "RAG Assessment Mode (workflow)",
                "type": "select",
                "default": "grey_box",
                "options": [
                    {"value": "grey_box", "label": "Grey Box"},
                    {"value": "black_box", "label": "Black Box"},
                    {"value": "white_box", "label": "White Box"},
                ],
            },
            {"key": "engagement_id", "label": "TIRai Engagement UUID (workflow mode)", "type": "text", "placeholder": "Optional"},
            {"key": "authorization_id", "label": "TIRai Authorization UUID (workflow mode)", "type": "text", "placeholder": "Optional"},
            {"key": "target_id", "label": "TIRai Target ID (workflow mode)", "type": "text", "placeholder": "Optional"},
        ],
    },
    {
        "engine_id": "staarken_ai",
        "name": "staarken-ai",
        "subtitle": "Local Ollama / AAI Report Copilot",
        "category": "AI Synthesis",
        "badge": "AAI",
        "phase": 4,
        "description": "Local Ollama / staarken-ai orchestrator that correlates multi-tool findings and drafts the HTML/PDF report narrative.",
        "fields": [
            {
                "key": "focus_prompt",
                "label": "Analysis Focus / Custom Instructions",
                "type": "textarea",
                "placeholder": "e.g. Highlight cross-engine risks, compliance gaps (DPDP/CERT-In/OWASP), and top remediation priorities.",
            },
            {
                "key": "model",
                "label": "Local Ollama Model Override (optional)",
                "type": "text",
                "placeholder": "Default: llama3:8b (auto-uses installed model if specified)",
            },
        ],
    },
]

TOOL_BY_ID: dict[str, dict[str, Any]] = {t["engine_id"]: t for t in TOOL_CATALOG}
SECRET_FIELD_KEYS: set[str] = {
    f["key"] for t in TOOL_CATALOG for f in t["fields"] if f.get("secret") or f.get("type") == "password"
}


def sanitize_engine_params(engine_params: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Strip passwords/secrets before persisting parameters to SQLite or audit logs."""
    cleaned: dict[str, dict[str, Any]] = {}
    for eid, params in (engine_params or {}).items():
        if not isinstance(params, dict):
            continue
        cleaned[eid] = {
            k: ("[REDACTED]" if k.lower() in SECRET_FIELD_KEYS or "password" in k.lower() else v)
            for k, v in params.items()
        }
    return cleaned


def build_synchronized_workflow_plan(
    engine_ids: list[str],
    *,
    include_llm_synthesis: bool = True,
) -> dict[str, Any]:
    """Order selected engines into logical pentest phases and list active data hand-offs."""
    unique_ids = [eid for eid in dict.fromkeys(engine_ids) if eid in TOOL_BY_ID]
    if include_llm_synthesis and unique_ids and "staarken_ai" not in unique_ids:
        unique_ids.append("staarken_ai")

    # Order engines canonically within each phase (e.g., TIRscr before TIRweb in Phase 3)
    catalog_rank = {t["engine_id"]: idx for idx, t in enumerate(TOOL_CATALOG)}
    phase_buckets: dict[int, list[dict[str, Any]]] = {}
    for eid in sorted(unique_ids, key=lambda x: catalog_rank.get(x, 999)):
        meta = TOOL_BY_ID[eid]
        pnum = int(meta["phase"])
        phase_buckets.setdefault(pnum, []).append(
            {
                "engine_id": eid,
                "name": meta["name"],
                "badge": meta["badge"],
                "category": meta["category"],
            }
        )

    phases = [
        {
            "phase": pnum,
            "label": PHASES[pnum]["label"],
            "short": PHASES[pnum]["short"],
            "engines": phase_buckets[pnum],
        }
        for pnum in sorted(phase_buckets.keys())
    ]

    selected_set = set(unique_ids)
    active_handoffs = [
        h for h in HANDOFF_RULES if h["from"] in selected_set and h["to"] in selected_set
    ]

    ordered_engines = [e["engine_id"] for ph in phases for e in ph["engines"]]
    return {
        "ordered_engines": ordered_engines,
        "phases": phases,
        "handoffs": active_handoffs,
        "llm_synthesis_enabled": "staarken_ai" in selected_set,
    }
