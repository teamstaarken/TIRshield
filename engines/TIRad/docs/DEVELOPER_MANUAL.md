# TIRad v1.0.0 — Developer Manual

## 1. Design Philosophy
- **Standalone & Zero Mandatory Dependencies:** Runs on pure Python 3.10+ stdlib (`tirad/`). Optional PDF export uses WeasyPrint only when `--format pdf` is explicitly requested and installed.
- **Safety-First (`GR-001`–`GR-007`):** Enforced at runtime (`assert_capability_allowed`), via static Python AST checks (incl. `__import__`, `importlib.import_module`, literal `getattr`), and via PowerShell `.ps1` checks before every run.
- **Fail-Closed Scope Enforcement (`E32`):** Every active probe calls `guard_network_target(host, scope, require_scope=True)`. Explicit deny rules always override allow rules; IPv4-mapped/6to4/Teredo IPv6 addresses are normalized; special-use IPs are guarded; DNS resolutions are pinned to detect rebinding; TCP & UDP sockets select `AF_INET`/`AF_INET6` dynamically and connect strictly to validated IP literals.

## 2. Package Layout
```text
tirad/
├── __init__.py, __main__.py, cli.py, engine.py
├── core/
│   ├── schema.py          # 13-field Finding + CWE/CVSS/effort/owner/likelihood/refs
│   ├── catalog.py         # Authoritative catalog, owners, references, validation steps
│   ├── scope.py           # ScopeEngine (deny > allow, IPv6, DNS pinning) + audit log
│   ├── scope_assurance.py # E32: embedded IPv6, special-use checks, assurance report
│   ├── guardrails.py      # GR-001..GR-007 runtime + AST + dynamic import + .ps1 scan
│   ├── vault.py           # Portable DPAPI vault, backend info, clear(), secret redaction
│   ├── database.py        # SQLite WAL v2 + verify_and_recover_db() + backup_db()
│   ├── recovery.py        # E35: atomic writes, verified WAL checkpoint, backup, recovery
│   ├── evidence.py        # SHA-256 content-addressed repo + ZIP export
│   ├── provenance.py      # E31: source independence + hash-chained provenance_ledger.json
│   ├── freshness.py       # Category-specific evidence TTL & config mismatch downgrades
│   ├── validation.py      # observed / inferred / validated (honors freshness + E31)
│   ├── consistency.py     # E33: final mathematical & semantic report validator
│   ├── risk.py            # 7-factor risk (incl. TIRNET-SEG-POL-001 flat_east_west)
│   ├── compliance.py      # ISO 27001:2022, CERT-In 2022, DPDP Act 2023 mappings
│   ├── benchmarks.py      # CIS, MS SCT, MS AD & org policies (never auto-pass)
│   ├── coverage.py        # Separate Assessment Coverage Score & blind spots
│   ├── baseline.py        # Historical delta & Posture Improvement Report
│   ├── plugins.py         # M21–M30 registry, timeout & guardrail enforcement
│   ├── doctor.py          # Self-test diagnostics (human + JSON)
│   └── telemetry.py       # Stage timings, checkpoints, cancellation, bounded graph
├── importers/
│   ├── parsers.py         # E34: XXE/PI, size caps, Zip-Slip, zip-bomb, symlink, port/IP
│   ├── nmap.py            # Nmap XML (-oX) importer via E34
│   ├── masscan.py         # Masscan JSON/NDJSON/list importer via E34
│   └── bloodhound.py      # SharpHound v4/v5 JSON/dir/ZIP importer via E34
├── modules/
│   ├── ad/                # runner, ldap, kerberos, acl, posture, adcs, gpo, laps,
│   │                      # trusts, drift, lifecycle, hybrid, auth_baseline, collector
│   └── network/           # runner, discovery, smb, tls, ntlm, services, protocols,
│                          # dns, snmp, ipv6, segmentation, assets, endpoints
├── graph/
│   ├── attack_paths.py    # TIRAD-M19 BFS, diamond pruning, limits, XSS-safe SVGs
│   ├── feasibility.py     # 5-state path feasibility & enhanced blast radius
│   ├── correlation.py     # Cross-module identity exposure correlation
│   └── simulator.py       # Pure in-memory what-if remediation simulator
├── integrations/
│   └── siem.py            # Splunk HEC, Sentinel, Elastic ECS, Syslog RFC 5424, webhook
└── reporting/
    ├── exporter.py        # 14-section HTML/PDF CSS, formula lines, CSV/SARIF/CEF, atomic seal
    ├── narrative.py       # Path narratives, 4-horizon roadmap, manual checklist
    └── pdf.py             # Optional WeasyPrint adapter (graceful fallback)
```

## 3. Hardened Pipeline Ordering (`tirad/engine.py`)
1. Guardrail AST + `.ps1` self-audit (`GR-001`–`GR-007`, fail closed)
2. Centralized `ScopeEngine` creation (file + `--allow` + `--deny`)
3. Optional E34-hardened imports (`nmap.py`, `masscan.py`, `bloodhound.py`)
4. Read-only AD & Internal Network modules + cross-module identity correlation
5. Pre-validation secret redaction + catalog enrichment + compliance + **pre-graph DoD gate**
6. Freshness TTL (`core/freshness.py`) → E31 provenance ledger (`provenance_ledger.json`) → Validation (`core/validation.py`, respecting freshness downgrades & source independence)
7. `TIRAD-M19` correlation (with diamond pruning & `limits`) → validation state & weight propagation → feasibility → blast radius → `AP-xxxx` back-linking → remediation simulator
8. Business-aware 7-factor risk scoring (`0.0–10.0`, flat east-west from `TIRNET-SEG-001` or `TIRNET-SEG-POL-001`)
9. Coverage, benchmarks, narratives, 4-horizon roadmap, manual checklist, **final DoD gate**
10. Content-addressed SHA-256 `EvidenceRepository` ingest + zero-secret-leak check
11. Atomic writes for M21–M30 JSONs, `provenance_ledger.json`, `scope_assurance_report.json` (E32)
12. **E33 Consistency Validation gate (`consistency_report.json`)** — fails closed on errors
13. Multi-format exports (`HTML`, `JSON`, `CSV`, `SARIF`, `CEF`, optional `PDF`) + optional SIEM bundle & baseline delta
14. SQLite WAL v2 persistence (`tirad.db`) + optional atomic HMAC seal (verified WAL checkpoint)

## 4. Migration Note (v1.0.0 E31 Strict Source Independence)
Previous pre-release builds allowed `TIRNET-NTLM-002` (derived from SMB/LDAP/ADCS) to count as a second corroborating source for its own parent findings. Under E31, derived correlation families are excluded from independent corroboration counts. Downstream dashboards expecting `validated` from single-source offline snapshots should check `observed` vs `validated` and supply genuinely independent second sources (e.g., `["smb2_negotiate", "gpo_policy"]`) to achieve `validated`.

## 5. Adding Modules or Importers
- **Network/AD checks:** Guard every socket with `guard_network_target(host, scope, require_scope=True)`, use `AF_INET6 if ":" in vip else AF_INET` for UDP, register metadata in `core/catalog.py`, `core/compliance.py`, `core/benchmarks.py`, and `core/provenance.py` (`source_family_for_module`).
- **Importers:** Always parse through `tirad/importers/parsers.py` (`safe_read_text`, `safe_parse_xml_no_xxe`, `safe_load_json`, `safe_extract_zip_jsons`, `safe_port_int`, `safe_ip_str`).
- **Reliability:** Use `atomic_write_text`/`atomic_write_bytes` for output files and `verify_and_recover_db()`/`backup_db()` for SQLite maintenance.

## 6. Verification Commands
```powershell
python -m pytest -v
python -m tirad --doctor
python -m tirad --check-guardrails
```
All 47 tests (incl. `TIRAD-201`–`TIRAD-220`) must pass with zero blind `except: pass`, zero `TIRtcp` imports, and zero guardrail violations.
