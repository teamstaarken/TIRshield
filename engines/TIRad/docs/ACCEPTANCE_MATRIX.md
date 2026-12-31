# TIRad v1.0.0 — Acceptance Matrix (Standalone Release + E31–E35 Assurance)

**Product:** TIRad (Standalone Assumed-Breach Internal Network & Active Directory Assessment Platform)  
**Version:** `1.0.0`  
**Runtime Dependency:** Pure Python 3.10+ standard library (**zero** `TIRtcp` imports, **zero** mandatory pip packages; PDF export optional via WeasyPrint)

## 1. Core Platform Capabilities

| Layer | Domain / Capability | Authoritative Module(s) | Safety Boundary | Tests | Status |
|---|---|---|---|---|---|
| Core | 13-Field Finding Schema + consulting fields (`cwe`, `cvss`, `likelihood`, `effort`, `owner_team`, `references`) | `tirad/core/schema.py`, `tirad/core/catalog.py` | Read-only validation steps | `test_core.py` | Verified |
| Core | Centralized Scope Engine (`deny > allow`, `::ffff:`/6to4/Teredo, special-use block, DNS pin/rebinding) | `tirad/core/scope.py`, `tirad/core/scope_assurance.py` (E32) | Fail-closed (`require_scope=True`) | `test_core.py`, `test_assurance_e31_e35.py` | Verified |
| Core | Safety Guardrails (`GR-001`–`GR-007` runtime + AST + dynamic import/`getattr` + `.ps1` scan) | `tirad/core/guardrails.py` | Blocks 7 prohibited offensive categories | `test_core.py`, `test_assurance_e31_e35.py` | Verified |
| Core | Portable DPAPI Vault, Secret Redaction & `clear()` | `tirad/core/vault.py` | Zero-leak gate pre-export & pre-seal | `test_core.py`, `test_assurance_e31_e35.py` | Verified |
| Core | SQLite WAL Store (v2), Verified Checkpointing, Backup & Recovery | `tirad/core/database.py`, `tirad/core/recovery.py` (E35) | Atomic writes + corrupt quarantine | `test_core.py`, `test_assurance_e31_e35.py` | Verified |
| Core | SHA-256 Evidence Repo, Provenance Ledger & Independence | `tirad/core/evidence.py`, `tirad/core/provenance.py` (E31) | Hash-chained custody; non-circular validation | `test_core.py`, `test_assurance_e31_e35.py` | Verified |
| Core | Validation, Freshness TTLs, Consistency Gate | `tirad/core/validation.py`, `tirad/core/freshness.py`, `tirad/core/consistency.py` (E33) | Preserves staleness/config downgrades | `test_core.py`, `test_assurance_e31_e35.py` | Verified |
| Core | 7-Factor Business Risk, Compliance, Benchmarks, Coverage, Baseline, Plugins, Doctor | `tirad/core/{risk,compliance,benchmarks,coverage,baseline,plugins,doctor,telemetry}.py` | Max 35% control reduction; zero auto-pass | `test_core.py`, `test_reporting_cli.py` | Verified |
| Importers | Secure Nmap XML, Masscan JSON/list, BloodHound v4/v5 ZIP/dir/JSON | `tirad/importers/{parsers,nmap,masscan,bloodhound}.py` (E34) | XXE/PI, Zip-Slip, zip-bomb, symlink, size caps | `test_importers.py`, `test_assurance_e31_e35.py` | Verified |
| AD | LDAP, Kerberos, ACL (incl. gMSA/scriptPath/delegation/PKI metadata), Posture, ADCS, GPO/SYSVOL XML, LAPS, Trusts, Drift, Lifecycle, Hybrid, Auth Baseline | `tirad/modules/ad/*.py`, `scripts/collect_ad_offline.ps1` | Strictly read-only; zero password/LAPS reads | `test_ad_modules.py` | Verified |
| Network | Discovery, SMB, TLS, Passive NTLM, Services (`AF_INET`/`AF_INET6`), Protocols, DNS, SNMP, IPv6, Segmentation Policy, Asset Graph, Endpoints | `tirad/modules/network/*.py` | Scope-gated; zero relay/poisoning | `test_network_modules.py` | Verified |
| Graph | `TIRAD-M19` Correlation (diamond pruning + limits), Feasibility, Blast Radius, Identity Correlation, What-If Simulator | `tirad/graph/{attack_paths,feasibility,correlation,simulator}.py` | In-memory modeling only; XSS-safe SVGs | `test_attack_paths.py`, `test_assurance_e31_e35.py` | Verified |
| Reporting | 14-Section Consulting HTML/PDF CSS, CSV/SARIF/CEF, SIEM/Webhook, Atomic HMAC Seal | `tirad/reporting/{exporter,narrative,pdf}.py`, `tirad/integrations/siem.py` | XSS/formula-safe; symlink/dup/size checks | `test_reporting_cli.py`, `test_assurance_e31_e35.py` | Verified |

## 2. Technical Review Acceptance Matrix (`TIRAD-201` – `TIRAD-220`)

| Test ID | Category | Verification Objective | Automated Test Function (`tests/test_assurance_e31_e35.py`) | Result |
|---|---|---|---|---|
| **TIRAD-201** | Pipeline / Regression | Pre-graph & post-risk DoD gates plus E31/E32/E33 JSON artifacts emitted cleanly | `test_tirad_201_pipeline_pre_and_post_dod_gates` | PASS |
| **TIRAD-202** | Security Boundary | AST guardrail detects dynamic `__import__("impacket")` and `getattr(..., "secretsdump")` | `test_tirad_202_ast_guardrail_catches_dynamic_import_and_getattr` | PASS |
| **TIRAD-203** | Security Boundary | PowerShell scanner flags LAPS password attribute reads; bundled script passes | `test_tirad_203_ps1_guardrail_blocks_laps_value_read` | PASS |
| **TIRAD-204** | Security Boundary | Scope engine blocks `6to4` embedded excluded IPv4 and special-use multicast/unspecified IPs | `test_tirad_204_scope_blocks_embedded_ipv6_6to4_and_special_use` | PASS |
| **TIRAD-205** | Security Boundary | Scope engine detects DNS rebinding IP shift and flags E32 assurance failure | `test_tirad_205_scope_detects_dns_rebinding` | PASS |
| **TIRAD-206** | Security Boundary | IPv6 UDP probes (`DNS`/`SNMP`) fail closed when unscoped & support `AF_INET6` | `test_tirad_206_ipv6_udp_probes_fail_closed_and_support_af_inet6` | PASS |
| **TIRAD-207** | False-Positive / E31 | Derived `ntlm_correlation` cannot circularly validate parent `TIRAD-LDAP-002`; true independent pair validates | `test_tirad_207_e31_blocks_circular_derived_corroboration` | PASS |
| **TIRAD-208** | Regression / Freshness | `validate_findings()` never overwrites E29 category-TTL staleness or config-mismatch downgrades | `test_tirad_208_freshness_downgrade_not_overwritten_by_validation` | PASS |
| **TIRAD-209** | Graph Correctness | `propagate_validation_to_attack_paths()` recomputes `risk_weight` and chokepoint leverage | `test_tirad_209_attack_path_weight_recomputed_after_validation` | PASS |
| **TIRAD-210** | Scale / Limits | Diamond DAG pruning + explicit `limits.truncated=True` when `max_expansions` hit | `test_tirad_210_attack_path_truncation_reporting_and_diamond_scale` | PASS |
| **TIRAD-211** | Malicious Input / E34 | Rejects non-xml processing instructions, oversized files, invalid port strings/ranges | `test_tirad_211_e34_rejects_xml_pi_and_oversized_files` | PASS |
| **TIRAD-212** | Malicious Input / E34 | Rejects Windows backslash Zip-Slip (`..\\`), ZIP symlink entries, and >100× zip-bombs | `test_tirad_212_e34_rejects_windows_zipslip_symlink_and_zipbomb` | PASS |
| **TIRAD-213** | Malicious Input / Negative | Malformed Nmap/Masscan ports and invalid IPs are skipped safely without crashing | `test_tirad_213_malformed_nmap_and_masscan_ports_do_not_crash` | PASS |
| **TIRAD-214** | DB Reliability / E35 | Atomic write, verified WAL checkpoint (`busy=False`), online backup integrity, corrupt DB quarantine/re-init | `test_tirad_214_e35_atomic_write_wal_checkpoint_backup_and_recovery` | PASS |
| **TIRAD-215** | Seal Integrity / Negative | `verify_workspace_seal()` rejects duplicate manifest paths and size mismatches | `test_tirad_215_seal_rejects_duplicate_entries_and_size_mismatch` | PASS |
| **TIRAD-216** | Credential Hygiene | `vault_backend_info()` reports DPAPI state honestly; `clear()` drops stored references | `test_tirad_216_vault_backend_info_and_clear` | PASS |
| **TIRAD-217** | Positive / Risk | `TIRNET-SEG-POL-001` triggers `flat_east_west` exposure multiplier in `core/risk.py` | `test_tirad_217_risk_flat_east_west_triggers_from_seg_policy` | PASS |
| **TIRAD-218** | Consistency / E33 | E33 catches dangling `AP-9999` refs, mismatched risk bands, and non-Fail risk scores | `test_tirad_218_e33_catches_inconsistent_report_fields` | PASS |
| **TIRAD-219** | Incomplete Data | Minimal snapshot reports low coverage score + blind spots + `LOW_COVERAGE_ZERO_FAIL` warning | `test_tirad_219_incomplete_data_environment_reports_low_coverage_warning` | PASS |
| **TIRAD-220** | Collector / Hardened | Verifies PS1 collector completeness (`computers`, `privileged_groups`, `collection_errors`, `.sha256`) + hardened 0-FP regression | `test_tirad_220_collector_completeness_and_hardened_regression` | PASS |
