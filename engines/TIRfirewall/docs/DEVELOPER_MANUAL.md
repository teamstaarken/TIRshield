# TIRfirewall v1.0.0 — Developer Manual

**Minimum Python:** `3.11+` | **CI Matrix:** Python `3.11`, `3.12`, `3.13`, `3.14` on `ubuntu-latest` and `windows-latest` (`.github/workflows/ci.yml`).

## 1. Core Data Model (`NormalizedFirewallConfig`)

Defined in `tirfirewall/core/models.py` (Pydantic v2, `schema_version = "1.0.0"`):
- `asset`: `AssetInfo` (vendor, platform, model, firmware, `nat_policy_order`, `assessment_profile`, `context: AssetContext`).
- `interfaces`, `zones`, `address_objects`, `service_objects`, `rules`, `nat_rules`, `routes`.
- `admin`: `AdminSecurityConfig` (accounts with `last_login_available` honesty flag, `secret_indicators` containing non-reversible metadata only).
- `vpn_tunnels`, `logging` (strictly separates `log_forwarding_enabled` from `siem_delivery_verified`), `ha_backup`, optional `waf` (`WafConfig`), optional `cloud` (`CloudConfig`).
- `parser_coverage`: `ParserCoverageReport` (discovered/parsed/partial/unsupported/failed sections, unresolved refs, duplicates, `affected_security_domains`).

## 2. Risk Scoring Formula & Finding Fingerprints

- **CVSS separation**: `cvss_score` and `cvss_vector` are populated **exclusively** for CVE findings (`cve is not None`). Configuration findings use `RiskScoreBreakdown` (0–100):
  `score = 0.55 * severity_base + 0.45 * ((0.25*exposure + 0.20*privilege + 0.20*reachability + 0.20*criticality + 0.15*exploitability) * 10)`.
  `severity_base`: Critical=92, High=76, Medium=52, Low=28, Informational=10.
- **Asset overall score**: `min(100, 25*C + 12*H + 5*M + 1.5*L + 0.25*I)`.
- **Deterministic fingerprint**: `sha256(f"{asset_id}|{check_id}|{target}|{rule_id}".lower())[:24]`.
  Rule renames or line-order shifts do **not** alter `check_id`/`rule_id`, and `RetestEngine` additionally checks same-target & same-weakness-class persistence so a deleted/renamed rule never causes a false `Resolved`.

## 3. Database Schema Migrations

`tirfirewall/database/connection.py` tracks `schema_version` (currently `v2`). `connect_db()` runs idempotent `_migrate_v2()` adding `approval_start`, `approval_end`, `permitted_activities_json`, `asset_scope_json`, `config_scope_json`, and `assessments.run_state` without destroying v1 records. Always test upgrades against a snapshot of the previous schema version.

## 4. Rulebase Engine Catalogue (`RB-001`–`RB-042`)

- **Core Exposure & Hygiene**: `RB-001` Any-to-any, `RB-002` Internet→mgmt, `RB-003` Broad CIDR, `RB-004` Unused (observation-window/HA-aware), `RB-005` Redundant/shadowed same-action, `RB-006` Overlapping conflict, `RB-007` Any service, `RB-008` Risky inbound/DB, `RB-009` Broad egress, `RB-010` Disabled rule, `RB-011` Expired rule, `RB-012` Missing logging, `RB-013` Broad NAT/VIP, `RB-014` Temp/emergency without expiry, `RB-015` Unrestricted inter-zone trust, `RB-016` App bypass (`any`), `RB-017` Insecure plaintext protocol, `RB-018` Conflicting shadowed rule (incl. allow shadowing deny), `RB-019` Cyclic nested object group, `RB-020` Inconsistent zone logging.
- **Pentest Extensions**: `RB-021` Missing explicit default deny, `RB-022` Risky egress/C2 ports, `RB-023` Anti-spoofing/uRPF disabled, `RB-024` Missing IPS/AV/SSL inspection, `RB-025` Negation logic, `RB-026` IPv6 policy parity gap, `RB-027` Permanently scheduled emergency rule, `RB-028` Missing owner/comment/ticket.
- **Deep Semantic Checks**: `RB-029` Bidirectional reverse allow, `RB-030` Stateless rule, `RB-031` Broad App-ID, `RB-032` FQDN dependency, `RB-033` Dynamic address uncertainty, `RB-034` Broad identity/group policy, `RB-035` Time-based schedule review, `RB-036` Geo-IP alone on critical tier, `RB-037` Internal sensitive profile bypass, `RB-038` Inbound × restricted asset sensitivity, `RB-039` Unrestricted outbound egress, `RB-040` Management-plane zone separation, `RB-041` Aged rule (>365d) lifecycle, `RB-042` Policy exception bypass.

### Adding a Common Rule
1. Add the check logic to the relevant engine (`rulebase`, `nat`, `admin`, `vpn`, `segmentation`, `logging`, `ha_backup`, `waf`, or `cloud`).
2. Emit a `Finding` with a unique `check_id`, canonical `target`, redacted `technical_evidence`, and valid `module_id` (`M01–M35`).
3. Map any related benchmark control in `benchmarks/cis/*.yaml`.
4. Add both positive (TP) and negative (TN) unit tests in `tests/`.

## 5. Safe CLI Text Parser Guidance

XML, YAML, and JSON inputs must use `parse_xml_safe`, `parse_yaml_safe`, and `parse_json_safe` (`tirfirewall/security/safe_io.py`). For line-oriented CLI configs:
1. Always ingest via `read_file_bytes_safe` + `decode_text_safe` (enforces max file bytes, max line length, strips NUL bytes).
2. Avoid nested quantifiers in regexes (linear-time patterns only to prevent ReDoS).
3. Track `_discovered_sections`, `_parsed_sections`, `_partial_sections`, `_unsupported_sections`, `_failed_sections`, and `_duplicate_objects` so `M25` and `S-07` can mark dependent CIS controls `NOT ASSESSED` honestly.
4. Never evaluate config text with `eval`, `exec`, or `subprocess(..., shell=True)`.

## 6. Vendor Adapter Promotion Gate (`catalog_manual_only` → `production_ready`)

Before promoting any adapter:
1. `pytest`, `ruff check`, and `mypy` pass with zero errors.
2. Minimum `>= 80%` parser coverage on representative sanitized configs from **real firmware branches** (not only minimal synthetic files).
3. Golden-output snapshot tests covering normalization, `nat_policy_order`, and secret redaction (pre-redaction metadata still fires!).
4. False-positive / false-negative corpus verified (shadowed denies, unparsed sections → `NOT ASSESSED`, dynamic/FQDN → `Indeterminate`).
5. Adversarial tests pass (XXE, YAML bomb, zip-slip, nested archive, huge-line input).

## 7. Testing, Versioning & Release Steps

```bash
python -m pip install -e ".[dashboard,dev]"
python -m ruff check tirfirewall tests --ignore E501
python -m mypy tirfirewall
python -m pytest -v
```
Versioning follows **Semantic Versioning** (`MAJOR.MINOR.PATCH`). Update `__version__` in `tirfirewall/__init__.py`, `pyproject.toml`, and `CHANGELOG.md`, verify clean CI across Python 3.11–3.14 on Linux & Windows, and sign release tags.
