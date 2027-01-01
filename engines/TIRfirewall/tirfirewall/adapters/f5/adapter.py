"""F5 BIG-IP Advanced WAF (ASM/AWAF) adapter with dedicated WAF assessment profile."""

from __future__ import annotations

import re
from typing import Any

from tirfirewall.adapters.base import AdapterCapabilities, ConfigSource, FirewallAdapter
from tirfirewall.adapters.helpers import make_asset_id, parse_int_safe
from tirfirewall.core.constants import AdapterSupportTier, AssessmentProfile
from tirfirewall.core.models import (
    AdminAccount,
    AdminSecurityConfig,
    AssetInfo,
    LoggingConfig,
    NormalizedFirewallConfig,
    WafConfig,
    WafPolicy,
    WafVirtualServer,
)
from tirfirewall.security.safe_io import parse_json_safe


class F5AWAFAdapter(FirewallAdapter):
    """Dedicated WAF assessment adapter for F5 BIG-IP Advanced WAF (NOT L3/L4 firewall)."""

    adapter_id = "f5_bigip_awaf"
    vendor_name = "F5"
    platform_name = "BIG-IP Advanced WAF"
    capabilities = AdapterCapabilities(
        vendor="F5",
        platform="BIG-IP Advanced WAF (TMOS / ASM)",
        support_tier=AdapterSupportTier.PRODUCTION,
        assessment_profile=AssessmentProfile.WAF,
        config_formats=["json", "tmsh", "conf"],
        config_upload=True,
        api_collection="read_only_connector",
        ssh_collection="read_only_connector",
        hit_counters=False,
        nat_correlation=False,
        vpn_assessment=False,
        ha_backup_assessment=True,
        waf_assessment=True,
        known_limitations=[
            "Evaluated using the dedicated WAF profile (virtual servers, enforcement modes, signatures, bot/DoS, CSRF, cookies, TLS, logging) rather than L3/L4 rulebase checks.",
        ],
    )

    def detect_vendor(self, source: ConfigSource) -> float:
        text = source.redacted_text[:16000]
        score = 0.0
        if "big-ip" in text.lower() or "f5" in text.lower() and ("waf" in text.lower() or "asm" in text.lower()):
            score += 0.45
        if "ltm virtual" in text or "asm policy" in text:
            score += 0.6
        if '"virtual_servers"' in text and '"waf_policies"' in text:
            score += 0.65
        if '"enforcementMode"' in text and '"signatureStaging"' in text:
            score += 0.6
        return min(1.0, score)

    def parse_configuration(self, source: ConfigSource) -> dict[str, Any]:
        stripped = source.redacted_text.lstrip()
        if stripped.startswith("{"):
            return {"mode": "json", "data": parse_json_safe(stripped), "_warnings": [], "_unparsed_sections": []}
        return {"mode": "tmsh", "lines": source.redacted_text.splitlines(), "_warnings": [], "_unparsed_sections": []}

    def normalize_configuration(self, parsed: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        if parsed["mode"] == "json":
            return self._norm_json(parsed["data"], source)
        return self._norm_tmsh(parsed["lines"], source)

    def _norm_json(self, data: dict[str, Any], source: ConfigSource) -> NormalizedFirewallConfig:
        hostname = str(data.get("hostname") or "f5-bigip-awaf")
        fw_ver = data.get("tmos_version") or data.get("version")
        vs_list: list[WafVirtualServer] = []
        for vs in data.get("virtual_servers", []):
            vs_list.append(
                WafVirtualServer(
                    name=str(vs.get("name", "vs")),
                    destination=str(vs.get("destination", "")),
                    port=vs.get("port"),
                    pool=vs.get("pool"),
                    waf_policy=vs.get("waf_policy"),
                    ssl_profile_client=vs.get("ssl_profile_client"),
                    min_tls_version=vs.get("min_tls_version"),
                    http_profile=vs.get("http_profile"),
                    logging_profiles=list(vs.get("logging_profiles", [])),
                    dos_profile=vs.get("dos_profile"),
                    bot_profile=vs.get("bot_profile"),
                    enabled=bool(vs.get("enabled", True)),
                )
            )
        pol_list: list[WafPolicy] = []
        for pol in data.get("waf_policies", data.get("policies", [])):
            pol_list.append(
                WafPolicy(
                    name=str(pol.get("name", "policy")),
                    enforcement_mode=str(pol.get("enforcement_mode") or pol.get("enforcementMode") or "unknown").lower(),
                    signature_staging_enabled=pol.get("signature_staging_enabled", pol.get("signatureStaging")),
                    signature_sets=list(pol.get("signature_sets", [])),
                    signature_last_updated=pol.get("signature_last_updated"),
                    learning_mode=pol.get("learning_mode"),
                    bot_defense_enabled=pol.get("bot_defense_enabled"),
                    dos_protection_enabled=pol.get("dos_protection_enabled"),
                    csrf_protection_enabled=pol.get("csrf_protection_enabled"),
                    cookie_encryption_enabled=pol.get("cookie_encryption_enabled"),
                    data_guard_enabled=pol.get("data_guard_enabled"),
                    disabled_violations=list(pol.get("disabled_violations", [])),
                    logging_enabled=pol.get("logging_enabled"),
                )
            )
        accounts = [
            AdminAccount(
                username=str(a.get("name", "admin")),
                role=str(a.get("role", "admin")),
                is_super_admin="admin" in str(a.get("role", "")).lower(),
                mfa_enabled=a.get("mfa_enabled"),
                is_default_account=str(a.get("name", "")).lower() in ("admin", "root"),
            )
            for a in data.get("admin_users", [])
        ]
        log_dests = list(data.get("logging", {}).get("syslog_servers", []))
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("F5", hostname, source.raw_sha256, source.asset_id),
                vendor="F5",
                platform="BIG-IP Advanced WAF",
                hostname=hostname,
                firmware_version=str(fw_ver) if fw_ver else None,
                os_family="TMOS",
                assessment_profile=AssessmentProfile.WAF,
                environment=source.environment,
                criticality=source.criticality,
            ),
            admin=AdminSecurityConfig(
                accounts=accounts,
                insecure_services_enabled=list(data.get("admin_settings", {}).get("insecure_services", [])),
                secret_indicators=source.secret_indicators,
            ),
            logging=LoggingConfig(
                log_forwarding_enabled=bool(log_dests),
                siem_destinations=log_dests,
                siem_delivery_verified=None,
                ntp_configured=data.get("logging", {}).get("ntp_configured"),
            ),
            waf=WafConfig(
                virtual_servers=vs_list,
                policies=pol_list,
                logging_profiles=list(data.get("logging_profiles", [])),
                asm_enabled=bool(pol_list),
                signature_auto_update=data.get("signature_auto_update"),
            ),
        )

    def _norm_tmsh(self, lines: list[str], source: ConfigSource) -> NormalizedFirewallConfig:
        hostname = "f5-bigip-awaf"
        vs_list: list[WafVirtualServer] = []
        pol_list: list[WafPolicy] = []
        cur_vs: WafVirtualServer | None = None
        cur_pol: WafPolicy | None = None
        for raw in lines:
            s = raw.strip()
            if (m := re.match(r"sys global-settings.*hostname\s+(\S+)", s)):
                hostname = m.group(1)
            elif (m := re.match(r"ltm virtual\s+(\S+)\s*\{", s)):
                cur_vs = WafVirtualServer(name=m.group(1), destination="")
                vs_list.append(cur_vs)
            elif (m := re.match(r"asm policy\s+(\S+)\s*\{", s)):
                cur_pol = WafPolicy(name=m.group(1))
                pol_list.append(cur_pol)
            elif s == "}":
                cur_vs = None
                cur_pol = None
            elif cur_vs:
                if s.startswith("destination "):
                    dest = s.split()[1]
                    cur_vs.destination = dest
                    if ":" in dest:
                        cur_vs.port = parse_int_safe(dest.rsplit(":", 1)[1])
                elif s.startswith("pool "):
                    cur_vs.pool = s.split()[1]
            elif cur_pol:
                if s.startswith("enforcement-mode "):
                    cur_pol.enforcement_mode = s.split()[1].lower()
                elif s.startswith("signature-staging "):
                    cur_pol.signature_staging_enabled = s.split()[1].lower() == "enabled"
        return NormalizedFirewallConfig(
            asset=AssetInfo(
                asset_id=make_asset_id("F5", hostname, source.raw_sha256, source.asset_id),
                vendor="F5",
                platform="BIG-IP Advanced WAF",
                hostname=hostname,
                os_family="TMOS",
                assessment_profile=AssessmentProfile.WAF,
                environment=source.environment,
                criticality=source.criticality,
            ),
            admin=AdminSecurityConfig(secret_indicators=source.secret_indicators),
            waf=WafConfig(virtual_servers=vs_list, policies=pol_list, asm_enabled=bool(pol_list)),
        )
